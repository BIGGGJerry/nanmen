use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use nanmen_core::{
    config::Node,
    proto::{grpc, h2},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpListener,
    time::timeout,
};
use tokio_rustls::TlsAcceptor;

async fn local_h2() -> (Node, TcpListener, TlsAcceptor) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
    let der = rustls::pki_types::CertificateDer::from(cert.cert);
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![der], key.into())
        .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let node = Node {
        server: addr.ip().to_string(),
        port: addr.port(),
        sni: Some("localhost".into()),
        insecure: Some(true),
        ..Default::default()
    };
    (node, listener, TlsAcceptor::from(Arc::new(config)))
}

#[tokio::test]
async fn h2_uploads_before_headers_and_replays_prefix_for_bare_authority() {
    let (node, listener, acceptor) = local_h2().await;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        let mut conn = ::h2::server::handshake(tls).await.unwrap();
        while let Some(request) = conn.accept().await {
            let (req, mut response) = request.unwrap();
            assert_eq!(req.method(), http::Method::PUT);
            let with_port = req.uri().authority().unwrap().port().is_some();
            tokio::spawn(async move {
                let mut upload = req.into_body();
                let mut bytes = Vec::new();
                while bytes.len() < b"first DATA".len() {
                    let chunk = upload.data().await.unwrap().unwrap();
                    bytes.extend_from_slice(&chunk);
                }
                assert_eq!(bytes, b"first DATA");
                let status = if with_port { 400 } else { 200 };
                let headers = http::Response::builder().status(status).body(()).unwrap();
                let mut download = response.send_response(headers, with_port).unwrap();
                if !with_port {
                    download
                        .send_data(Bytes::from_static(b"reply"), true)
                        .unwrap();
                }
            });
        }
    });

    timeout(Duration::from_secs(3), async {
        let mut stream = h2::connect(&node).await.unwrap();
        stream.write_all(b"first DATA").await.unwrap();
        let mut reply = Vec::new();
        stream.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, b"reply");
    })
    .await
    .expect("服务端等待首个 DATA 时，客户端仍应上传且能用裸 Host 重试");
    server.abort();
}

/// VLESS 的 gRPC 传输（gun）不是真 gRPC：sing-box / Xray 正常结束时不发
/// trailers，缺 grpc-status 必须当成干净 EOF，而不是「响应缺少 grpc-status」。
#[tokio::test]
async fn grpc_accepts_clean_stream_without_status_trailers() {
    let (node, listener, acceptor) = local_h2().await;
    let server = tokio::spawn(async move {
        let (socket, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(socket).await.unwrap();
        let mut conn = ::h2::server::handshake(tls).await.unwrap();
        let (_, mut response) = conn.accept().await.unwrap().unwrap();
        let mut body = response
            .send_response(
                http::Response::builder()
                    .status(200)
                    .header("content-type", "application/grpc")
                    .body(())
                    .unwrap(),
                false,
            )
            .unwrap();
        body.send_data(Bytes::from_static(b"\0\0\0\0\x03\x0a\x01y"), true)
            .unwrap();
        drop(body);
        while conn.accept().await.is_some() {}
    });

    timeout(Duration::from_secs(3), async {
        let mut stream = grpc::connect(&node).await.unwrap();
        let mut payload = Vec::new();
        stream
            .read_to_end(&mut payload)
            .await
            .expect("缺 grpc-status 的干净结束不应报错");
        assert_eq!(payload, b"y");
    })
    .await
    .expect("无 trailers 的响应应正常读完");
    server.abort();
}

#[tokio::test]
async fn grpc_propagates_header_only_error_and_terminal_trailers() {
    for header_only in [true, false] {
        let (node, listener, acceptor) = local_h2().await;
        let server = tokio::spawn(async move {
            let (socket, _) = listener.accept().await.unwrap();
            let tls = acceptor.accept(socket).await.unwrap();
            let mut conn = ::h2::server::handshake(tls).await.unwrap();
            let (_, mut response) = conn.accept().await.unwrap().unwrap();
            let mut headers = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc");
            if header_only {
                headers = headers.header("grpc-status", "12");
            }
            let mut body = response
                .send_response(headers.body(()).unwrap(), header_only)
                .unwrap();
            if !header_only {
                // 一条 protobuf Hunk，随后服务器用 trailers 报告权限错误。
                body.send_data(Bytes::from_static(b"\0\0\0\0\x03\x0a\x01x"), false)
                    .unwrap();
                let mut trailers = http::HeaderMap::new();
                trailers.insert("grpc-status", http::HeaderValue::from_static("7"));
                body.send_trailers(trailers).unwrap();
            }
            while conn.accept().await.is_some() {}
        });

        timeout(Duration::from_secs(3), async {
            let mut stream = grpc::connect(&node).await.unwrap();
            let mut payload = Vec::new();
            let err = stream.read_to_end(&mut payload).await.unwrap_err();
            if header_only {
                assert_eq!(err.kind(), std::io::ErrorKind::Unsupported);
                assert!(payload.is_empty());
            } else {
                assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
                assert_eq!(payload, b"x");
            }
        })
        .await
        .unwrap();
        server.abort();
    }
}
