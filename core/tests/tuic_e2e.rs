//! TUIC v5 本地受控端到端验收：真实 QUIC/TLS 握手、exporter 认证、Connect 帧和 TCP 双向回显。
//!
//! 服务端只实现测试所需的最小 TUIC 子集（auth + connect），但 TLS 会话、UUID/密码
//! exporter 和地址帧都走真实 quinn/rustls，不用 mock 字节流替代握手。

use std::io;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use nanmen_core::config::{Node, Target};
use nanmen_core::proto::tuic;
use quinn::crypto::rustls::QuicServerConfig;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

fn io_err(msg: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::Other, msg.into())
}

async fn start_echo() -> io::Result<(SocketAddr, tokio::task::JoinHandle<()>)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = listener.local_addr()?;
    let task = tokio::spawn(async move {
        if let Ok((mut socket, _)) = listener.accept().await {
            let (mut rd, mut wr) = socket.split();
            let _ = tokio::io::copy(&mut rd, &mut wr).await;
        }
    });
    Ok((addr, task))
}

async fn start_tuic_server(
    uuid: [u8; 16],
    password: String,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io_err(format!("生成测试证书失败: {}", e)))?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .map_err(|e| io_err(format!("测试 TLS 配置失败: {}", e)))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|e| io_err(format!("测试 QUIC 配置失败: {}", e)))?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;

    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else {
            return Err(io_err("TUIC 测试服务端未收到连接"));
        };
        let conn = incoming
            .await
            .map_err(|e| io_err(format!("TUIC 测试服务端握手失败: {}", e)))?;

        // 认证流：必须等 TLS 完成后再导出 exporter。
        let mut auth = conn
            .accept_uni()
            .await
            .map_err(|e| io_err(format!("读取认证流失败: {}", e)))?;
        let mut buf = [0u8; 50];
        auth.read_exact(&mut buf)
            .await
            .map_err(|e| io_err(format!("读取认证帧失败: {}", e)))?;
        if buf[0] != 5 || buf[1] != 0 {
            return Err(io_err("认证帧头不是 [5,0]"));
        }
        if buf[2..18] != uuid {
            return Err(io_err("认证 UUID 不匹配"));
        }
        let mut expected = [0u8; 32];
        conn.export_keying_material(&mut expected, &uuid, password.as_bytes())
            .map_err(|_| io_err("服务端 exporter 失败"))?;
        if buf[18..50] != expected {
            return Err(io_err("认证 token 与 exporter 不匹配"));
        }

        // TCP 连接流：读 [5,1] + IPv4 + port，然后按真实 TUIC 行为转发。
        let (send, mut recv) = conn
            .accept_bi()
            .await
            .map_err(|e| io_err(format!("读取 Connect 流失败: {}", e)))?;
        let mut head = [0u8; 2];
        recv.read_exact(&mut head)
            .await
            .map_err(|e| io_err(format!("读取 Connect 帧头失败: {}", e)))?;
        if head != [5, 1] {
            return Err(io_err("Connect 帧头不是 [5,1]"));
        }
        let mut atyp = [0u8; 1];
        recv.read_exact(&mut atyp)
            .await
            .map_err(|e| io_err(format!("读取地址类型失败: {}", e)))?;
        if atyp[0] != 1 {
            return Err(io_err("测试只接受 IPv4 Connect 地址"));
        }
        let mut ip = [0u8; 4];
        recv.read_exact(&mut ip)
            .await
            .map_err(|e| io_err(format!("读取地址失败: {}", e)))?;
        let mut port = [0u8; 2];
        recv.read_exact(&mut port)
            .await
            .map_err(|e| io_err(format!("读取端口失败: {}", e)))?;
        let target = SocketAddr::from((Ipv4Addr::from(ip), u16::from_be_bytes(port)));
        let mut upstream = TcpStream::connect(target).await?;

        let mut tunnel = tokio::io::join(recv, send);
        tokio::io::copy_bidirectional(&mut tunnel, &mut upstream).await?;
        Ok(())
    });
    Ok((addr, task))
}

async fn start_tuic_udp_server(
    uuid: [u8; 16],
    password: String,
) -> io::Result<(SocketAddr, tokio::task::JoinHandle<io::Result<()>>)> {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .map_err(|e| io_err(format!("生成测试证书失败: {}", e)))?;
    let cert_der = CertificateDer::from(cert.cert);
    let key_der = PrivatePkcs8KeyDer::from(cert.key_pair.serialize_der());

    let mut tls = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(vec![cert_der], key_der.into())
        .map_err(|e| io_err(format!("测试 TLS 配置失败: {}", e)))?;
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let crypto = QuicServerConfig::try_from(tls)
        .map_err(|e| io_err(format!("测试 QUIC 配置失败: {}", e)))?;
    let server_config = quinn::ServerConfig::with_crypto(Arc::new(crypto));

    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let addr = socket.local_addr()?;
    let endpoint = quinn::Endpoint::new(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket.into_std()?,
        Arc::new(quinn::TokioRuntime),
    )?;

    let task = tokio::spawn(async move {
        let Some(incoming) = endpoint.accept().await else {
            return Err(io_err("TUIC UDP 测试服务端未收到连接"));
        };
        let conn = incoming
            .await
            .map_err(|e| io_err(format!("TUIC UDP 测试服务端握手失败: {}", e)))?;

        let mut auth = conn
            .accept_uni()
            .await
            .map_err(|e| io_err(format!("读取认证流失败: {}", e)))?;
        let mut buf = [0u8; 50];
        auth.read_exact(&mut buf)
            .await
            .map_err(|e| io_err(format!("读取认证帧失败: {}", e)))?;
        if buf[0] != 5 || buf[1] != 0 || buf[2..18] != uuid {
            return Err(io_err("认证帧头或 UUID 不匹配"));
        }
        let mut expected = [0u8; 32];
        conn.export_keying_material(&mut expected, &uuid, password.as_bytes())
            .map_err(|_| io_err("服务端 exporter 失败"))?;
        if buf[18..50] != expected {
            return Err(io_err("认证 token 与 exporter 不匹配"));
        }

        loop {
            let mut packet = match conn.accept_uni().await {
                Ok(s) => s,
                Err(_) => break,
            };
            let mut head = [0u8; 2];
            packet
                .read_exact(&mut head)
                .await
                .map_err(|e| io_err(format!("读取 Packet 流头失败: {}", e)))?;
            if head == [5, 3] {
                break;
            }
            if head != [5, 2] {
                return Err(io_err(format!("Packet 流头不是 [5,2]: {head:?}")));
            }
            let mut cmd = [0u8; 8];
            packet
                .read_exact(&mut cmd)
                .await
                .map_err(|e| io_err(format!("读取 Packet 命令失败: {}", e)))?;
            if cmd[4] != 1 || cmd[5] != 0 {
                return Err(io_err("测试服务端只接受未分片 Packet"));
            }
            let size = u16::from_be_bytes([cmd[6], cmd[7]]) as usize;

            let mut atyp = [0u8; 1];
            packet
                .read_exact(&mut atyp)
                .await
                .map_err(|e| io_err(format!("读取地址类型失败: {}", e)))?;
            let mut address = vec![atyp[0]];
            match atyp[0] {
                0x00 => {
                    let mut len = [0u8; 1];
                    packet
                        .read_exact(&mut len)
                        .await
                        .map_err(|e| io_err(format!("读取域名长度失败: {}", e)))?;
                    address.push(len[0]);
                    let mut domain = vec![0u8; len[0] as usize];
                    packet
                        .read_exact(&mut domain)
                        .await
                        .map_err(|e| io_err(format!("读取域名失败: {}", e)))?;
                    address.extend_from_slice(&domain);
                }
                0x01 => {
                    let mut ip = [0u8; 4];
                    packet
                        .read_exact(&mut ip)
                        .await
                        .map_err(|e| io_err(format!("读取 IPv4 失败: {}", e)))?;
                    address.extend_from_slice(&ip);
                }
                0x02 => {
                    let mut ip = [0u8; 16];
                    packet
                        .read_exact(&mut ip)
                        .await
                        .map_err(|e| io_err(format!("读取 IPv6 失败: {}", e)))?;
                    address.extend_from_slice(&ip);
                }
                other => return Err(io_err(format!("测试服务端不接受地址类型 {other}"))),
            }
            let mut port = [0u8; 2];
            packet
                .read_exact(&mut port)
                .await
                .map_err(|e| io_err(format!("读取端口失败: {}", e)))?;
            address.extend_from_slice(&port);
            let mut payload = vec![0u8; size];
            packet
                .read_exact(&mut payload)
                .await
                .map_err(|e| io_err(format!("读取载荷失败: {}", e)))?;

            let mut reply = Vec::with_capacity(2 + 8 + address.len() + payload.len());
            reply.extend_from_slice(&[5, 2]);
            reply.extend_from_slice(&cmd[..4]);
            reply.extend_from_slice(&[1, 0]);
            reply.extend_from_slice(&cmd[6..8]);
            reply.extend_from_slice(&address);
            reply.extend_from_slice(&payload);
            let mut send = conn
                .open_uni()
                .await
                .map_err(|e| io_err(format!("打开 UDP 回包流失败: {}", e)))?;
            send.write_all(&reply)
                .await
                .map_err(|e| io_err(format!("写 UDP 回包失败: {}", e)))?;
            send.finish()
                .map_err(|e| io_err(format!("结束 UDP 回包流失败: {}", e)))?;
        }
        Ok(())
    });
    Ok((addr, task))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_udp_packet_stream_round_trip() -> io::Result<()> {
    let uuid_text = "22222222-2222-4222-8222-222222222222";
    let uuid = tuic::parse_uuid(uuid_text).expect("测试 UUID 必须可解析");
    let password = "udp-pass".to_string();
    let (tuic_addr, server_task) = start_tuic_udp_server(uuid, password.clone()).await?;

    let node = Node {
        name: "tuic-udp-e2e".into(),
        kind: "tuic".into(),
        server: "127.0.0.1".into(),
        port: tuic_addr.port(),
        method: None,
        password: Some(password),
        uuid: Some(uuid_text.into()),
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(true),
        ..Default::default()
    };
    let target = Target {
        ip: "1.2.3.4".parse().unwrap(),
        port: 5353,
        domain: None,
    };

    let assoc = tokio::time::timeout(Duration::from_secs(10), tuic::connect_udp(&node, 21))
        .await
        .map_err(|_| io_err("TUIC UDP 建连超时"))??;
    assoc.send_packet(&target, b"dns-query").await?;
    let (reply_target, payload) = tokio::time::timeout(Duration::from_secs(5), assoc.recv_packet())
        .await
        .map_err(|_| io_err("TUIC UDP 回包超时"))??;
    assert_eq!(reply_target.ip, target.ip);
    assert_eq!(reply_target.port, target.port);
    assert_eq!(reply_target.domain, target.domain);
    assert_eq!(payload, b"dns-query");

    assoc.dissociate().await?;
    let _ = server_task.await;
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_quic_auth_and_tcp_echo_round_trip() -> io::Result<()> {
    let uuid_text = "11111111-1111-4111-8111-111111111111";
    let uuid = tuic::parse_uuid(uuid_text).expect("测试 UUID 必须可解析");
    let password = "demo-pass".to_string();
    let (echo_addr, echo_task) = start_echo().await?;
    let (tuic_addr, server_task) = start_tuic_server(uuid, password.clone()).await?;

    let node = Node {
        name: "tuic-e2e".into(),
        kind: "tuic".into(),
        server: "127.0.0.1".into(),
        port: tuic_addr.port(),
        method: None,
        password: Some(password),
        uuid: Some(uuid_text.into()),
        sni: Some("localhost".into()),
        insecure: Some(true),
        tls: Some(true),
        ws_path: None,
        ws_host: None,
        flow: None,
        udp: Some(false),
        ..Default::default()
    };
    let target = Target {
        ip: echo_addr.ip(),
        port: echo_addr.port(),
        domain: None,
    };

    let mut stream = tokio::time::timeout(Duration::from_secs(10), tuic::connect(&node, target))
        .await
        .map_err(|_| io_err("TUIC 建连超时"))??;
    stream.write_all(b"ping").await?;
    let mut reply = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut reply))
        .await
        .map_err(|_| io_err("TUIC 回显超时"))??;
    assert_eq!(&reply, b"ping");

    drop(stream);
    let _ = server_task.await;
    echo_task.abort();
    Ok(())
}
