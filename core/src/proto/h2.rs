//! HTTP/2 传输（Xray / Loon 的 `network: h2`）。
//!
//! 与 gRPC 传输的区别只有两点：请求方法是 `PUT`（不是 POST），
//! body 里直接是裸字节流（没有 gRPC 那层 5 字节帧头）。
//! 两者都跑在 TLS(ALPN=h2) 上，所以必须自己完成握手，不能复用 ws 的裸流路径。
//!
//! 不实现的后果和 gRPC 一样：订阅解析阶段 `net_supported` 会把 h2 节点整条丢掉，
//! 表现是「同一个订阅里节点少一截」。

use crate::config::Node;
use crate::logging;
use crate::outbound::{io_err, tls_connect_h2, BoxStream};
use bytes::Bytes;
use http::{HeaderValue, Request};
use std::io;
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// 本地双工管道容量（与 gRPC / ws 同档）。
const PIPE_CAP: usize = 128 * 1024;
/// 单次上行切片，h2 data 帧通常按 16KB 切。
const UP_CHUNK: usize = 16 * 1024;

/// 建 h2 传输：TCP → TLS(ALPN=h2) → h2 PUT 双向流。
/// 组装 h2 的 `:authority`：`host[:port]`，IPv6 补方括号，443 省略端口。
fn build_authority(host: &str, port: u16) -> String {
    let h = host.trim();
    // 已带方括号：[v6] 或 [v6]:port
    if h.starts_with('[') {
        if h.contains("]:") || port == 443 {
            return h.to_string();
        }
        return format!("{}:{}", h, port);
    }
    // 裸 IPv6 一定是多冒号：不能按最后一个冒号当端口切（::1 会被误判成 host="::"、port=1）
    if h.matches(':').count() > 1 {
        return if port == 443 {
            format!("[{}]", h)
        } else {
            format!("[{}]:{}", h, port)
        };
    }
    let has_port = h
        .rsplit_once(':')
        .map(|(_, p)| p.parse::<u16>().is_ok())
        .unwrap_or(false);
    if has_port || port == 443 {
        return h.to_string();
    }
    format!("{}:{}", h, port)
}

pub async fn connect(node: &Node) -> io::Result<BoxStream> {
    // 兜底：导入层已经拒绝 h2c，这里再拦一次，避免拿明文流去做 TLS 握手。
    if node.tls == Some(false) {
        return Err(io_err("h2 节点未启用 TLS（h2c 未实现）"));
    }
    let host = node.server.clone();
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let tls = tls_connect_h2(&host, node.port, &sni, insecure).await?;
    wrap(tls, node, &sni).await
}

async fn wrap(
    tls: tokio_rustls::client::TlsStream<BoxStream>,
    node: &Node,
    sni: &str,
) -> io::Result<BoxStream> {
    // path 沿用 ws_path（xray 的 h2 也是同一个 `path` 配置项），host 头沿用 ws_host。
    let path = node
        .ws_path
        .clone()
        .filter(|p| !p.trim().is_empty())
        .unwrap_or_else(|| "/".into());
    let path = if path.starts_with('/') { path } else { format!("/{}", path) };
    let host_header = node
        .ws_host
        .clone()
        .filter(|h| !h.trim().is_empty())
        .unwrap_or_else(|| sni.to_string());
    // `:authority` 决定 h2 的虚拟主机路由，必须用 Host 头的主机名而不是节点地址，
    // 并且要带上非默认端口：少写端口时 CDN / 多域名反代会 421 或直接断流。
    let authority = build_authority(&host_header, node.port);

    let (send, conn) = ::h2::client::handshake(tls)
        .await
        .map_err(|e| io_err(format!("h2 上游握手失败: {}", e)))?;
    tokio::spawn(async move {
        if let Err(e) = conn.await {
            logging::info("h2", format!("h2 连接结束: {}", e));
        }
    });

    let mut send = send
        .ready()
        .await
        .map_err(|e| io_err(format!("h2 连接不可用: {}", e)))?;

    // xray 客户端用的是 PUT；少数反代会拒绝没有 content-type 的 PUT，
    // 但加 content-type 会让 h2 服务端按普通请求体处理、不做流式隧道，故不加。
    // 官方客户端（sing-box / xray）不会自动给 :authority 加端口，
    // sing-box 服务端按 request.Host 精确匹配 Host 列表，带端口直接 400 bad host。
    // 先按 CDN 友好的 host:port 试，400 时退回官方写法重试一次。
    let mut attempts = vec![authority.clone()];
    if authority != host_header {
        attempts.push(host_header.clone());
    }
    let (response, mut body_tx) = 'req: {
        for (idx, auth) in attempts.iter().enumerate() {
            let uri = format!("https://{}{}", auth, path);
            let req = Request::builder()
                .method(http::Method::PUT)
                .uri(uri.as_str())
                .header(http::header::HOST, HeaderValue::from_str(&host_header).map_err(|_| io_err("h2 host 头非法"))?)
                .header("user-agent", HeaderValue::from_static("Mozilla/5.0"))
                .body(())
                .map_err(|e| io_err(format!("h2 请求构造失败: {}", e)))?;
            let (resp_fut, body_tx) = send
                .send_request(req, false)
                .map_err(|e| io_err(format!("h2 请求发送失败: {}", e)))?;
            let resp = resp_fut
                .await
                .map_err(|e| io_err(format!("h2 响应头失败: {}", e)))?;
            if resp.status() == 400 && idx + 1 < attempts.len() {
                crate::logging::info("h2", "带端口的 authority 被 400，改用官方 Host（不加端口）重试".to_string());
                drop(body_tx);
                continue;
            }
            break 'req (resp, body_tx);
        }
        unreachable!()
    };

    let status = response.status();
    if !status.is_success() {
        return Err(io_err(format!(
            "h2 传输被拒: HTTP {}（检查 path 与 Host 是否被反代拦下）",
            status.as_u16()
        )));
    }

    let mut body_rx = response.into_body();
    // 与 grpc 同样只用一条 duplex：另一条会让下行写进无人读的管道。
    let (app_side, inner) = tokio::io::duplex(PIPE_CAP);
    let (mut up_r, mut down_w) = tokio::io::split(inner);

    // 上行：应用字节 → h2 data 帧（无额外封装）。
    tokio::spawn(async move {
        let mut buf = vec![0u8; UP_CHUNK];
        loop {
            let n = match up_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            body_tx.reserve_capacity(n);
            if body_tx.send_data(Bytes::copy_from_slice(&buf[..n]), false).is_err() {
                break;
            }
        }
        let _ = body_tx.send_data(Bytes::new(), true);
    });

    // 下行：h2 data 帧 → 应用字节。
    tokio::spawn(async move {
        loop {
            match body_rx.data().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    // 必须显式归还流控窗口：默认只有 65535 字节，读完不释放
                    // 服务端会停在窗口耗尽处，表现是下载到 64KiB 整好卡死。
                    let _ = body_rx.flow_control().release_capacity(chunk.len());
                    if down_w.write_all(&chunk).await.is_err() {
                        return;
                    }
                }
                Some(Err(e)) => {
                    logging::warn("h2", format!("下行读失败: {}", e));
                    return;
                }
                None => break,
            }
        }
        let _ = down_w.shutdown().await;
    });

    logging::info("h2", format!("h2 传输已建立 {}（{}）", path, sni));
    Ok(Box::new(app_side))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// h2 与 ws 复用同一组字段，路径归一化必须在建连前完成，
    /// 否则 "abc" 会被拼成 `https://hostabc` 这种非法 URI。
    #[test]
    fn authority_uses_host_and_keeps_nondefault_port() {
        assert_eq!(build_authority("cdn.example.com", 443), "cdn.example.com");
        assert_eq!(build_authority("cdn.example.com", 8443), "cdn.example.com:8443");
        // ws_host 自带端口时不能重复拼接
        assert_eq!(build_authority("cdn.example.com:2096", 443), "cdn.example.com:2096");
        // 裸 IPv6 需要方括号
        assert_eq!(build_authority("2001:db8::1", 8443), "[2001:db8::1]:8443");
        assert_eq!(build_authority("2001:db8::1", 443), "[2001:db8::1]");
        assert_eq!(build_authority("[2001:db8::1]:8443", 443), "[2001:db8::1]:8443");
    }

    #[test]
    fn path_is_normalized_to_absolute() {
        let norm = |p: Option<&str>| {
            let path = p.map(|s| s.to_string()).filter(|s| !s.trim().is_empty()).unwrap_or_else(|| "/".into());
            if path.starts_with('/') { path } else { format!("/{}", path) }
        };
        assert_eq!(norm(None), "/");
        assert_eq!(norm(Some("")), "/");
        assert_eq!(norm(Some("abc")), "/abc");
        assert_eq!(norm(Some("/x/y")), "/x/y");
    }
}
