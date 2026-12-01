//! gRPC 传输（Xray `gun` 模式）。
//!
//! 机场新节点大量走 gRPC：VLESS/VMess 的载荷被塞进一条 HTTP/2 双向流，
//! POST 到 `/<serviceName>/Tun`（或多路复用下的 `/TunMulti`），
//! 每段数据前加 5 字节 gRPC 帧头 `[压缩标志 u8][长度 u32 BE]`。
//!
//! 为什么必须单独实现：gRPC 走的是 h2 data 帧，和 ws 的「升级后裸流」完全不同。
//! 不实现的话订阅解析阶段就会把这类节点整条丢掉（表现是「同一个订阅节点少一截」）。
//!
//! 实现要点：
//! - 双向流：上行把任意长度字节切成 ≤16KB 的 gRPC 帧；下行剥掉帧头还原成字节流。
//! - 帧边界与写入边界无关：上行按 chunk 各自成帧（服务端按帧解），下行必须缓存半帧。
//! - 只做 identity 编码：服务端若回 `grpc-encoding: gzip` 我们不宣称支持，避免解不开。
//! - 流关闭：上行写完发 end_of_stream，下行收到 trailers 即结束。

use crate::config::Node;
use crate::logging;
use crate::outbound::{io_err, tls_connect_h2, BoxStream};
use bytes::{Buf, Bytes, BytesMut};
use http::header::{HeaderValue, CONTENT_TYPE, TE};
use http::Request;
use std::io;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// 单帧载荷上限。Xray 默认 16KB，超过也是合法帧，但机场实现通常按 16KB 切。
const GRPC_CHUNK: usize = 16 * 1024;
/// 下行帧缓存上限：超过说明对端发来畸形长度或长期不读，主动断开避免无限吃内存。
const MAX_DOWN_FRAME: usize = 4 * 1024 * 1024;
/// 本地双工管道容量（与 ws 同档）。
const PIPE_CAP: usize = 128 * 1024;

/// Hunk.data 的 varint 长度前缀（proto3 bytes field 1，tag 0x0A）。
fn put_varint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        if v < 0x80 {
            out.push(v as u8);
            return;
        }
        out.push((v as u8 & 0x7f) | 0x80);
        v >>= 7;
    }
}

/// 解 gRPC 消息里的 protobuf Hunk{data=1}。Xray 与 sing-box 的 gun
/// 都用默认 proto codec，消息体是 0x0A + varint 长度 + data，不是裸字节。
/// 无法按 Hunk 解析时返回 None，调用方按裸数据兼容旧实现。
fn decode_hunk(msg: &[u8]) -> Option<Bytes> {
    if msg.first().copied() != Some(0x0A) {
        return None;
    }
    let mut i = 1usize;
    let mut len = 0u64;
    let mut shift = 0u32;
    loop {
        let b = *msg.get(i)?;
        i += 1;
        len |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            break;
        }
        shift += 7;
        if shift > 28 {
            return None;
        }
    }
    let len = len as usize;
    if msg.len() == i + len {
        Some(Bytes::copy_from_slice(&msg[i..]))
    } else {
        None
    }
}

/// 建 gRPC 传输：TCP → TLS(ALPN=h2) → h2 → gRPC 双向流。
/// gRPC 必须跑在 TLS 上（服务端按 h2 提供服务），所以这里自己完成握手，
/// 不接收外部 stream —— 避免调用方误把已升级的 ws 流塞进来。
pub async fn connect(node: &Node) -> io::Result<BoxStream> {
    let host = node.server.clone();
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let tls = tls_connect_h2(&host, node.port, &sni, insecure).await?;
    wrap(tls, node, &sni).await
}

/// 在已完成 TLS 握手的连接上建 gRPC 双向流。
async fn wrap(tls: tokio_rustls::client::TlsStream<BoxStream>, node: &Node, sni: &str) -> io::Result<BoxStream> {
    let service = node
        .grpc_service_name
        .clone()
        .map(|s| s.trim().trim_matches('/').to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_default();
    let method = if node.grpc_multi_mode.unwrap_or(false) {
        "TunMulti"
    } else {
        "Tun"
    };
    let path = if service.is_empty() {
        format!("/{}", method)
    } else {
        format!("/{}/{}", service, method)
    };
    let authority = node.server.clone();

    let (send, conn) = ::h2::client::handshake(tls)
        .await
        .map_err(|e| io_err(format!("gRPC 上游 h2 握手失败: {}", e)))?;
    let conn_task = tokio::spawn(async move {
        if let Err(e) = conn.await {
            // 正常关闭也会走到这里（GOAWAY），按 info 记录，避免污染失败统计。
            logging::info("grpc", format!("h2 连接结束: {}", e));
        }
    });

    let mut send = send
        .ready()
        .await
        .map_err(|e| io_err(format!("gRPC h2 连接不可用: {}", e)))?;

    let uri = format!("https://{}{}", authority, path);
    let req = Request::builder()
        .method(http::Method::POST)
        .uri(uri.as_str())
        .header(CONTENT_TYPE, HeaderValue::from_static("application/grpc"))
        .header(TE, HeaderValue::from_static("trailers"))
        .header("grpc-encoding", HeaderValue::from_static("identity"))
        .header("grpc-accept-encoding", HeaderValue::from_static("identity"))
        .header("user-agent", HeaderValue::from_static("grpc-go/1.58.0"))
        .body(())
        .map_err(|e| io_err(format!("gRPC 请求构造失败: {}", e)))?;

    let (resp_fut, mut body_tx) = send
        .send_request(req, false)
        .map_err(|e| io_err(format!("gRPC 请求发送失败: {}", e)))?;
    // 不在建连路径等响应头：gRPC 服务端（grpc-go / sing-box gun / xray）
    // 要等第一条请求消息才回响应头，而 VLESS 首帧由调用方在我们返回后才写。
    // 先等响应头会与服务端互相等死。响应校验挪到下行任务里做。
    // 一条 duplex 承载双向：`app_side` 交给调用方，`inner` 拆成上下行两半。
    // 拆成两条独立 duplex 时，下行的另一端无人持有，写第一块就 BrokenPipe。
    let (app_side, inner) = tokio::io::duplex(PIPE_CAP);
    let (mut up_r, mut down_w) = tokio::io::split(inner);

    // 上行：应用字节 → gRPC 帧 → h2 data。
    tokio::spawn(async move {
        let mut buf = vec![0u8; GRPC_CHUNK];
        loop {
            let n = match up_r.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => n,
                Err(_) => break,
            };
            // gRPC 消息 = 5 字节帧头 + protobuf Hunk（0x0A + varint len + data）。
            let mut msg = Vec::with_capacity(n + 6);
            msg.push(0x0A);
            put_varint(&mut msg, n as u64);
            msg.extend_from_slice(&buf[..n]);
            let mut frame = Vec::with_capacity(5 + msg.len());
            frame.push(0u8);
            frame.extend_from_slice(&(msg.len() as u32).to_be_bytes());
            frame.extend_from_slice(&msg);
            // 只做软背压：容量不足时先声明再发，h2 自己会排队，不阻塞应用侧。
            body_tx.reserve_capacity(frame.len());
            if body_tx.send_data(Bytes::from(frame), false).is_err() {
                break;
            }
        }
        let _ = body_tx.send_data(Bytes::new(), true);
    });

    // 下行：响应头校验 → h2 data → 剥帧头 → 应用字节。
    tokio::spawn(async move {
        let mut net = down_w;
        let response = match resp_fut.await {
            Ok(r) => r,
            Err(e) => {
                logging::warn("grpc", format!("响应头失败: {}", e));
                let _ = net.shutdown().await;
                return;
            }
        };
        let status = response.status();
        if !status.is_success() {
            logging::warn(
                "grpc",
                format!("握手被拒: HTTP {}（检查 serviceName 与传输路径）", status.as_u16()),
            );
            let _ = net.shutdown().await;
            return;
        }
        // 服务端声明了 gzip 编码而我们只发 identity：对端不认编码协商时早失败。
        if let Some(enc) = response.headers().get("grpc-encoding") {
            let enc = enc.to_str().unwrap_or("").trim();
            if !enc.is_empty() && !enc.eq_ignore_ascii_case("identity") {
                logging::warn("grpc", format!("服务端要求 {} 编码，本实现仅支持 identity", enc));
                let _ = net.shutdown().await;
                return;
            }
        }
        let mut body_rx = response.into_body();
        let mut pending = BytesMut::new();
        loop {
            match body_rx.data().await {
                Some(Ok(chunk)) => {
                    if chunk.is_empty() {
                        continue;
                    }
                    // 同 h2：不归还窗口会在 65535 字节处卡死。
                    let _ = body_rx.flow_control().release_capacity(chunk.len());
                    pending.extend_from_slice(&chunk);
                    // 一次 data 帧可能含多个 gRPC 帧，也可能只有一个半帧。
                    loop {
                        if pending.len() < 5 {
                            break;
                        }
                        let compressed = pending[0];
                        let len = u32::from_be_bytes([
                            pending[1], pending[2], pending[3], pending[4],
                        ]) as usize;
                        if len > MAX_DOWN_FRAME {
                            logging::warn(
                                "grpc",
                                format!("下行帧长度 {} 超上限，断开", len),
                            );
                            return;
                        }
                        if pending.len() < 5 + len {
                            break;
                        }
                        pending.advance(5);
                        let msg = pending.split_to(len);
                        // 剥 protobuf Hunk；不是 Hunk 的按裸数据兼容。
                        let payload = decode_hunk(&msg).unwrap_or_else(|| msg.freeze());
                        // 压缩帧解不开，直接断：继续转发会破坏上层协议。
                        if compressed & 1 != 0 {
                            logging::warn("grpc", "服务端返回压缩帧，本实现不支持");
                            return;
                        }
                        if net.write_all(&payload).await.is_err() {
                            return;
                        }
                    }
                }
                Some(Err(e)) => {
                    logging::warn("grpc", format!("下行读失败: {}", e));
                    return;
                }
                None => break,
            }
        }
        let _ = net.shutdown().await;
    });

    logging::info("grpc", format!("gRPC 已建立 {}（{}）", path, sni));
    Ok(Box::new(GrpcStream { inner: app_side }))
}

/// 把 DuplexStream 包成 BoxStream 需要 AsyncRead+AsyncWrite，
/// tokio 的 DuplexStream 本身已经实现，这里只为日志和后续扩展留一层。
struct GrpcStream {
    inner: DuplexStream,
}

impl AsyncRead for GrpcStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for GrpcStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
