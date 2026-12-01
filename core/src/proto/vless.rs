use crate::config::{Node, Target};
use crate::logging;
use crate::outbound::{encode_vless_addr, io_err, tls_connect, BoxStream};
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};

/// VLESS 命令字：1=TCP，2=UDP。UDP 会话以 [2 字节长度][载荷] 分帧。
const CMD_TCP: u8 = 0x01;
const CMD_UDP: u8 = 0x02;

/// 建传输层：TLS（可关）+ 可选 WebSocket，TCP/UDP 共用。
async fn open_stream(node: &Node) -> io::Result<BoxStream> {
    let host = node.server.clone();
    let port = node.port;
    let sni = node.sni.clone().unwrap_or_else(|| host.clone());
    let insecure = node.insecure.unwrap_or(false);
    let use_tls = node.tls.unwrap_or(true);
    let transport = node.transport_kind();

    // gRPC 自带 TLS + h2，必须最先分流：它不能复用下面的裸流升级路径
    // （h2 需要 ALPN 协商，普通 tls_connect 谈的是 h1）。
    // h2 与 gRPC 同属「自带 TLS + ALPN=h2」，不能走下面的裸流升级路径。
    if transport == "h2" {
        if node.reality_public_key.is_some() {
            return Err(io_err("REALITY 暂不支持 h2 传输"));
        }
        return crate::proto::h2::connect(node).await;
    }
    if transport == "grpc" {
        if node.reality_public_key.is_some() {
            return Err(io_err("VLESS REALITY 暂不支持 gRPC 传输"));
        }
        return crate::proto::grpc::connect(node).await;
    }

    let mut stream: BoxStream = if node.reality_public_key.is_some() {
        if transport != "tcp" {
            return Err(io_err(format!(
                "VLESS REALITY 不支持 {} 传输",
                transport
            )));
        }
        Box::new(crate::proto::reality::connect(node, Some(&sni)).await?)
    } else if use_tls {
        Box::new(tls_connect(&host, port, &sni, insecure).await?)
    } else {
        Box::new(crate::outbound::tcp_connect(&host, port).await?)
    };

    let path = node.ws_path.clone().unwrap_or_else(|| "/".into());
    let ws_host = node.ws_host.clone().unwrap_or_else(|| sni.clone());
    match transport {
        "ws" => stream = crate::proto::ws::wrap(stream, &path, &ws_host).await?,
        "httpupgrade" => {
            stream = crate::proto::httpupgrade::wrap(stream, &path, &ws_host, &[]).await?
        }
        _ => {}
    }
    Ok(stream)
}

fn build_header(node: &Node, command: u8, target: &Target) -> io::Result<Vec<u8>> {
    let uuid = parse_uuid(node.uuid.as_deref().unwrap_or(""))?;
    let mut header = Vec::with_capacity(48);
    header.push(0u8); // version
    header.extend_from_slice(&uuid);
    // addons 是 protobuf；Vision 的 flow 放在 Addons.Flow(1, string)。
    let flow = if node.kind == "vless" {
        node.flow.as_deref().filter(|f| *f == "xtls-rprx-vision")
    } else {
        None
    };
    let addons = match flow {
        Some(flow) => {
            let mut v = Vec::with_capacity(2 + flow.len());
            v.push(0x0a);
            v.push(flow.len() as u8);
            v.extend_from_slice(flow.as_bytes());
            v
        }
        None => Vec::new(),
    };
    header.push(addons.len() as u8);
    header.extend_from_slice(&addons);
    header.push(command);
    encode_vless_addr(&mut header, target)?;
    Ok(header)
}

/// 读取 VLESS 响应头。黑洞服务器不回数据时必须超时，不能永久挂起任务。
/// 去掉 VLESS 响应头（2B 固定头 + addons），但不阻塞后续数据转发。
/// 旧实现先 `read_exact` 等响应头再启动桥接，服务端若等首个 payload 才回响应头会死等 8 秒。
struct ResponseHeaderStream {
    inner: BoxStream,
    header_left: usize,
    addons_left: usize,
    done: bool,
    pending: Vec<u8>,
    net_buf: [u8; 1024],
}

impl ResponseHeaderStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            header_left: 2,
            addons_left: 0,
            done: false,
            pending: Vec::new(),
            net_buf: [0u8; 1024],
        }
    }

    fn take_pending(&mut self, buf: &mut ReadBuf<'_>) {
        let take = self.pending.len().min(buf.remaining());
        buf.put_slice(&self.pending[..take]);
        self.pending.drain(..take);
    }

    fn consume(&mut self, data: &[u8]) {
        let mut start = 0usize;
        if self.header_left > 0 {
            let take = self.header_left.min(data.len());
            if take == 2 || (take == 1 && self.header_left == 2) {
                // 记录第二字节（addons 长度）；首字节版本忽略。
                if take >= 2 {
                    self.addons_left = data[1] as usize;
                }
            } else if take == 1 && self.header_left == 1 {
                self.addons_left = data[0] as usize;
            }
            self.header_left -= take;
            start += take;
        }
        if self.header_left == 0 && self.addons_left > 0 {
            let take = self.addons_left.min(data.len() - start);
            self.addons_left -= take;
            start += take;
        }
        if self.header_left == 0 && self.addons_left == 0 {
            self.done = true;
        }
        if start < data.len() && self.done {
            self.pending.extend_from_slice(&data[start..]);
        }
    }
}

impl AsyncRead for ResponseHeaderStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if !this.pending.is_empty() {
                this.take_pending(buf);
                return Poll::Ready(Ok(()));
            }
            if this.done {
                return Pin::new(&mut this.inner).poll_read(cx, buf);
            }
            let mut net = ReadBuf::new(&mut this.net_buf);
            match Pin::new(&mut this.inner).poll_read(cx, &mut net) {
                Poll::Ready(Ok(())) => {
                    let n = net.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    let data = net.filled().to_vec();
                    this.consume(&data);
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => return Poll::Pending,
            }
        }
    }
}

impl AsyncWrite for ResponseHeaderStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().inner).poll_write(cx, buf)
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
    }
}

pub(crate) async fn read_response_header(stream: &mut BoxStream) -> io::Result<()> {
    let mut hdr = [0u8; 2];
    match tokio::time::timeout(
        std::time::Duration::from_secs(8),
        stream.read_exact(&mut hdr),
    )
    .await
    {
        Ok(Ok(_)) => {}
        Ok(Err(e)) => return Err(e),
        Err(_) => return Err(io_err("VLESS 响应头超时")),
    }
    let addons = hdr[1] as usize;
    if addons > 0 {
        let mut skip = vec![0u8; addons];
        stream.read_exact(&mut skip).await?;
    }
    Ok(())
}

pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let mut stream = open_stream(node).await?;
    let vision = node.kind == "vless" && node.flow.as_deref() == Some("xtls-rprx-vision");
    let uuid = parse_uuid(node.uuid.as_deref().unwrap_or(""))?;
    stream
        .write_all(&build_header(node, CMD_TCP, &target)?)
        .await?;
    // 响应头由包装器在首次读取时剥离，桥接立即启动，避免服务端等首个 payload 时死等。
    stream = Box::new(ResponseHeaderStream::new(stream));
    if vision {
        stream = crate::proto::vision::wrap(stream, uuid);
    }

    let (pipe_a, pipe_b) = tokio::io::duplex(128 * 1024);
    let error = BridgeError::default();
    let bridge_error = error.clone();
    tokio::spawn(async move {
        bridge_stream(stream, pipe_a, bridge_error).await;
    });

    logging::info(
        "vless",
        format!(
            "已连接 {} -> {}",
            node.label(),
            crate::outbound::display_target(&target)
        ),
    );
    Ok(Box::new(VlessStream { inner: pipe_b, error }))
}

/// 建立 VLESS UDP 会话：只写请求头（命令 2 + 唯一目标地址），返回裸流。
/// 响应头不在这里读：部分服务端要等第一个 UDP 包才回响应头，先读会死等。
pub async fn udp_associate(node: &Node, target: &Target) -> io::Result<BoxStream> {
    if node.flow.as_deref() == Some("xtls-rprx-vision") {
        return Err(io_err("Vision 只支持 VLESS TCP，不支持 UDP"));
    }
    let mut stream = open_stream(node).await?;
    stream
        .write_all(&build_header(node, CMD_UDP, target)?)
        .await?;
    logging::info(
        "vless",
        format!(
            "UDP 会话 {} -> {}",
            node.label(),
            crate::outbound::display_target(target)
        ),
    );
    Ok(stream)
}

pub fn parse_uuid(s: &str) -> io::Result<[u8; 16]> {
    let clean: String = s.chars().filter(|c| *c != '-').collect();
    if clean.len() != 32 {
        return Err(io_err("VLESS UUID 格式错误"));
    }
    let mut out = [0u8; 16];
    for i in 0..16 {
        let hi = hex_val(clean.as_bytes()[i * 2])?;
        let lo = hex_val(clean.as_bytes()[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn hex_val(b: u8) -> io::Result<u8> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(io_err("UUID 含非法字符")),
    }
}

/// 桥接层读到的错误要交回应用侧：直接记日志会让调用方看到「正常 EOF」，
/// 上层只能报「未返回数据」（gRPC 拒绝就是典型）。
#[derive(Clone, Default)]
struct BridgeError(Arc<Mutex<Option<io::Error>>>);

impl BridgeError {
    fn set(&self, err: io::Error) {
        *self.0.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
    }

    fn take(&self) -> Option<io::Error> {
        self.0.lock().unwrap_or_else(|e| e.into_inner()).take()
    }
}

struct VlessStream {
    inner: DuplexStream,
    error: BridgeError,
}

impl AsyncRead for VlessStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let can_read = buf.remaining() > 0;
        let result = Pin::new(&mut self.inner).poll_read(cx, buf);
        if can_read && matches!(result, Poll::Ready(Ok(()))) && before == buf.filled().len() {
            if let Some(err) = self.error.take() {
                return Poll::Ready(Err(err));
            }
        }
        result
    }
}

impl AsyncWrite for VlessStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

async fn bridge_stream(mut stream: BoxStream, pipe: DuplexStream, error: BridgeError) {
    let (mut sr, mut sw) = tokio::io::split(&mut stream);
    let (mut pr, mut pw) = tokio::io::split(pipe);
    let read_loop = async {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = sr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            pw.write_all(&buf[..n]).await?;
        }
        Ok::<(), io::Error>(())
    };
    let write_loop = async {
        let mut buf = vec![0u8; 16384];
        loop {
            let n = pr.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            sw.write_all(&buf[..n]).await?;
        }
        // 客户端写侧结束必须**传到传输层**：h2/gRPC 要看到 END_STREAM 才会
        // 把请求体判为完整，否则服务端一直等剩余字节，双方超时。
        sw.shutdown().await
    };
    tokio::pin!(read_loop);
    tokio::pin!(write_loop);
    // 半关闭语义：写侧先结束（客户端 FIN）时继续读完服务端响应，不能直接丢弃读侧。
    tokio::select! {
        r = &mut read_loop => {
            if let Err(e) = r {
                logging::warn("vless", format!("读失败 {}", e));
                error.set(e);
            }
        }
        r = &mut write_loop => {
            if let Err(e) = r { logging::warn("vless", format!("写失败 {}", e)); }
            if let Err(e) = read_loop.await {
                logging::warn("vless", format!("读失败 {}", e));
                error.set(e);
            }
        }
    }
}
