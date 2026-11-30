//! WireGuard 的 IP 隧道 → TCP 流适配。
//!
//! WireGuard 只有 peer 概念，没有连接。这里给每个节点起一个用户态 Interface，
//! 所有目标连接共享同一个 UDP socket、同一套传输密钥，靠内层 IP 的五元组区分；
//! 每个连接对应一个 smoltcp TCP socket，再桥接成 Mutex 之外的异步流。
//!
//! 关键约束：不能每个连接各自握手——服务端按 peer 公钥索引 endpoint，
//! 不同源端口的握手会互相顶掉，表现为「连上就断」。

use crate::config::Target;
use crate::outbound::{io_err, BoxStream};
use crate::proto::wireguard::{Session, WgParams};
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, Ipv4Address, Ipv6Address};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context as TaskCtx, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::sync::{mpsc, oneshot, Notify, OwnedSemaphorePermit, Semaphore};

/// 有活连接或有待发包时的轮询间隔。
const BUSY_MS: u64 = 1;
/// 完全空闲时的兜底轮询间隔；应用写入会用 Notify 立即唤醒，不靠这个 tick。
const IDLE_MS: u64 = 250;
/// 连接级兜底回收：正常长连接（SSE / WS 心跳）远用不到，只防协程泄漏。
const CONN_IDLE_SECS: u64 = 1800;
const RX_QUEUE_PKTS: usize = 64;
/// 应用 → 隧道的在途块上限。满了就让 poll_write 返回 Pending，
/// 靠 smoltcp 的 TCP 窗口把压力传回真实对端，而不是无界堆积撑爆内存。
const APP_QUEUE_CHUNKS: usize = 64;
/// 单块最大长度，保证 APP_QUEUE_CHUNKS 的上界可算（64 × 64KiB = 4MiB）。
const MAX_APP_CHUNK: usize = 64 * 1024;
/// WireGuard 建议在 120s 或消息数达阈值时换密钥，避免长连接在会话老化后失效。
const REKEY_SECS: u64 = 120;
/// txq 存包上限；满了说明链路严重拥塞，断开连接让上层重连。
const TX_QUEUE_PKTS: usize = 512;
/// 隧道空闲多久就自毁（换节点后旧隧道不该常驻）。
const TUNNEL_IDLE_SECS: u64 = 300;

/// 应用侧写入 → 隧道发送。非阻塞，满了就让上层背压。
struct AppReader {
    rx: mpsc::UnboundedReceiver<Vec<u8>>,
    buf: Vec<u8>,
    pos: usize,
}

impl AsyncRead for AppReader {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.buf.len() {
            let n = (self.buf.len() - self.pos).min(out.remaining());
            out.put_slice(&self.buf[self.pos..self.pos + n]);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => {
                let n = chunk.len().min(out.remaining());
                out.put_slice(&chunk[..n]);
                if n < chunk.len() {
                    self.buf = chunk;
                    self.pos = n;
                }
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

/// 隧道读出的数据 → 应用。
struct AppWriter {
    tx: mpsc::UnboundedSender<Vec<u8>>,
    /// 在途块许可：driver 取走一块归还一个，写满即背压。
    sem: Arc<Semaphore>,
    /// 等待中的许可请求：队列满了就挂起，把背压传给上游。
    waiting: Option<Pin<Box<dyn std::future::Future<
        Output = Result<OwnedSemaphorePermit, tokio::sync::AcquireError>,
    > + Send>>>,
    closed: Arc<AtomicBool>,
    /// 写入后立即唤醒 driver：否则要等轮询 tick 才组包，首字节延迟会被放大。
    notify: Arc<Notify>,
}

impl AsyncWrite for AppWriter {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut TaskCtx<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let me = self.as_mut().get_mut();
        if me.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io_err("WireGuard 隧道已关闭")));
        }
        if me.waiting.is_none() {
            match Arc::clone(&me.sem).try_acquire_owned() {
                Ok(p) => p.forget(),
                Err(tokio::sync::TryAcquireError::NoPermits) => {
                    me.waiting = Some(Box::pin(Arc::clone(&me.sem).acquire_owned()));
                }
                Err(tokio::sync::TryAcquireError::Closed) => {
                    return Poll::Ready(Err(io_err("WireGuard 隧道已关闭")));
                }
            }
        }
        if let Some(fut) = me.waiting.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Ready(Ok(p)) => {
                    p.forget();
                    me.waiting = None;
                }
                Poll::Ready(Err(_)) => {
                    return Poll::Ready(Err(io_err("WireGuard 隧道已关闭")));
                }
                Poll::Pending => return Poll::Pending,
            }
        }
        let n = data.len().min(MAX_APP_CHUNK);
        match me.tx.send(data[..n].to_vec()) {
            Ok(()) => {
                me.notify.notify_one();
                Poll::Ready(Ok(n))
            }
            Err(_) => Poll::Ready(Err(io_err("WireGuard 隧道已关闭"))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut TaskCtx<'_>) -> Poll<io::Result<()>> {
        self.closed.store(true, Ordering::Relaxed);
        Poll::Ready(Ok(()))
    }
}

struct PktRx {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
}

struct PktTx {
    queue: Arc<Mutex<VecDeque<Vec<u8>>>>,
    /// 队列满时置位，driver 下一轮会断开该隧道上的连接（继续丢包只会让内层 TCP 错乱）。
    congested: Arc<AtomicBool>,
}

impl RxToken for PktRx {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, f: F) -> R {
        let data = {
            let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
            q.pop_front()
        };
        f(&data.unwrap_or_default())
    }
}

impl TxToken for PktTx {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, f: F) -> R {
        let mut buf = vec![0u8; len];
        let r = f(&mut buf);
        let mut q = self.queue.lock().unwrap_or_else(|e| e.into_inner());
        if q.len() < TX_QUEUE_PKTS {
            q.push_back(buf);
        } else {
            // 不能静默丢：内层 TCP 会按残缺序列继续跑，表现为「能连但一直卡」。
            self.congested.store(true, Ordering::Relaxed);
        }
        r
    }
}

struct WgDevice {
    rx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    tx: Arc<Mutex<VecDeque<Vec<u8>>>>,
    congested: Arc<AtomicBool>,
    mtu: usize,
}

impl Device for WgDevice {
    type RxToken<'a> = PktRx;
    type TxToken<'a> = PktTx;

    fn receive(&mut self, _t: SmolInstant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let empty = {
            let q = self.rx.lock().unwrap_or_else(|e| e.into_inner());
            q.is_empty()
        };
        if empty {
            return None;
        }
        Some((
            PktRx { queue: self.rx.clone() },
            PktTx { queue: self.tx.clone(), congested: self.congested.clone() },
        ))
    }

    fn transmit(&mut self, _t: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PktTx { queue: self.tx.clone(), congested: self.congested.clone() })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        // 校验和交给内核算：smoltcp 的 software checksum 会覆盖我们填的值。
        caps.checksum = smoltcp::phy::ChecksumCapabilities::default();
        caps
    }
}

struct Conn {
    handle: SocketHandle,
    from_app: mpsc::UnboundedReceiver<Vec<u8>>,
    to_app: mpsc::UnboundedSender<Vec<u8>>,
    /// 与 AppWriter 共享的在途许可：块被隧道吃下（进了 socket 缓冲）才归还一个。
    sem: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    last_rx: Instant,
    /// 上次没塞进 socket 缓冲的尾巴。缓冲满是背压信号，不是错误：
    /// 留到下轮 ACK 腾出空间再送，绝不能丢（丢了内层 TCP 不会察觉，流就错了）。
    pending: Vec<u8>,
}

enum Cmd {
    Open(Target, oneshot::Sender<io::Result<(AppReader, AppWriter)>>),
}

struct Tunnel {
    cmd: mpsc::Sender<Cmd>,
}

/// 会话槽：rekey 时新会话顶上，旧会话再留一轮，用来接住切换瞬间在途的旧包。
struct Sessions {
    cur: Arc<Session>,
    prev: Option<Arc<Session>>,
}

impl Sessions {
    fn open(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if let Some(p) = self.cur.open(pkt) {
            return Some(p);
        }
        self.prev.as_ref().and_then(|s| s.open(pkt))
    }
}

static REGISTRY: Mutex<Option<HashMap<String, Weak<Tunnel>>>> = Mutex::new(None);

fn registry_get(key: &str) -> Option<Arc<Tunnel>> {
    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    let map = reg.as_mut()?;
    match map.get(key).and_then(|w| w.upgrade()) {
        Some(t) if !t.cmd.is_closed() => Some(t),
        _ => {
            map.remove(key);
            None
        }
    }
}

fn registry_put(key: String, t: &Arc<Tunnel>) {
    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    reg.get_or_insert_with(HashMap::new)
        .insert(key, Arc::downgrade(t));
}

fn registry_drop(key: &str) {
    let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = reg.as_mut() {
        map.remove(key);
    }
}

fn now_smol(base: Instant) -> SmolInstant {
    SmolInstant::from_micros(base.elapsed().as_micros() as i64)
}

/// 建连入口：同一节点（同服务端、同本地私钥）共享一条隧道。
///
/// 握手必须放在这里：如果调用方先建 socket、先握手、再查复用表，
/// 复用表就等于不存在——每来一个连接都先付一次完整握手的代价。
pub async fn connect(node: &crate::config::Node, target: Target) -> io::Result<BoxStream> {
    let params = crate::proto::wireguard::params(node)?;
    // 服务端按 peer 公钥索引 endpoint：公钥相同才能共用一条隧道。
    let key = format!("{}:{}:{}", node.server, node.port, params.local_public);
    if let Some(t) = registry_get(&key) {
        return request_open(&t, target).await;
    }

    let bind = if params.local_address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    };
    let sock = tokio::net::UdpSocket::bind(bind).await?;
    sock.connect((node.server.as_str(), node.port)).await?;
    // 首次握手前没有会话，期间到达的数据包无从解密，丢弃即可。
    let session = Arc::new(
        crate::proto::wireguard::handshake(
            &sock,
            &params.peer_public,
            &params.local_secret,
            params.psk,
            &mut Vec::new(),
        )
        .await?,
    );
    crate::logging::info("wireguard", format!("已连接 {}（握手完成）", node.label()));

    let (tx, rx) = mpsc::channel(64);
    let t = Arc::new(Tunnel { cmd: tx });
    // driver 必须自己持强引用：只放 Weak 进表的话，connect 一返回 Arc 就归零，
    // 表里的弱引用永远 upgrade 不到，表现就是「每次连接都重新握手」。
    let keep = Arc::clone(&t);
    let k = key.clone();
    tokio::spawn(async move {
        driver(sock, session, params, rx, k, keep).await;
    });
    registry_put(key, &t);
    request_open(&t, target).await
}

async fn request_open(t: &Tunnel, target: Target) -> io::Result<BoxStream> {
    let (reply, wait) = oneshot::channel();
    t.cmd
        .send(Cmd::Open(target, reply))
        .await
        .map_err(|_| io_err("WireGuard 隧道已关闭"))?;
    let (r, w) = wait.await.map_err(|_| io_err("WireGuard 隧道未响应"))??;
    Ok(Box::new(tokio::io::join(r, w)))
}

async fn driver(
    sock: tokio::net::UdpSocket,
    first_session: Arc<Session>,
    params: WgParams,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    key: String,
    _keep: Arc<Tunnel>,
) {
    let base = Instant::now();
    let notify = Arc::new(Notify::new());
    let rxq = Arc::new(Mutex::new(VecDeque::with_capacity(RX_QUEUE_PKTS)));
    let txq = Arc::new(Mutex::new(VecDeque::with_capacity(TX_QUEUE_PKTS)));
    let congested = Arc::new(AtomicBool::new(false));
    let mut device = WgDevice {
        rx: rxq.clone(),
        tx: txq.clone(),
        congested: congested.clone(),
        mtu: params.mtu,
    };
    let mut cfg = IfaceConfig::new(HardwareAddress::Ip);
    cfg.random_seed = rand::random();
    let mut iface = Interface::new(cfg, &mut device, now_smol(base));
    // /0 让所有目标都被当作 on-link：Medium::Ip 下不需要 ARP，
    // 少一层路由配置，也避免 WireGuard 内网网关地址因节点而异。
    // allowed-ips 的语义在 wireguard::connect 里已按目标分流，这里不再重复限制。
    iface.update_ip_addrs(|addrs| {
        let _ = addrs.push(IpCidr::new(IpAddress::from(params.local_address), 0));
    });

    let mut sessions = Sessions {
        cur: first_session,
        prev: None,
    };
    let mut rekey_at = Instant::now() + Duration::from_secs(REKEY_SECS);
    let mut last_active = Instant::now();

    let mut sockets = SocketSet::new(vec![]);
    let mut conns: Vec<Conn> = Vec::new();
    let mut buf = vec![0u8; 2048];
    let mut next_port: u16 = 40000 + (rand::random::<u16>() % 8000);
    // 出站时间戳：WireGuard 靠 25s 空包保活 NAT 映射，否则空闲后
    // 中间设备回收会话，应用侧表现为「放着不动就卡住」。
    let mut last_tx = Instant::now();

    loop {
        // 0) 拥塞：txq 满说明链路发不出去。继续丢包只会让内层 TCP 序列错乱，
        //    直接拆掉所有连接让上层重连，语义比静默丢包干净。
        if congested.swap(false, Ordering::Relaxed) {
            crate::logging::warn("wireguard", "隧道发送队列溢出，断开全部连接");
            for c in conns.drain(..) {
                sockets.remove(c.handle);
            }
        }

        // 0.5) rekey：WireGuard 要求定期换密钥，否则服务端会话老化后长连接必断。
        if Instant::now() >= rekey_at {
            let mut spill = Vec::new();
            match crate::proto::wireguard::handshake(
                &sock,
                &params.peer_public,
                &params.local_secret,
                params.psk,
                &mut spill,
            )
            .await
            {
                Ok(s) => {
                    sessions.prev = Some(std::mem::replace(&mut sessions.cur, Arc::new(s)));
                    rekey_at = Instant::now() + Duration::from_secs(REKEY_SECS);
                    crate::logging::info("wireguard", "会话密钥已轮换");
                }
                Err(e) => {
                    crate::logging::warn("wireguard", format!("重握手失败，稍后重试: {e}"));
                    rekey_at = Instant::now() + Duration::from_secs(15);
                }
            }
            // 等握手期间到达的下行数据回灌接收队列：成功后 prev 仍能解旧密钥的包。
            if !spill.is_empty() {
                let mut q = rxq.lock().unwrap_or_else(|e| e.into_inner());
                for pkt in spill {
                    if q.len() >= RX_QUEUE_PKTS {
                        break;
                    }
                    q.push_back(pkt);
                }
            }
            continue;
        }

        // 1) 新连接请求
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                Cmd::Open(target, reply) => {
                    let dst = match target.ip {
                        std::net::IpAddr::V4(v4) => {
                            let o = v4.octets();
                            IpAddress::Ipv4(Ipv4Address::new(o[0], o[1], o[2], o[3]))
                        }
                        std::net::IpAddr::V6(v6) => {
                            let o = v6.octets();
                            IpAddress::Ipv6(Ipv6Address::new(
                                u16::from_be_bytes([o[0], o[1]]),
                                u16::from_be_bytes([o[2], o[3]]),
                                u16::from_be_bytes([o[4], o[5]]),
                                u16::from_be_bytes([o[6], o[7]]),
                                u16::from_be_bytes([o[8], o[9]]),
                                u16::from_be_bytes([o[10], o[11]]),
                                u16::from_be_bytes([o[12], o[13]]),
                                u16::from_be_bytes([o[14], o[15]]),
                            ))
                        }
                    };
                    let src = IpAddress::from(params.local_address);
                    let port = next_port;
                    next_port = if next_port >= 60000 { 40000 } else { next_port + 1 };
                    let rx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                    let tx_buf = tcp::SocketBuffer::new(vec![0u8; 64 * 1024]);
                    let mut s = tcp::Socket::new(rx_buf, tx_buf);
                    let cx = iface.context();
                    let r = s.connect(cx, (dst, target.port), (src, port));
                    if let Err(e) = r {
                        let _ = reply.send(Err(io_err(format!("WireGuard 建立 TCP 失败: {e}"))));
                        continue;
                    }
                    let handle = sockets.add(s);
                    let (app_tx, app_rx) = mpsc::unbounded_channel();
                    let (tun_tx, tun_rx) = mpsc::unbounded_channel();
                    let closed = Arc::new(AtomicBool::new(false));
                    let sem = Arc::new(Semaphore::new(APP_QUEUE_CHUNKS));
                    conns.push(Conn {
                        handle,
                        from_app: app_rx,
                        to_app: tun_tx,
                        sem: sem.clone(),
                        closed: closed.clone(),
                        last_rx: Instant::now(),
                        pending: Vec::new(),
                    });
                    last_active = Instant::now();
                    let _ = reply.send(Ok((
                        AppReader { rx: tun_rx, buf: Vec::new(), pos: 0 },
                        AppWriter {
                            tx: app_tx,
                            sem,
                            waiting: None,
                            closed,
                            notify: notify.clone(),
                        },
                    )));
                }
            }
        }

        // 2) 驱动协议栈
        iface.poll(now_smol(base), &mut device, &mut sockets);

        // 3) 双向搬运
        let mut drop_idx = Vec::new();
        for (i, c) in conns.iter_mut().enumerate() {
            let s = sockets.get_mut::<tcp::Socket>(c.handle);
            // 隧道 → 应用
            while s.can_recv() {
                match s.recv(|data| {
                    let take = data.len();
                    (take, data.to_vec())
                }) {
                    Ok(data) if !data.is_empty() => {
                        c.last_rx = Instant::now();
                        // 应用侧读得太慢就别再往队列里灌，断开让它重连。
                        if c.to_app.send(data).is_err() {
                            drop_idx.push(i);
                            break;
                        }
                    }
                    _ => break,
                }
            }
            // 应用 → 隧道。socket 缓冲（64KiB）满了就停：等 ACK 腾出空间下轮再送。
            // 旧实现在这里直接拆连接（send_slice 返回 Err 被当成 0 字节写入），
            // 上传只要超过缓冲大小就必断；许可又在下行路径归还，纯上传 64 块后写端永久挂起。
            loop {
                if !c.pending.is_empty() {
                    let n = s.send_slice(&c.pending).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    c.pending.drain(..n);
                    if !c.pending.is_empty() {
                        break;
                    }
                }
                match c.from_app.try_recv() {
                    Ok(chunk) => {
                        // 块已离开队列，许可在此归还（AppWriter::poll_write 取走的是同一个）。
                        c.sem.add_permits(1);
                        let n = s.send_slice(&chunk).unwrap_or(0);
                        if n < chunk.len() {
                            c.pending.extend_from_slice(&chunk[n..]);
                            break;
                        }
                    }
                    Err(_) => break,
                }
            }
            if c.closed.load(Ordering::Relaxed) || s.state() == tcp::State::Closed {
                drop_idx.push(i);
            } else if c.last_rx.elapsed() > Duration::from_secs(CONN_IDLE_SECS) {
                drop_idx.push(i);
            }
        }
        drop_idx.sort_unstable();
        drop_idx.dedup();
        for i in drop_idx.into_iter().rev() {
            let c = conns.remove(i);
            sockets.remove(c.handle);
        }

        // 4) 隧道 → UDP
        loop {
            let pkt = {
                let mut q = txq.lock().unwrap_or_else(|e| e.into_inner());
                q.pop_front()
            };
            let Some(pkt) = pkt else { break };
            let sealed = sessions.cur.seal(&pkt);
            if sealed.is_empty() {
                continue;
            }
            if sock.try_send(&sealed).is_ok() {
                last_tx = Instant::now();
            }
        }

        // 4.5) 保活：有活跃连接且 25s 没出过包，就发一个空载荷数据包。
        if !conns.is_empty() && last_tx.elapsed() >= Duration::from_secs(25) {
            let sealed = sessions.cur.seal(&[]);
            if !sealed.is_empty() && sock.try_send(&sealed).is_ok() {
                last_tx = Instant::now();
            }
        }

        // 4.6) 长时间没有任何连接就自毁：否则换节点后旧隧道会常驻，越积越多。
        if conns.is_empty() && last_active.elapsed() > Duration::from_secs(TUNNEL_IDLE_SECS) {
            registry_drop(&key);
            return;
        }
        if !conns.is_empty() {
            last_active = Instant::now();
        }

        // 5) UDP → 隧道。WireGuard 本身没有事件通知：应用写入靠 Notify 唤醒，
        //    空闲时退到 250ms 兜底轮询，避免常态 1ms 空转白耗电。
        // 只有「确实还有包要发」或「刚有出站活动」时才用 1ms；静默 200ms 后退到 250ms。
        // 应用写入由 Notify 即时唤醒，降频不会拖慢首字节；TCP 重传最差晚 250ms 触发，
        // 相对 RTO（≥200ms）仍是同一量级。
        let busy = {
            let q = txq.lock().unwrap_or_else(|e| e.into_inner());
            !q.is_empty()
        } || last_tx.elapsed() < Duration::from_millis(200);
        let wait = Duration::from_millis(if busy { BUSY_MS } else { IDLE_MS });
        let recv = tokio::select! {
            // UdpSocket::recv 是 cancel-safe：被 select 取消不会丢已到的报文。
            r = sock.recv(&mut buf) => r,
            _ = notify.notified() => {
                // 应用刚写入：不取包，直接回到循环顶部组包发送。
                continue;
            }
            _ = tokio::time::sleep(wait) => {
                continue;
            }
        };
        match recv {
            Ok(n) => {
                if let Some(plain) = sessions.open(&buf[..n]) {
                    // 去掉填充：按内层 IP 头里的总长度截断。
                    let ip_len = inner_ip_len(&plain);
                    let body = &plain[..ip_len.min(plain.len())];
                    if !body.is_empty() {
                        let mut q = rxq.lock().unwrap_or_else(|e| e.into_inner());
                        if q.len() < RX_QUEUE_PKTS {
                            q.push_back(body.to_vec());
                        }
                    }
                }
            }
            Err(e) => {
                crate::logging::warn("wireguard", format!("隧道接收失败: {e}"));
                registry_drop(&key);
                return;
            }
        }
    }
}

fn inner_ip_len(pkt: &[u8]) -> usize {
    if pkt.is_empty() {
        return 0;
    }
    match pkt[0] >> 4 {
        4 if pkt.len() >= 20 => u16::from_be_bytes([pkt[2], pkt[3]]) as usize,
        6 if pkt.len() >= 40 => u16::from_be_bytes([pkt[4], pkt[5]]) as usize + 40,
        _ => pkt.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn registry_drops_entry_when_tunnel_is_released() {
        // 复用表只能弱引用：强引用在 driver 手里，driver 一退出表项就该失效，
        // 否则下次连接会拿到一条已经死掉的隧道。
        let (tx, _rx) = mpsc::channel::<Cmd>(1);
        let t = Arc::new(Tunnel { cmd: tx });
        registry_put("k1".into(), &t);
        assert!(registry_get("k1").is_some(), "活着的时候必须能复用");
        drop(t);
        assert!(registry_get("k1").is_none(), "释放后必须查不到，触发重新握手");
    }

    #[test]
    fn inner_length_strips_padding() {
        let mut v4 = vec![0u8; 40];
        v4[0] = 0x45;
        v4[2..4].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(inner_ip_len(&v4), 20, "IPv4 按总长度字段截断");

        let mut v6 = vec![0u8; 64];
        v6[0] = 0x60;
        v6[4..6].copy_from_slice(&20u16.to_be_bytes());
        assert_eq!(inner_ip_len(&v6), 60, "IPv6 是载荷长度 + 40");
    }

    #[test]
    fn unknown_version_falls_back_to_full_slice() {
        let pkt = vec![0u8; 17];
        assert_eq!(inner_ip_len(&pkt), 17);
        assert_eq!(inner_ip_len(&[]), 0);
    }
}
