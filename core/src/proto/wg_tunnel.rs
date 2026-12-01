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
        // 半关闭：只表示「应用不再写」，下行还要继续收。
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
    /// 下行管道。服务端先发 FIN 时摘成 None —— drop 掉发送端，
    /// AppReader 侧的 recv 立刻返回 None，应用才读得到 EOF。
    to_app: Option<mpsc::UnboundedSender<Vec<u8>>>,
    /// 与 AppWriter 共享的在途许可：块被隧道吃下（进了 socket 缓冲）才归还一个。
    sem: Arc<Semaphore>,
    closed: Arc<AtomicBool>,
    last_rx: Instant,
    /// 上次没塞进 socket 缓冲的尾巴。缓冲满是背压信号，不是错误：
    /// 留到下轮 ACK 腾出空间再送，绝不能丢（丢了内层 TCP 不会察觉，流就错了）。
    pending: Vec<u8>,
    /// 应用只关了写侧（TCP 半关闭）。此时仍要收服务端的剩余响应，
    /// 直接拆连接会丢上传尾部或让上层收到空响应。
    write_closed: bool,
    /// 下行 EOF 已通知过应用（对端 FIN 且缓冲读空）。
    eof: bool,
}

enum Cmd {
    Open(Target, oneshot::Sender<io::Result<(AppReader, AppWriter)>>),
    /// VPN 停止时由 shutdown_all 下发：driver 立即退出并摘掉注册表，
    /// 旧隧道不能在空闲回收前继续 rekey/保活发包。
    Close,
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
/// 建隧道串行化：get → 握手 → put 之间有 await，并发首连会各自握手。
/// 服务端按 peer 公钥索引 endpoint，多个源端口互相顶掉，表现为「刚连上就断」。
/// 同一节点的并发首连合并表：一次建隧道尝试（含失败结果）由 flight 共享。
static FLIGHTS: std::sync::Mutex<Option<HashMap<String, Arc<Flight>>>> = std::sync::Mutex::new(None);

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

/// VPN 停止：通知所有活着的隧道退出并清空复用表。
/// 不调用的话，常驻 runtime 会让旧隧道在空闲回收前继续 rekey，
/// 有残留连接时还会发保活包——VPN 已断开，节点上却仍有我们的流量。
pub fn shutdown_all() {
    let tunnels: Vec<Arc<Tunnel>> = {
        let mut reg = REGISTRY.lock().unwrap_or_else(|e| e.into_inner());
        let Some(mut map) = reg.take() else { return };
        map.drain().filter_map(|(_, w)| w.upgrade()).collect()
    };
    for t in tunnels {
        let _ = t.cmd.try_send(Cmd::Close);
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
    // 同一节点的并发首连合并成一次尝试：成功与**失败**都共享。
    // 只共享成功不够 —— 无人应答时每个等待者都会各自重新握手 5s，
    // 6 个并发就是 30s，并且把发出的握手包放大成 N 倍。
    let (flight, owner) = flight_claim(&key);
    if owner {
        let f = Arc::clone(&flight);
        let n = node.clone();
        let p = params.clone();
        let k = key.clone();
        let key_for_release = key.clone();
        // 建连放常驻 runtime：发起者（如测速的临时 runtime）被取消时
        // 握手仍然推进到底，等待者不会各自重发一次。
        wg_runtime().spawn(async move {
            let r = build_tunnel(&n, &p, k).await;
            let _ = f.cell.set(r);
            f.done.notify_waiters();
            // 登记由建连任务在完成时自己摘掉：等待者可能已全部超时/取消，
            // 靠等待者清理会把上一次的结果（含失败）留在表里给下一批请求。
            // 同批等待者持有 Arc，仍能读到这次结果；新请求重新发起尝试。
            flight_release(&key_for_release, &f);
        });
    }
    let outcome = flight_wait(&flight).await;
    match outcome {
        Ok(t) => request_open(&t, target).await,
        Err(e) => Err(io_err(e)),
    }
}

/// WireGuard 隧道专用常驻运行时。driver 与建连任务必须活过调用方：
/// 测速用的是临时 Tokio 运行时，`block_on` 返回即整棵树 drop；隧道任务
/// 跟着死掉后，全局表里那条隧道还被 VPN 流量复用，表现就是
/// 「手动测速一次，正在用的 WireGuard 就断了」。
fn wg_runtime() -> &'static tokio::runtime::Runtime {
    static RT: std::sync::OnceLock<tokio::runtime::Runtime> = std::sync::OnceLock::new();
    RT.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("nanmen-wg")
            .build()
            .expect("WireGuard runtime 创建失败")
    })
}

/// 一次「建隧道尝试」的共享单元：`Ok` 是已注册的隧道，`Err` 是失败原因文本。
/// 建连任务独立 spawn 到常驻 runtime，发起请求被取消也不会中断握手；
/// 等待者靠 `done` 唤醒，拿到的始终是同一个结果。
struct Flight {
    cell: tokio::sync::OnceCell<Result<Arc<Tunnel>, String>>,
    done: tokio::sync::Notify,
}

async fn flight_wait(f: &Flight) -> Result<Arc<Tunnel>, String> {
    loop {
        if let Some(v) = f.cell.get() {
            return v.clone();
        }
        // 先注册再复查，避免 set 与 await 之间丢通知。
        let notified = f.done.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if let Some(v) = f.cell.get() {
            return v.clone();
        }
        notified.await;
    }
}

fn flight_claim(key: &str) -> (Arc<Flight>, bool) {
    let mut g = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
    let map = g.get_or_insert_with(HashMap::new);
    if let Some(f) = map.get(key) {
        return (Arc::clone(f), false);
    }
    let f = Arc::new(Flight {
        cell: tokio::sync::OnceCell::new(),
        done: tokio::sync::Notify::new(),
    });
    map.insert(key.to_string(), Arc::clone(&f));
    (f, true)
}

fn flight_release(key: &str, done: &Arc<Flight>) {
    let mut g = FLIGHTS.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(map) = g.as_mut() {
        // 只摘自己参与的那次尝试：期间可能已有新请求建了新的 flight。
        if map.get(key).map_or(false, |f| Arc::ptr_eq(f, done)) {
            map.remove(key);
        }
    }
}

/// 外层 UDP 本地绑定：只看**服务端端点**的地址族。
/// 早期按内层地址选：节点内层有 IPv4 就绑 v4 socket，服务端只有 AAAA 时
/// 直接跨族失败（本机 UDP socket 可复现）。内层双栈与该选择无关。
fn local_bind_for(dest: std::net::SocketAddr) -> &'static str {
    if dest.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    }
}

/// 真正建隧道：只由 flight 的第一个调用者执行一次，其余并发者等同一结果。
async fn build_tunnel(
    node: &crate::config::Node,
    params: &crate::proto::wireguard::WgParams,
    key: String,
) -> Result<Arc<Tunnel>, String> {
    // 查表与登记是两步：前一个请求刚建好、把 flight 摘掉之后，本请求才
    // claim 到新的 flight；这里先再查一次全局表，避免「隧道已存在又握手一遍」。
    if let Some(t) = registry_get(&key) {
        return Ok(t);
    }
    // 外层 UDP 的地址族必须跟**服务端端点**一致，不能看内层地址：
    // 节点内层配了 IPv4 而服务端只有 AAAA 时，绑 v4 socket 发 v6 包必然失败
    // （跨地址族 connect/send 直接报错）。反过来同理。
    let dest = tokio::net::lookup_host((node.server.as_str(), node.port))
        .await
        .map_err(|e| format!("WireGuard 服务端地址解析失败: {e}"))?
        .next()
        .ok_or_else(|| format!("WireGuard 服务端地址解析为空: {}", node.server))?;
    let bind = local_bind_for(dest);
    let sock = tokio::net::UdpSocket::bind(bind)
        .await
        .map_err(|e| format!("WireGuard 本地 UDP 绑定失败（{bind}）: {e}"))?;
    sock.connect(dest)
        .await
        .map_err(|e| format!("WireGuard 连接服务端 {dest} 失败: {e}"))?;
    // 首次握手前没有会话，期间到达的数据包无从解密，丢弃即可。
    let session = Arc::new(
        crate::proto::wireguard::handshake(
            &sock,
            &params.peer_public,
            &params.local_secret,
            params.psk,
            &mut Vec::new(),
        )
        .await
        .map_err(|e| e.to_string())?,
    );
    crate::logging::info("wireguard", format!("已连接 {}（握手完成）", node.label()));

    let (tx, rx) = mpsc::channel(64);
    let t = Arc::new(Tunnel { cmd: tx });
    // driver 必须自己持强引用：只放 Weak 进表的话，connect 一返回 Arc 就归零，
    // 表里的弱引用永远 upgrade 不到，表现就是「每次连接都重新握手」。
    let keep = Arc::clone(&t);
    let k = key.clone();
    let p = params.clone();
    wg_runtime().spawn(async move {
        driver(sock, session, p, rx, k, keep).await;
    });
    registry_put(key, &t);
    Ok(t)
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
    driver_with(sock, first_session, params, cmd_rx, key, _keep, TUNNEL_IDLE_SECS).await
}

async fn driver_with(
    sock: tokio::net::UdpSocket,
    first_session: Arc<Session>,
    params: WgParams,
    mut cmd_rx: mpsc::Receiver<Cmd>,
    key: String,
    _keep: Arc<Tunnel>,
    idle_secs: u64,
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
        // 双栈时两个地址都要挂上：只挂 v4 会让 v6 目标找不到源地址。
        for a in &params.local_addresses {
            if addrs.push(IpCidr::new(IpAddress::from(*a), 0)).is_err() {
                crate::logging::warn(
                    "wireguard",
                    format!("内层地址 {} 未装上（地址槽位已满）", a),
                );
            }
        }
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
            // 等握手期间到达的下行数据回灌接收队列。
            // 必须先解密再去填充：rxq 是 smoltcp 的**明文 IP 队列**，
            // 直接塞 WireGuard 密文会让协议栈解析出垃圾包头，长连接换密钥时卡顿/重传。
            if !spill.is_empty() {
                let mut q = rxq.lock().unwrap_or_else(|e| e.into_inner());
                for pkt in spill {
                    if q.len() >= RX_QUEUE_PKTS {
                        break;
                    }
                    if let Some(plain) = sessions.open(&pkt) {
                        let ip_len = inner_ip_len(&plain);
                        let body = &plain[..ip_len.min(plain.len())];
                        if !body.is_empty() {
                            q.push_back(body.to_vec());
                        }
                    }
                }
            }
            continue;
        }

        // 1) 新连接请求
        while let Ok(cmd) = cmd_rx.try_recv() {
            match cmd {
                Cmd::Close => {
                    registry_drop(&key);
                    return;
                }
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
                    // 源地址必须与目标同族，否则 smoltcp 直接返回不可达。
                    let src = match dst {
                        IpAddress::Ipv4(_) => params
                            .local_addresses
                            .iter()
                            .find(|a| a.is_ipv4())
                            .copied()
                            .unwrap_or(params.local_addresses[0]),
                        IpAddress::Ipv6(_) => match params.local_addresses.iter().find(|a| a.is_ipv6()) {
                            Some(a) => *a,
                            None => {
                                let _ = reply.send(Err(io_err(
                                    "该节点没有配置 IPv6 内层地址，无法连接 IPv6 目标",
                                )));
                                continue;
                            }
                        },
                    };
                    let src = IpAddress::from(src);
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
                        to_app: Some(tun_tx),
                        sem: sem.clone(),
                        closed: closed.clone(),
                        last_rx: Instant::now(),
                        pending: Vec::new(),
                        write_closed: false,
                        eof: false,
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
            while c.to_app.is_some() && s.can_recv() {
                match s.recv(|data| {
                    let take = data.len();
                    (take, data.to_vec())
                }) {
                    Ok(data) if !data.is_empty() => {
                        c.last_rx = Instant::now();
                        // 应用侧读得太慢就别再往队列里灌，断开让它重连。
                        let dead = match c.to_app.as_ref() {
                            Some(tx) => tx.send(data).is_err(),
                            None => true,
                        };
                        if dead {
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
            // 应用关闭写侧：把已排队的数据发完后发 FIN，进入半关闭；
            // 不能立刻拆 socket，否则服务端剩余响应收不到。
            if c.closed.load(Ordering::Relaxed) && !c.write_closed {
                if c.pending.is_empty() && c.from_app.is_empty() {
                    s.close();
                    c.write_closed = true;
                }
            }
            loop {
                if c.write_closed {
                    break;
                }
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
            // 对端先 FIN：CloseWait/LastAck 且接收缓冲已空，就说明不会再有数据。
            // 此时若不主动给 EOF，应用会一直阻塞读 —— 依赖「对端关连接」判断
            // 响应结束的请求（HTTP/1.0、部分 gRPC 流）会拖到空闲超时才结束。
            if !c.eof
                && !s.can_recv()
                && matches!(
                    s.state(),
                    tcp::State::CloseWait | tcp::State::LastAck | tcp::State::Closed | tcp::State::TimeWait
                )
            {
                c.eof = true;
                c.to_app = None;
            }
            // 只有协议栈真正 Closed（双向都完）才移除；半关闭要留着收下行。
            if s.state() == tcp::State::Closed || s.state() == tcp::State::TimeWait {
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
        if conns.is_empty() && last_active.elapsed() > Duration::from_secs(idle_secs) {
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

    /// 直接起 driver（不走握手），验证「无连接时应当自毁」这条生命周期。
    /// 这是上一版没测到的盲区：4.1.1 里 last_active 每轮都被刷新，隧道永不退出。
    #[tokio::test]
    async fn idle_tunnel_exits_and_clears_registry() {
        // 用 driver_with 注入 1s 阈值，不必等 300s
        let peer = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let sock = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        sock.connect(peer.local_addr().unwrap()).await.unwrap();

        let sess = Arc::new(crate::proto::wireguard::test_session([9u8; 32], [10u8; 32]));
        let params = WgParams {
            peer_public: x25519_dalek::PublicKey::from([1u8; 32]),
            local_secret: x25519_dalek::StaticSecret::from([2u8; 32]),
            local_addresses: vec!["10.8.0.2".parse().unwrap()],
            mtu: 1420,
            psk: None,
            local_public: "probe".into(),
            allowed: Vec::new(),
        };
        let (tx, rx) = mpsc::channel::<Cmd>(4);
        let t = Arc::new(Tunnel { cmd: tx });
        registry_put("idle-probe".into(), &t);
        let keep = Arc::clone(&t);
        drop(t);
        let h = tokio::spawn(async move {
            driver_with(sock, sess, params, rx, "idle-probe".into(), keep, 1).await;
        });

        // 没有任何连接，driver 必须在有限时间内自己退出并清掉注册表。
        let r = tokio::time::timeout(Duration::from_secs(20), h).await;
        assert!(r.is_ok(), "空闲隧道没有退出：driver 仍在常驻（每轮刷新 last_active 的回归）");
        assert!(registry_get("idle-probe").is_none(), "退出后必须清掉注册表项");
    }

    /// 并发首次 connect 必须只握手一次：服务端按 peer 公钥索引 endpoint，
    /// 两个源端口各自握手会互相顶掉，表现为「刚连上就断」。
    #[test]
    fn outer_udp_family_follows_server_endpoint() {
        // 外层绑定必须跟服务端端点一致：节点内层配 IPv4、服务端是 IPv6 的
        // 典型双栈节点，旧实现会绑 0.0.0.0 然后连 v6 直接失败。
        let v4: std::net::SocketAddr = "1.1.1.1:51820".parse().unwrap();
        let v6: std::net::SocketAddr = "[2606:4700:4700::1111]:51820".parse().unwrap();
        assert_eq!(local_bind_for(v4), "0.0.0.0:0");
        assert_eq!(local_bind_for(v6), "[::]:0");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_first_connect_shares_one_failed_handshake() {
        use std::sync::atomic::{AtomicUsize, Ordering as AO};
        // 只收不回的 responder：socket 全程保持监听，内核不会回 ICMP port
        // unreachable，每次握手都必须等满 5s 超时才失败。串行重试的实现会
        // 跑 6×5s=30s、并发 6 个 initiation，两个断言都会红。
        // 旧版测试在断言前 abort 了 collector，后续 connect 立刻拿到
        // Connection refused，「串行重试」被伪装成 5s 完成、只发 1 个包。
        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let h2 = hits.clone();
        let collector = tokio::spawn(async move {
            let mut b = [0u8; 2048];
            // 不按「静默 3s」退出：串行实现里相邻两次握手正好隔 5s，
            // 3s 静默窗口会把后续握手全漏掉，让断言恒真。
            let deadline = tokio::time::Instant::now() + Duration::from_secs(45);
            loop {
                let left = deadline.saturating_duration_since(tokio::time::Instant::now());
                if left.is_zero() {
                    break;
                }
                match tokio::time::timeout(left, srv.recv_from(&mut b)).await {
                    Ok(Ok((n, _))) => {
                        if n >= 4 && u32::from_le_bytes(b[..4].try_into().unwrap()) == 1 {
                            h2.fetch_add(1, AO::SeqCst);
                        }
                    }
                    _ => break,
                }
            }
        });
        let mut node = crate::config::Node::default();
        node.kind = "wireguard".into();
        node.server = addr.ip().to_string();
        node.port = addr.port();
        node.password = Some(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [5u8;32]));
        node.reality_public_key = Some(base64::Engine::encode(&base64::engine::general_purpose::STANDARD, [9u8;32]));
        node.ws_host = Some("10.0.0.2/32".into());
        let mut tasks = Vec::new();
        let t0 = std::time::Instant::now();
        for _ in 0..6 {
            let n = node.clone();
            tasks.push(tokio::spawn(async move {
                let t = Target { ip: "1.1.1.1".parse().unwrap(), port: 443, domain: None };
                connect(&n, t).await.err().map(|e| e.to_string())
            }));
        }
        let mut errs = Vec::new();
        for t in tasks {
            errs.push(t.await.expect("任务不该 panic"));
        }
        let elapsed = t0.elapsed();
        collector.abort();

        // 1) 同一节点的并发首连只允许一次握手：失败结果也必须共享。
        let n = hits.load(AO::SeqCst);
        assert_eq!(n, 1, "6 个并发首连发出了 {} 次握手，失败结果没有共享", n);
        // 2) 共用同一次尝试：总耗时应约等于一次握手超时，各自重试会是 6 倍。
        assert!(
            elapsed < Duration::from_secs(12),
            "6 个并发首连耗时 {:?}，接近 6×5s，说明失败后各自重新握手",
            elapsed
        );
        // 3) 每个请求都拿到同一类失败结果，而不是有的被静默吞掉。
        for (i, e) in errs.iter().enumerate() {
            let msg = e.as_deref().expect("无人应答时应当返回错误");
            assert!(msg.contains("握手"), "第 {} 个请求的错误不像握手失败: {}", i, msg);
        }
    }

    /// 极简服务端 TCP：只认 SYN / 带数据的 ACK，回 200 后 FIN。
    /// 用来验证「6 个请求真的都从同一条隧道拿到了响应」，
    /// 而不只是「握手没发第二次」这种失败路径。
    struct MiniTcp {
        conns: std::collections::HashMap<u16, MiniConn>,
        done: usize,
    }

    struct MiniConn {
        their_seq: u32,
        our_seq: u32,
        sent: bool,
        closed: bool,
    }

    impl MiniTcp {
        fn new() -> Self {
            MiniTcp { conns: Default::default(), done: 0 }
        }

        fn handle(&mut self, ip: &[u8]) -> Vec<Vec<u8>> {
            let mut out = Vec::new();
            if ip.len() < 40 || ip[0] >> 4 != 4 || ip[9] != 6 {
                return out;
            }
            let ihl = ((ip[0] & 0x0f) as usize) * 4;
            let total = u16::from_be_bytes([ip[2], ip[3]]) as usize;
            if ihl < 20 || total < ihl + 20 || total > ip.len() {
                return out;
            }
            let src = [ip[12], ip[13], ip[14], ip[15]];
            let dst = [ip[16], ip[17], ip[18], ip[19]];
            let tcp = &ip[ihl..total];
            let sport = u16::from_be_bytes([tcp[0], tcp[1]]);
            let dport = u16::from_be_bytes([tcp[2], tcp[3]]);
            let seq = u32::from_be_bytes([tcp[4], tcp[5], tcp[6], tcp[7]]);
            let doff = ((tcp[12] >> 4) as usize) * 4;
            if doff < 20 || tcp.len() < doff {
                return out;
            }
            let flags = tcp[13];
            let payload = &tcp[doff..];

            const FIN: u8 = 0x01;
            const SYN: u8 = 0x02;
            const PSH: u8 = 0x08;
            const ACK: u8 = 0x10;

            if flags & SYN != 0 && flags & ACK == 0 {
                // SYN → SYN-ACK
                let our_seq = 0x1000_0000u32.wrapping_add(sport as u32);
                self.conns.insert(
                    sport,
                    MiniConn { their_seq: seq.wrapping_add(1), our_seq: our_seq.wrapping_add(1), sent: false, closed: false },
                );
                out.push(build_segment(
                    dst, src, dport, sport, our_seq, seq.wrapping_add(1), SYN | ACK, &[],
                ));
                return out;
            }

            let Some(conn) = self.conns.get_mut(&sport) else {
                return out;
            };
            if flags & FIN != 0 {
                conn.closed = true;
                if conn.sent {
                    self.done += 1;
                }
                return out;
            }
            if payload.is_empty() || conn.sent {
                return out;
            }
            // 收到请求：ACK + 响应 + FIN
            conn.their_seq = seq.wrapping_add(payload.len() as u32);
            let body = b"HTTP/1.0 200 OK\r\nContent-Length: 2\r\n\r\nOK";
            out.push(build_segment(
                dst, src, dport, sport, conn.our_seq, conn.their_seq, ACK, &[],
            ));
            let data_seq = conn.our_seq;
            out.push(build_segment(
                dst, src, dport, sport, data_seq, conn.their_seq, PSH | ACK, body,
            ));
            out.push(build_segment(
                dst, src, dport, sport, data_seq.wrapping_add(body.len() as u32), conn.their_seq, FIN | ACK, &[],
            ));
            conn.our_seq = data_seq.wrapping_add(body.len() as u32).wrapping_add(1);
            conn.sent = true;
            out
        }
    }

    fn checksum(data: &[u8]) -> u16 {
        let mut sum = 0u32;
        let mut i = 0;
        while i + 1 < data.len() {
            sum += ((data[i] as u32) << 8) | data[i + 1] as u32;
            i += 2;
        }
        if i < data.len() {
            sum += (data[i] as u32) << 8;
        }
        while sum >> 16 != 0 {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        !(sum as u16)
    }

    fn build_segment(
        src: [u8; 4],
        dst: [u8; 4],
        sport: u16,
        dport: u16,
        seq: u32,
        ack: u32,
        flags: u8,
        payload: &[u8],
    ) -> Vec<u8> {
        let total = 20 + 20 + payload.len();
        let mut pkt = vec![0u8; total];
        pkt[0] = 0x45;
        pkt[1] = 0;
        pkt[2..4].copy_from_slice(&(total as u16).to_be_bytes());
        pkt[4..6].copy_from_slice(&0x1234u16.to_be_bytes());
        pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
        pkt[8] = 64;
        pkt[9] = 6;
        pkt[12..16].copy_from_slice(&src);
        pkt[16..20].copy_from_slice(&dst);
        let ip_sum = checksum(&pkt[..20]);
        pkt[10..12].copy_from_slice(&ip_sum.to_be_bytes());

        let t = &mut pkt[20..];
        t[0..2].copy_from_slice(&sport.to_be_bytes());
        t[2..4].copy_from_slice(&dport.to_be_bytes());
        t[4..8].copy_from_slice(&seq.to_be_bytes());
        t[8..12].copy_from_slice(&ack.to_be_bytes());
        t[12] = 5 << 4;
        t[13] = flags;
        t[14..16].copy_from_slice(&64240u16.to_be_bytes());
        t[20..].copy_from_slice(payload);

        // 伪头 + TCP 段求校验和
        let mut pseudo = Vec::with_capacity(12 + 20 + payload.len());
        pseudo.extend_from_slice(&src);
        pseudo.extend_from_slice(&dst);
        pseudo.push(0);
        pseudo.push(6);
        pseudo.extend_from_slice(&((20 + payload.len()) as u16).to_be_bytes());
        pseudo.extend_from_slice(&pkt[20..]);
        let sum = checksum(&pseudo);
        pkt[36..38].copy_from_slice(&sum.to_be_bytes());
        pkt
    }

    #[tokio::test]
    async fn concurrent_first_connect_all_succeed_on_one_tunnel() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let srv = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let addr = srv.local_addr().unwrap();
        let responder = Arc::new(crate::proto::wireguard::TestResponder::new(
            [9u8; 32],
            [0x11, 0x22, 0x33, 0x44],
        ));
        let peer = responder.public();

        let inits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let inits_server = inits.clone();

        let server = tokio::spawn(async move {
            let mut buf = [0u8; 2048];
            let mut session: Option<crate::proto::wireguard::Session> = None;
            let mut tcp = MiniTcp::new();
            loop {
                let Ok((n, from)) = srv.recv_from(&mut buf).await else { break };
                if n < 4 {
                    continue;
                }
                match u32::from_le_bytes(buf[..4].try_into().unwrap()) {
                    1 => {
                        inits_server.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                        if let Ok((resp, s)) = responder.respond(&buf[..n], None) {
                            let _ = srv.send_to(&resp, from).await;
                            session = Some(s);
                        }
                    }
                    4 => {
                        let Some(s) = session.as_ref() else { continue };
                        let Some(inner) = s.open(&buf[..n]) else { continue };
                        for reply in tcp.handle(&inner) {
                            let sealed = s.seal(&reply);
                            if !sealed.is_empty() {
                                let _ = srv.send_to(&sealed, from).await;
                            }
                        }
                    }
                    _ => {}
                }
            }
        });

        let mut node = crate::config::Node::default();
        node.kind = "wireguard".into();
        node.server = addr.ip().to_string();
        node.port = addr.port();
        node.password = Some(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            [5u8; 32],
        ));
        node.reality_public_key = Some(base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            peer.as_bytes(),
        ));
        node.ws_host = Some("10.0.0.2/32".into());

        let mut tasks = Vec::new();
        for _ in 0..6 {
            let n = node.clone();
            tasks.push(tokio::spawn(async move {
                let target = Target {
                    ip: "1.1.1.1".parse().unwrap(),
                    port: 80,
                    domain: None,
                };
                let mut stream = connect(&n, target).await?;
                stream.write_all(b"GET / HTTP/1.0\r\nHost: example.com\r\n\r\n").await?;
                let mut body = Vec::new();
                // 服务端回 200 + FIN：读到 EOF 就应该拿到完整响应。
                tokio::time::timeout(Duration::from_secs(15), stream.read_to_end(&mut body))
                    .await
                    .map_err(|_| io_err("等响应超时（半关闭没把 EOF 送到应用）"))??;
                Ok::<Vec<u8>, std::io::Error>(body)
            }));
        }

        let mut ok = 0;
        for t in tasks {
            let body = t.await.expect("任务不该 panic").expect("6 个并发请求都应成功");
            assert!(
                body.starts_with(b"HTTP/1.0 200"),
                "响应内容不对: {}",
                String::from_utf8_lossy(&body[..body.len().min(40)])
            );
            ok += 1;
        }
        server.abort();

        assert_eq!(ok, 6, "应有 6 个请求拿到响应");
        assert_eq!(
            inits.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "6 个并发请求必须共用同一条隧道，只握手一次"
        );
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
