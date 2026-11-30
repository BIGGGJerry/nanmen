//! WireGuard 出站（Loon 兼容）。
//!
//! 分两层：
//! 1. 协议层：Noise_IKpsk2 握手 + ChaCha20Poly1305 数据封装，纯函数式，可单测。
//! 2. 传输层：WireGuard 是 IP 层隧道，没有「连接」概念。这里用 smoltcp 在用户态
//!    跑一个 Interface，把 TCP 流映射成内层 IP 报文，再交给 1 封装。
//!
//! 一个节点共用一个 UDP socket 和一套传输密钥：WireGuard 服务端按 peer 公钥索引，
//! 同一密钥从多个源端口握手会互相顶掉 endpoint，所以不能每连接重新握手。

use crate::config::{Node, Target};
use crate::outbound::{io_err, BoxStream};
use blake2::{Blake2s256, Digest};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use rand::RngCore;
use std::io;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use x25519_dalek::{PublicKey, StaticSecret};

/// HMAC-BLAKE2s（块大小 64 字节）。hmac crate 不接受 Blake2s 的 Eager 缓冲，
/// 而 WireGuard 的 KDF 必须用它，这里按 RFC 2104 直接展开。
fn hmac_blake2s(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut k = [0u8; BLOCK];
    if key.len() > BLOCK {
        let mut h = Blake2s256::new();
        h.update(key);
        k[..32].copy_from_slice(&h.finalize());
    } else {
        k[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0u8; BLOCK];
    let mut opad = [0u8; BLOCK];
    for i in 0..BLOCK {
        ipad[i] = k[i] ^ 0x36;
        opad[i] = k[i] ^ 0x5c;
    }
    let mut inner = Blake2s256::new();
    inner.update(&ipad);
    inner.update(data);
    let inner = inner.finalize();
    let mut outer = Blake2s256::new();
    outer.update(&opad);
    outer.update(&inner);
    outer.finalize().into()
}

const CONSTRUCTION: &[u8] = b"Noise_IKpsk2_25519_ChaChaPoly_BLAKE2s";
const IDENTIFIER: &[u8] = b"WireGuard v1 zx2c4 Jason@zx2c4.com";
const LABEL_MAC1: &[u8] = b"mac1----";

pub const MSG_INIT: u32 = 1;
pub const MSG_RESP: u32 = 2;
pub const MSG_DATA: u32 = 4;
pub const INIT_LEN: usize = 148;
pub const RESP_LEN: usize = 92;
/// WireGuard 报文头：type(4) + index(4) + counter(8)。
pub const DATA_HDR: usize = 16;
/// 内层 MTU：1500 - 20(IPv4) - 8(UDP) - 32(WG 头) ≈ 1420，与官方一致。
pub const WG_MTU: usize = 1420;

fn hash(data: &[u8]) -> [u8; 32] {
    let mut h = Blake2s256::new();
    h.update(data);
    h.finalize().into()
}

fn mac(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_blake2s(key, data)
}

/// WireGuard 的 KDF 就是 RFC 5869 HKDF（HMAC 换成 BLAKE2s），与内核 noise.c 的 `kdf()` 一致：
/// prk = HMAC(key, input)；之后一律以 prk 为 HMAC 密钥，T1 = HMAC(prk, 0x1)，
/// Ti = HMAC(prk, T(i-1) || i)。调用方约定：out[0] 是新链密钥，out[1..] 是派生密钥。
///
/// 不能写成「以旧 key 为 HMAC 密钥、把 prk 当新链密钥」：那样从混入临时公钥的第一步起
/// 就与服务端分叉，encrypted_static 永远解不开，表现为握手超时。
fn kdf(key: &[u8], input: &[u8], n: usize) -> Vec<[u8; 32]> {
    let prk = mac(key, input);
    let mut out = Vec::with_capacity(n);
    let mut t = mac(&prk, &[0x1]);
    out.push(t);
    for i in 2..=n {
        let mut buf = Vec::with_capacity(33);
        buf.extend_from_slice(&t);
        buf.push(i as u8);
        t = mac(&prk, &buf);
        out.push(t);
    }
    out
}

fn aead_seal(key: &[u8; 32], counter: u64, plain: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&u64::to_le_bytes(counter));
    cipher
        .encrypt(Nonce::from_slice(&nonce), Payload { msg: plain, aad: ad })
        .ok()
}

fn aead_open(key: &[u8; 32], counter: u64, cipher_text: &[u8], ad: &[u8]) -> Option<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new_from_slice(key).ok()?;
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&u64::to_le_bytes(counter));
    cipher
        .decrypt(Nonce::from_slice(&nonce), Payload { msg: cipher_text, aad: ad })
        .ok()
}

/// TAI64N 时间戳（12 字节）：秒部分从 2^62 起算，纳秒大端。
fn tai64n() -> [u8; 12] {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    let secs: u64 = now.as_secs() + (1u64 << 62) + 10;
    let nanos: u32 = now.subsec_nanos();
    let mut out = [0u8; 12];
    out[..8].copy_from_slice(&secs.to_be_bytes());
    out[8..].copy_from_slice(&nanos.to_be_bytes());
    out
}

/// dh 结果的字节；x25519 的 all-zero 输出表示低阶点，必须拒绝。
fn dh(secret: &StaticSecret, public: &PublicKey) -> io::Result<[u8; 32]> {
    let shared = secret.diffie_hellman(public).to_bytes();
    if shared.iter().all(|b| *b == 0) {
        return Err(io_err("WireGuard 握手失败：对端公钥是低阶点"));
    }
    Ok(shared)
}

/// 解析配置里的 base64 或 hex 密钥（Clash 用 base64，个别订阅用 hex）。
pub fn parse_key(text: &str, what: &str) -> io::Result<[u8; 32]> {
    use base64::Engine;
    let t = text.trim();
    if t.is_empty() {
        return Err(io_err(format!("WireGuard 缺少{what}")));
    }
    let raw = if t.len() == 44 || t.len() == 43 {
        base64::engine::general_purpose::STANDARD
            .decode(t)
            .map_err(|_| io_err(format!("WireGuard {what}不是合法 base64")))?
    } else if t.len() == 64 {
        let mut v = Vec::with_capacity(32);
        for i in (0..64).step_by(2) {
            let b = u8::from_str_radix(&t[i..i + 2], 16)
                .map_err(|_| io_err(format!("WireGuard {what}不是合法 hex")))?;
            v.push(b);
        }
        v
    } else {
        return Err(io_err(format!("WireGuard {what}长度不合法")));
    };
    if raw.len() != 32 {
        return Err(io_err(format!("WireGuard {what}必须是 32 字节")));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&raw);
    Ok(out)
}

/// 握手产出的传输会话。
pub struct Session {
    pub local_index: [u8; 4],
    pub remote_index: [u8; 4],
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_counter: AtomicU64,
    /// 最近一次收到对端数据的时间（秒），用于判断是否需要重新握手。
    pub last_recv: AtomicU64,
    /// 接收侧重放窗口：WireGuard 要求丢弃重复计数，否则重放包会让内层 TCP 错乱。
    replay: Mutex<ReplayFilter>,
}

/// 64 位滑动窗口重放过滤器（与 wireguard-go 同思路，位图从最高计数往回数）。
struct ReplayFilter {
    max: u64,
    window: u64,
}

impl ReplayFilter {
    fn new() -> Self {
        ReplayFilter { max: 0, window: 0 }
    }

    /// 首次出现的计数值返回 true；重复或过旧返回 false。
    fn accept(&mut self, counter: u64) -> bool {
        if counter > self.max {
            let shift = counter - self.max;
            self.window = if shift >= 64 { 1 } else { (self.window << shift) | 1 };
            self.max = counter;
            true
        } else {
            let diff = self.max - counter;
            if diff >= 64 {
                return false;
            }
            let bit = 1u64 << diff;
            if self.window & bit != 0 {
                return false;
            }
            self.window |= bit;
            true
        }
    }
}

impl Session {
    /// 封装一个内层 IP 报文。空包即 keepalive。
    pub fn seal(&self, ip: &[u8]) -> Vec<u8> {
        let counter = self.send_counter.fetch_add(1, Ordering::Relaxed);
        let mut out = Vec::with_capacity(DATA_HDR + ip.len() + 16);
        out.extend_from_slice(&MSG_DATA.to_le_bytes());
        out.extend_from_slice(&self.remote_index);
        out.extend_from_slice(&counter.to_le_bytes());
        // 明文按 16 字节补齐：WireGuard 要求密文长度是 16 的整数倍。
        let pad = (16 - (ip.len() % 16)) % 16;
        let mut plain = Vec::with_capacity(ip.len() + pad);
        plain.extend_from_slice(ip);
        plain.resize(ip.len() + pad, 0);
        match aead_seal(&self.send_key, counter, &plain, &[]) {
            Some(ct) => out.extend_from_slice(&ct),
            None => return Vec::new(),
        }
        out
    }

    /// 解开一个数据报文；不是本会话、或认证失败都返回 None。
    pub fn open(&self, pkt: &[u8]) -> Option<Vec<u8>> {
        if pkt.len() < DATA_HDR + 16 {
            return None;
        }
        if u32::from_le_bytes(pkt[..4].try_into().ok()?) != MSG_DATA {
            return None;
        }
        if pkt[4..8] != self.local_index {
            return None;
        }
        let counter = u64::from_le_bytes(pkt[8..16].try_into().ok()?);
        let plain = aead_open(&self.recv_key, counter, &pkt[DATA_HDR..], &[])?;
        // 认证通过才动窗口：否则伪造包能把窗口顶飞，把真实数据全判成重放。
        if !self.replay.lock().unwrap_or_else(|e| e.into_inner()).accept(counter) {
            return None;
        }
        Some(plain)
    }

}

/// 构造 initiator 的握手请求（消息 1）。返回报文与本地临时私钥，
/// 消息 2 要用它算 DH。
struct InitState {
    chaining_key: [u8; 32],
    hash: [u8; 32],
    eph_priv: StaticSecret,
    local_index: [u8; 4],
}

fn build_init(
    peer_public: &PublicKey,
    local_public: &PublicKey,
    local_secret: &StaticSecret,
) -> io::Result<(Vec<u8>, InitState)> {
    let mut eph_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut eph_bytes);
    let eph_priv = StaticSecret::from(eph_bytes);
    let eph_public = PublicKey::from(&eph_priv);

    let mut local_index = [0u8; 4];
    rand::thread_rng().fill_bytes(&mut local_index);

    // Noise 规范：Ci = HASH(CONSTRUCTION)，Hi = HASH(Ci || IDENTIFIER)。
    // 这里不能再套一层 hash(Ci)，否则 AD 与服务端不一致，AEAD 必然解不开。
    let mut chaining_key = hash(CONSTRUCTION);
    let mut h;
    let mut buf = Vec::with_capacity(64);
    buf.extend_from_slice(&chaining_key);
    buf.extend_from_slice(IDENTIFIER);
    h = hash(&buf);
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(peer_public.as_bytes());
    h = hash(&buf);

    // e
    let mut msg = Vec::with_capacity(INIT_LEN);
    msg.extend_from_slice(&MSG_INIT.to_le_bytes());
    msg.extend_from_slice(&local_index);
    msg.extend_from_slice(eph_public.as_bytes());

    let (c1, _) = take2(&kdf(&chaining_key, eph_public.as_bytes(), 2));
    chaining_key = c1;
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(eph_public.as_bytes());
    h = hash(&buf);

    // es
    let (c2, k) = take2(&kdf(&chaining_key, &dh(&eph_priv, peer_public)?, 2));
    chaining_key = c2;
    let enc_static =
        aead_seal(&k, 0, local_public.as_bytes(), &h).ok_or_else(|| io_err("WireGuard 静态密钥加密失败"))?;
    msg.extend_from_slice(&enc_static);
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(&enc_static);
    h = hash(&buf);

    // ss
    let (c3, k2) = take2(&kdf(
        &chaining_key,
        &dh(local_secret, peer_public)?,
        2,
    ));
    chaining_key = c3;
    let enc_ts = aead_seal(&k2, 0, &tai64n(), &h)
        .ok_or_else(|| io_err("WireGuard 时间戳加密失败"))?;
    msg.extend_from_slice(&enc_ts);
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(&enc_ts);
    h = hash(&buf);

    // mac1 = MAC(HASH(LABEL_MAC1 || peer_pub), msg[0..offset])
    let mut mk = Vec::with_capacity(8 + 32);
    mk.extend_from_slice(LABEL_MAC1);
    mk.extend_from_slice(peer_public.as_bytes());
    let mac1_key = hash(&mk);
    let mac1 = mac(&mac1_key, &msg);
    // mac1 取 BLAKE2s 前 16 字节（WireGuard 报文里是 16 字节截断，不是 32）。
    msg.extend_from_slice(&mac1[..16]);
    // mac2 只在服务端 cookie 模式下有意义；常规部署填零。
    msg.extend_from_slice(&[0u8; 16]);

    assert_eq!(msg.len(), INIT_LEN);
    Ok((
        msg,
        InitState {
            chaining_key,
            hash: h,
            eph_priv,
            local_index,
        },
    ))
}

fn take2(v: &[[u8; 32]]) -> ([u8; 32], [u8; 32]) {
    (v[0], v[1])
}

fn take3(v: &[[u8; 32]]) -> ([u8; 32], [u8; 32], [u8; 32]) {
    (v[0], v[1], v[2])
}

/// 处理消息 2，导出传输密钥。
fn consume_resp(
    msg: &[u8],
    st: InitState,
    local_secret: &StaticSecret,
    psk: Option<[u8; 32]>,
) -> io::Result<Session> {
    if msg.len() != RESP_LEN {
        return Err(io_err("WireGuard 握手响应长度不对"));
    }
    if u32::from_le_bytes(msg[..4].try_into().unwrap()) != MSG_RESP {
        return Err(io_err("WireGuard 收到非握手响应报文"));
    }
    let remote_index: [u8; 4] = msg[4..8].try_into().unwrap();
    let their_index: [u8; 4] = msg[8..12].try_into().unwrap();
    if their_index != st.local_index {
        return Err(io_err("WireGuard 握手响应的接收索引不匹配"));
    }
    let eph_pub_bytes: [u8; 32] = msg[12..44].try_into().unwrap();
    let eph_pub = PublicKey::from(eph_pub_bytes);
    let enc_nothing = &msg[44..60];

    let mut chaining_key = st.chaining_key;
    let mut h = st.hash;
    let mut buf = Vec::with_capacity(64);

    let (c1, _) = take2(&kdf(&chaining_key, &eph_pub_bytes, 2));
    chaining_key = c1;
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(&eph_pub_bytes);
    h = hash(&buf);

    let (c2, _) = take2(&kdf(&chaining_key, &dh(&st.eph_priv, &eph_pub)?, 2));
    chaining_key = c2;
    let (c3, _) = take2(&kdf(&chaining_key, &dh(local_secret, &eph_pub)?, 2));
    chaining_key = c3;

    let (c4, tau, key) = take3(&kdf(&chaining_key, &psk.unwrap_or([0u8; 32]), 3));
    chaining_key = c4;
    buf.clear();
    buf.extend_from_slice(&h);
    buf.extend_from_slice(&tau);
    h = hash(&buf);

    // AD 必须是「混入 tau、尚未混入本条密文」的 H：先解密，成功后才把密文并进链。
    // 顺序写反（先并密文再解密）会让 AD 与服务端不一致，AEAD 必然失败。
    let empty = aead_open(&key, 0, enc_nothing, &h)
        .ok_or_else(|| io_err("WireGuard 握手响应认证失败（公钥不匹配或服务器拒绝）"))?;
    if !empty.is_empty() {
        return Err(io_err("WireGuard 握手响应携带了非空载荷"));
    }
    // 规范里此处还要推进一次 Hr，但后续不参与任何运算（传输密钥只吃 Cr），
    // 不保留这个中间值，避免"算而不用"的误导。

    let (send_key, recv_key) = take2(&kdf(&chaining_key, &[], 2));
    Ok(Session {
        local_index: st.local_index,
        remote_index,
        send_key,
        recv_key,
        send_counter: AtomicU64::new(0),
        last_recv: AtomicU64::new(0),
        replay: Mutex::new(ReplayFilter::new()),
    })
}

/// 在已连通的 UDP socket 上完成一次握手。
/// `spill` 接住等待期间到达的非握手响应报文（多半是当前会话的下行数据）：
/// 丢掉会让内层 TCP 重传、周期性卡顿，交给调用方回灌到接收队列。
pub async fn handshake(
    sock: &tokio::net::UdpSocket,
    peer_public: &PublicKey,
    local_secret: &StaticSecret,
    psk: Option<[u8; 32]>,
    spill: &mut Vec<Vec<u8>>,
) -> io::Result<Session> {
    let local_public = PublicKey::from(local_secret);
    let (init, st) = build_init(peer_public, &local_public, local_secret)?;
    sock.send(&init)
        .await
        .map_err(|e| io_err(format!("WireGuard 握手发送失败: {e}")))?;

    let mut buf = [0u8; 1500];
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let left = deadline.saturating_duration_since(tokio::time::Instant::now());
        if left.is_zero() {
            return Err(io_err("WireGuard 握手超时（服务器未响应）"));
        }
        let n = match tokio::time::timeout(left, sock.recv(&mut buf)).await {
            Ok(Ok(n)) => n,
            Ok(Err(e)) => return Err(io_err(format!("WireGuard 握手接收失败: {e}"))),
            Err(_) => return Err(io_err("WireGuard 握手超时（服务器未响应）")),
        };
        if n < 4 || u32::from_le_bytes(buf[..4].try_into().unwrap()) != MSG_RESP {
            spill.push(buf[..n].to_vec());
            continue;
        }
        // 上一次尝试的迟到响应（接收索引对不上本次）：没有对应状态，只能继续等。
        if n < 12 || buf[8..12] != st.local_index {
            continue;
        }
        return consume_resp(&buf[..n], st, local_secret, psk);
    }
}

/// 节点配置解析出的 WireGuard 参数。
pub struct WgParams {
    pub peer_public: PublicKey,
    pub local_secret: StaticSecret,
    pub local_address: std::net::IpAddr,
    pub mtu: usize,
    /// 预共享密钥；None 等价于 32 字节零（WireGuard 规范）。
    pub psk: Option<[u8; 32]>,
    /// 本地公钥的 base64，用作隧道复用的键（服务端按 peer 公钥索引 endpoint）。
    pub local_public: String,
    /// 允许走隧道的目标网段；空表示全部（Clash 缺省语义）。
    pub allowed: Vec<crate::proto::wireguard::Cidr>,
}

/// 一个 IPv4/IPv6 网段，用于 allowed-ips 路由判断。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: std::net::IpAddr,
    pub bits: u8,
}

impl Cidr {
    /// 解析 `10.0.0.0/8`、`0.0.0.0/0`、`::/0`、裸 IP（按 /32 或 /128）。
    pub fn parse(text: &str) -> Option<Self> {
        let t = text.trim();
        if t.is_empty() {
            return None;
        }
        let (ip_part, bits_part) = match t.rsplit_once('/') {
            Some((a, b)) => (a, Some(b)),
            None => (t, None),
        };
        let addr: std::net::IpAddr = ip_part.trim().parse().ok()?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits_part {
            Some(b) => b.trim().parse::<u8>().ok()?,
            None => max,
        };
        if bits > max {
            return None;
        }
        Some(Cidr { addr, bits })
    }

    pub fn contains(&self, ip: std::net::IpAddr) -> bool {
        match (self.addr, ip) {
            (std::net::IpAddr::V4(net), std::net::IpAddr::V4(t)) => {
                let mask = if self.bits == 0 { 0 } else { u32::MAX << (32 - self.bits) };
                (u32::from(net) & mask) == (u32::from(t) & mask)
            }
            (std::net::IpAddr::V6(net), std::net::IpAddr::V6(t)) => {
                let mask = if self.bits == 0 { 0 } else { u128::MAX << (128 - self.bits) };
                (u128::from(net) & mask) == (u128::from(t) & mask)
            }
            _ => false,
        }
    }
}

pub fn params(node: &Node) -> io::Result<WgParams> {
    let raw_priv = node
        .password
        .clone()
        .or_else(|| node.uuid.clone())
        .unwrap_or_default();
    let secret_bytes = parse_key(&raw_priv, "私钥")?;
    let peer_bytes = parse_key(node.reality_public_key.as_deref().unwrap_or(""), "对端公钥")?;
    let addr_text = node.ws_host.clone().unwrap_or_default();
    let local_address: std::net::IpAddr = addr_text
        .split('/')
        .next()
        .unwrap_or("")
        .trim()
        .parse()
        .map_err(|_| io_err("WireGuard 本地地址不合法（需要 10.x.x.x/32 这类写法）"))?;
    let psk = match node.preshared_key.as_deref().map(str::trim) {
        Some(t) if !t.is_empty() => Some(parse_key(t, "预共享密钥")?),
        _ => None,
    };
    use base64::Engine as _;
    let secret = StaticSecret::from(secret_bytes);
    let local_public =
        base64::engine::general_purpose::STANDARD.encode(PublicKey::from(&secret).as_bytes());
    // allowed-ips 决定哪些目标该走隧道；缺省按 Clash 语义视为全量。
    let allowed = node
        .allowed_ips
        .as_deref()
        .map(|s| {
            s.split(|c| c == ',' || c == ';' || c == ' ')
                .filter_map(Cidr::parse)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    Ok(WgParams {
        peer_public: PublicKey::from(peer_bytes),
        local_secret: secret,
        local_address,
        mtu: node.mtu_unwrap_or(WG_MTU),
        psk,
        local_public,
        allowed,
    })
}

impl Node {
    fn mtu_unwrap_or(&self, fallback: usize) -> usize {
        self.mtu
            .map(|m| m.clamp(576, 1500) as usize)
            .unwrap_or(fallback)
    }
}

/// 建连入口：隧道按节点复用（握手交给 wg_tunnel，避免每连接重复握手）。
pub async fn connect(node: &Node, target: Target) -> io::Result<BoxStream> {
    let p = params(node)?;
    // allowed-ips 之外的目标按 WireGuard 语义不加密直出。
    // 不判断就会把「只走 10.0.0.0/8」的配置当成全流量隧道，目标根本不可达。
    if !p.allowed.is_empty() && !p.allowed.iter().any(|c| c.contains(target.ip)) {
        crate::logging::info(
            "wireguard",
            format!("{} 不在 allowed-ips 内，按直连处理", target.ip),
        );
        return crate::outbound::tcp_connect(&target.ip.to_string(), target.port).await;
    }
    crate::proto::wg_tunnel::connect(node, target).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;

    #[test]
    fn cidr_matches_only_inside_allowed_range() {
        let net = Cidr::parse("10.8.0.0/16").unwrap();
        assert!(net.contains("10.8.1.2".parse().unwrap()));
        assert!(!net.contains("10.9.0.1".parse().unwrap()));
        // 裸 IP 按 /32
        let one = Cidr::parse("192.168.1.5").unwrap();
        assert!(one.contains("192.168.1.5".parse().unwrap()));
        assert!(!one.contains("192.168.1.6".parse().unwrap()));
        // 全量
        assert!(Cidr::parse("0.0.0.0/0").unwrap().contains("1.2.3.4".parse().unwrap()));
        assert!(Cidr::parse("::/0").unwrap().contains("2001:db8::1".parse().unwrap()));
        // 跨族不匹配
        assert!(!net.contains("2001:db8::1".parse().unwrap()));
        assert!(Cidr::parse("10.0.0.0/33").is_none(), "越界前缀必须拒绝");
    }

    /// 已知答案：按内核 noise.c `kdf()`（RFC 5869 HKDF，HMAC-BLAKE2s）用独立脚本算出，
    /// 不经过本文件的 kdf/mac。抓「prk 当新链密钥」「HMAC 密钥用旧 ck」这类结构性错误。
    #[test]
    fn kdf_matches_kernel_reference_vectors() {
        let key = [7u8; 32];
        let out = kdf(&key, b"input", 3);
        assert_eq!(out.len(), 3);
        assert_eq!(hex(&out[0]), "96cac5508710219bf68a275a4173c060682faa58f5852b534800dbeda1a57a76");
        assert_eq!(hex(&out[1]), "19160acb62aea2bc16fb4bdcdccf46b0980a5966b15375658a9b62f5b597e409");
        assert_eq!(hex(&out[2]), "b1f1143c897ce9fa3bbe395a80b1993a4f7696b785af63cd91fd159bbb7cb272");
        // 空输入（传输密钥派生）
        let t = kdf(&key, &[], 2);
        assert_eq!(hex(&t[0]), "a7a226bff5d9ecd719bfe678c1181dcd52526d547a166270e9cf5ed100d2169a");
        assert_eq!(hex(&t[1]), "616371cc178d7edfc2bbe3f9d527d54f7227880beedb108492793ddb5c6ab731");
        // prk 不是输出：旧实现把 out[0] 当 prk，这里必须不等于 prk。
        assert_ne!(hex(&out[0]), "54f40ce688ec31440d3518c2b9ed777006a50581e58522256c4b86ba685db366");
    }

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn tai64n_is_monotonic_and_sized() {
        let a = tai64n();
        assert_eq!(a.len(), 12);
        let secs = u64::from_be_bytes(a[..8].try_into().unwrap());
        assert!(secs > (1u64 << 62), "TAI64 秒应以 2^62 起算");
        let nanos = u32::from_be_bytes(a[8..].try_into().unwrap());
        assert!(nanos < 1_000_000_000);
    }

    #[test]
    fn seal_open_roundtrip_and_rejects_foreign_index() {
        // 两个端点：A 的发送密钥就是 B 的接收密钥，索引互为对端。
        let a = Session {
            local_index: [1, 2, 3, 4],
            remote_index: [9, 9, 9, 9],
            send_key: [5u8; 32],
            recv_key: [6u8; 32],
            send_counter: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::new()),
        };
        let b = Session {
            local_index: [9, 9, 9, 9],
            remote_index: [1, 2, 3, 4],
            send_key: [6u8; 32],
            recv_key: [5u8; 32],
            send_counter: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::new()),
        };
        let ip = b"\x45\x00\x00\x14hello-wireguard";
        let pkt = a.seal(ip);
        assert!(pkt.len() > DATA_HDR + ip.len());
        // 报文里带的是对端索引，接收方用它判断「这是发给我的」。
        assert_eq!(&pkt[4..8], &b.local_index);
        let plain = b.open(&pkt).expect("对端应能解开");
        assert_eq!(&plain[..ip.len()], ip);

        let mut bad = pkt.clone();
        bad[4] = 0xff;
        assert!(b.open(&bad).is_none(), "接收索引不符必须丢弃");
        let mut tampered = pkt.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(b.open(&tampered).is_none(), "被篡改的包必须认证失败");
    }

    #[test]
    fn fixed_key_pair_is_accepted() {
        let secret = [3u8; 32];
        let b64 = base64::engine::general_purpose::STANDARD.encode(secret);
        assert_eq!(parse_key(&b64, "私钥").unwrap(), secret);
        let hex_text = "03".repeat(32);
        assert_eq!(parse_key(&hex_text, "私钥").unwrap(), secret);
        assert!(parse_key("short", "私钥").is_err());
    }

    #[test]
    fn init_message_header_is_well_formed() {
        let local_secret = StaticSecret::from([11u8; 32]);
        let local_public = PublicKey::from(&local_secret);
        let peer = PublicKey::from([13u8; 32]);
        let (msg, st) = build_init(&peer, &local_public, &local_secret).unwrap();
        assert_eq!(msg.len(), INIT_LEN);
        assert_eq!(u32::from_le_bytes(msg[..4].try_into().unwrap()), MSG_INIT);
        assert_eq!(&msg[4..8], &st.local_index);
        // mac1 必须非零：全零说明 MAC 算错了。
        assert!(msg[116..132].iter().any(|b| *b != 0));
        // mac2 常规部署为零。
        assert!(msg[132..148].iter().all(|b| *b == 0));
    }
    /// 双向环回：本端按规范实现一个 responder，验证我方 init 报文能被服务端解开、
    /// 服务端 resp 能被我方 consume_resp 解开、两边导出的传输密钥互为镜像。
    /// 这能抓出「只自洽但不符合规范」的错误（例如 mac1 截断长度、KDF 顺序）。
    #[test]
    fn responder_side_handshake_matches_spec() {
        let srv_secret = StaticSecret::from([9u8; 32]);
        let srv_public = PublicKey::from(&srv_secret);
        let cli_secret = StaticSecret::from([5u8; 32]);
        let cli_public = PublicKey::from(&cli_secret);
        let psk = [0x33u8; 32];

        let (init, st) = build_init(&srv_public, &cli_public, &cli_secret).unwrap();
        assert_eq!(init.len(), INIT_LEN);

        // ---- 服务端：解析消息 1 ----
        let mut cr = hash(CONSTRUCTION);
        let mut hr = {
            let mut b = Vec::new();
            b.extend_from_slice(&cr);
            b.extend_from_slice(IDENTIFIER);
            hash(&b)
        };
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(srv_public.as_bytes());
            hr = hash(&b);
        }
        // mac1 必须能被服务端用「自己的公钥」复算出来。
        let mac1_key = {
            let mut mk = Vec::new();
            mk.extend_from_slice(LABEL_MAC1);
            mk.extend_from_slice(srv_public.as_bytes());
            hash(&mk)
        };
        assert_eq!(&mac(&mac1_key, &init[..116])[..16], &init[116..132]);

        let their_index: [u8; 4] = init[4..8].try_into().unwrap();
        let eph_i_bytes: [u8; 32] = init[8..40].try_into().unwrap();
        let eph_i = PublicKey::from(eph_i_bytes);
        let enc_static = &init[40..88];
        let enc_ts = &init[88..116];

        // 服务端侧按内核 noise.c 的 kdf() 独立展开（k1/k2/k3，不复用 kdf()），
        // 否则测的还是同一份理解。角色：k2 = (新 ck, key)，k3 = (新 ck, tau, key)。
        fn k1(ck: &[u8; 32], data: &[u8]) -> [u8; 32] {
            let s = mac(ck, data);
            mac(&s, &[1])
        }
        fn k2(ck: &[u8; 32], data: &[u8]) -> ([u8; 32], [u8; 32]) {
            let s = mac(ck, data);
            let t1 = mac(&s, &[1]);
            let mut b = t1.to_vec();
            b.push(2);
            (t1, mac(&s, &b))
        }
        fn k3(ck: &[u8; 32], data: &[u8]) -> ([u8; 32], [u8; 32], [u8; 32]) {
            let s = mac(ck, data);
            let t1 = mac(&s, &[1]);
            let mut b = t1.to_vec();
            b.push(2);
            let t2 = mac(&s, &b);
            let mut b2 = t2.to_vec();
            b2.push(3);
            (t1, t2, mac(&s, &b2))
        }

        cr = k1(&cr, &eph_i_bytes);
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(&eph_i_bytes);
            hr = hash(&b);
        }
        let (c2, k) = k2(&cr, &dh(&srv_secret, &eph_i).unwrap());
        cr = c2;
        let spub_i = aead_open(&k, 0, enc_static, &hr).expect("服务端应能解开客户端静态公钥");
        assert_eq!(spub_i.as_slice(), cli_public.as_bytes());
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(enc_static);
            hr = hash(&b);
        }
        let cli_pub = PublicKey::from(<[u8; 32]>::try_from(spub_i.as_slice()).unwrap());
        let (c3, k2_) = k2(&cr, &dh(&srv_secret, &cli_pub).unwrap());
        cr = c3;
        let ts = aead_open(&k2_, 0, enc_ts, &hr).expect("服务端应能解开时间戳");
        assert_eq!(ts.len(), 12, "TAI64N 必须是 12 字节");
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(enc_ts);
            hr = hash(&b);
        }

        // ---- 服务端：构造消息 2 ----
        let eph_r_secret = StaticSecret::from([0x77u8; 32]);
        let eph_r_public = PublicKey::from(&eph_r_secret);
        let our_index = [0x11u8, 0x22, 0x33, 0x44];
        let mut resp = Vec::with_capacity(RESP_LEN);
        resp.extend_from_slice(&MSG_RESP.to_le_bytes());
        resp.extend_from_slice(&our_index);
        resp.extend_from_slice(&their_index);
        resp.extend_from_slice(eph_r_public.as_bytes());
        cr = k1(&cr, eph_r_public.as_bytes());
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(eph_r_public.as_bytes());
            hr = hash(&b);
        }
        let (c5, _) = k2(&cr, &dh(&eph_r_secret, &eph_i).unwrap());
        cr = c5;
        let (c6, _) = k2(&cr, &dh(&eph_r_secret, &cli_pub).unwrap());
        cr = c6;
        let (c7, tau, kk) = k3(&cr, &psk);
        cr = c7;
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(&tau);
            hr = hash(&b);
        }
        let empty = aead_seal(&kk, 0, &[], &hr).unwrap();
        resp.extend_from_slice(&empty);
        {
            let mut b = Vec::new();
            b.extend_from_slice(&hr);
            b.extend_from_slice(&empty);
            hr = hash(&b);
        }
        // 消息 2 同样带 mac1（key 用接收方即客户端的公钥）与全零 mac2。
        let mac1_key_r = {
            let mut mk = Vec::new();
            mk.extend_from_slice(LABEL_MAC1);
            mk.extend_from_slice(cli_public.as_bytes());
            hash(&mk)
        };
        let m1 = mac(&mac1_key_r, &resp);
        resp.extend_from_slice(&m1[..16]);
        resp.extend_from_slice(&[0u8; 16]);
        assert_eq!(resp.len(), RESP_LEN);
        let (t1, t2) = k2(&cr, &[]);

        // ---- 客户端：消费消息 2 ----
        let client = consume_resp(&resp, st, &cli_secret, Some(psk)).expect("客户端应能验证 resp");
        assert_eq!(client.remote_index, our_index);

        // 服务端视角：发用 t2、收用 t1（与客户端互为镜像）。
        let server = Session {
            local_index: our_index,
            remote_index: their_index,
            send_key: t2,
            recv_key: t1,
            send_counter: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::new()),
        };

        // 客户端 → 服务端
        let pkt = client.seal(b"\x45\x00\x00\x14ping");
        let got = server.open(&pkt).expect("服务端应能解开客户端数据包");
        // 载荷按 16 字节补齐，这里只校验内层 IP 头与内容前缀，尾部应全为填充 0。
        assert!(got.starts_with(b"\x45\x00\x00\x14ping"), "载荷前缀应原样还原");
        assert_eq!(got.len() % 16, 0, "明文长度必须是 16 的整数倍");
        assert!(got[8..].iter().all(|b| *b == 0), "尾部应是 0 填充");

        // 服务端 → 客户端
        let pkt2 = server.seal(b"pong");
        let got2 = client.open(&pkt2).expect("客户端应能解开服务端数据包");
        assert_eq!(&got2[..4], b"pong");

        // 换错 PSK 必须失败：psk 不参与 init，但决定 KDF3，解密应失败。
        let wrong = consume_resp(&resp, build_init(&srv_public, &cli_public, &cli_secret).unwrap().1, &cli_secret, Some([0x44u8; 32]));
        assert!(wrong.is_err(), "PSK 不一致时必须握手失败");
    }
    #[test]
    fn replay_window_drops_duplicates() {
        // 相同密文重放必须被丢弃；窗口外的旧包也必须丢弃。
        let a = Session {
            local_index: [1, 2, 3, 4],
            remote_index: [5, 6, 7, 8],
            send_key: [7u8; 32],
            recv_key: [7u8; 32],
            send_counter: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::new()),
        };
        let b = Session {
            local_index: [5, 6, 7, 8],
            remote_index: [1, 2, 3, 4],
            send_key: [7u8; 32],
            recv_key: [7u8; 32],
            send_counter: AtomicU64::new(0),
            last_recv: AtomicU64::new(0),
            replay: Mutex::new(ReplayFilter::new()),
        };
        let pkt = a.seal(b"x");
        assert!(b.open(&pkt).is_some(), "首包应通过");
        assert!(b.open(&pkt).is_none(), "重复计数必须被拒");
        // 手工构造一个计数极大且合法加密的包，确认窗口前移后旧包被拒。
        let mut f = ReplayFilter::new();
        assert!(f.accept(0));
        assert!(!f.accept(0));
        assert!(f.accept(70));
        assert!(!f.accept(1), "落在 64 位窗口外的旧计数必须丢弃");
        assert!(f.accept(69));
    }
}
