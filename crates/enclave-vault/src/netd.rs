//! The vault's side of `netd` (`docs/15-client.md` §1.1a).
//!
//! In server mode the vault starts `enclave-netd` (from next to its own
//! binary) before it confines itself, and talks to it over the child's stdin
//! and stdout. After that the vault denies itself every TCP connection
//! (Landlock), so the process holding the keys can't reach the network at
//! all: only sealed requests and replies cross to and from netd.

use enclave_ipc::frame;
use enclave_ipc::net::{NetReply, NetRequest, SOCKET_EVENT};
use enclave_net::NetError;
use enclave_net::transport::{Datagrams, ServerId, Transport};
use enclave_rpc::ServerKey;
use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tokio::process::Command;
use tokio::sync::{Mutex, mpsc, oneshot};

type Pending = Arc<Mutex<HashMap<u32, oneshot::Sender<Result<Vec<u8>, String>>>>>;
type Sockets = Arc<std::sync::Mutex<HashMap<u32, mpsc::UnboundedSender<Vec<u8>>>>>;

/// Tor bridges for this profile (censorship mode, `docs/09-transport.md`
/// §7), in the profile directory: `builtin` (Tor's obfs4 bridges),
/// `snowflake` (its Snowflake bridges), or bridge lines (obfs4, WebTunnel,
/// Snowflake). Kept
/// outside the sealed profile because netd starts Tor before the profile is
/// unlocked (Tor Browser keeps its bridges unencrypted too).
pub const BRIDGES_FILE: &str = "tor-bridges.txt";

/// A system Tor's SocksPort for this profile, in the profile directory:
/// one line, `HOST:PORT` (for example `127.0.0.1:9050`). With it, netd's
/// tord rides the system Tor instead of the embedded arti
/// (`docs/09-transport.md` §1): no bootstrap of its own, and C-tor is often
/// the faster ride to an onion service. The system Tor owns its bridges
/// (`tor-bridges.txt` is ignored); give it its own `SocksPort` line with
/// `IsolateDestAddr`, so the carrier's streams don't share circuits. Kept
/// outside the sealed profile for the same reason as the bridges.
pub const TOR_SOCKS_FILE: &str = "tor-socks.txt";

/// netd's `--tor-socks` argument for the SocksPort in `profile` (none
/// without the file, or with one that isn't `HOST:PORT`: a typo falls back
/// to the embedded Tor rather than a port that isn't Tor).
pub fn tor_socks_arg(profile: &std::path::Path) -> Option<String> {
    let text = std::fs::read_to_string(profile.join(TOR_SOCKS_FILE)).ok()?;
    let t = text.trim();
    t.parse::<std::net::SocketAddr>()
        .is_ok()
        .then(|| t.to_string())
}

/// netd's arguments for the bridges in `profile` (none without the file).
pub fn bridge_args(profile: &std::path::Path) -> Vec<String> {
    let Ok(text) = std::fs::read_to_string(profile.join(BRIDGES_FILE)) else {
        return Vec::new();
    };
    match text.trim() {
        "builtin" => return vec!["--builtin-bridges".into()],
        "snowflake" => return vec!["--snowflake".into()],
        "meek" => return vec!["--meek".into()],
        _ => {}
    }
    text.lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .flat_map(|l| ["--bridge".to_string(), l.to_string()])
        .collect()
}

/// Check what someone typed as bridges: empty (none), `builtin`,
/// `snowflake`, `meek`, or obfs4, WebTunnel or Snowflake bridge lines (`Bridge `
/// prefixes dropped, as bridges.torproject.org gives them). The text to
/// keep, or why not.
pub fn normalize_bridges(text: &str) -> Result<String, String> {
    let t = text.trim();
    if t.is_empty() || t == "builtin" || t == "snowflake" || t == "meek" {
        return Ok(t.into());
    }
    let mut lines = Vec::new();
    for l in t.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let l = l.strip_prefix("Bridge ").unwrap_or(l).trim();
        let fields: Vec<&str> = l.split_whitespace().collect();
        // What each kind of line can't do without.
        let needs = match fields.first() {
            Some(&"obfs4") => "cert=",
            Some(&"webtunnel") | Some(&"snowflake") => "url=",
            _ => {
                return Err(
                    "Only obfs4, WebTunnel and Snowflake bridges work here. Get some at bridges.torproject.org."
                        .into(),
                );
            }
        };
        if fields.len() < 4 || !fields.iter().any(|f| f.starts_with(needs)) {
            return Err(
                "That doesn't look like a whole bridge line. Copy each line in full.".into(),
            );
        }
        lines.push(fields.join(" "));
    }
    Ok(lines.join("\n"))
}

/// Whether netd processes were started in this process and every one of
/// them has stopped: the network is gone until the vault starts again
/// (it can start no programs once confined), which the window does when
/// the vault exits with [`crate::RESTART`].
pub fn all_stopped() -> bool {
    STARTED
        .lock()
        .is_ok_and(|all| !all.is_empty() && all.iter().all(|a| !a.load(Ordering::SeqCst)))
}

/// Every netd's "still running" flag, as started.
static STARTED: std::sync::Mutex<Vec<Arc<AtomicBool>>> = std::sync::Mutex::new(Vec::new());

/// The netd transports started and still alive: [`stop_all`] closes them.
static LIVE: std::sync::Mutex<Vec<std::sync::Weak<PipeTransport>>> =
    std::sync::Mutex::new(Vec::new());

/// Every netd started from here stops now ([`PipeTransport::stop`]): for
/// when the network is started again (a bridge set), so the old ones go,
/// and with them their tords, which hold Tor's state directory from the
/// next ones.
pub fn stop_all() {
    if let Ok(mut live) = LIVE.lock() {
        for t in live.drain(..).filter_map(|w| w.upgrade()) {
            t.stop();
        }
    }
}

/// Spare netd processes started with the first. The confined vault can't
/// start programs, so if netd dies the next request goes to a spare that is
/// already running; when all are gone, the network is down until restart.
pub const SPARES: usize = 1;

/// A [`Transport`] that forwards to a netd child process (the first one
/// still running, of the helper and its spares).
pub struct PipeTransport {
    links: Vec<Link>,
    /// The ticketbooks the mixnet client was connected with, so a spare
    /// that takes over connects with them too.
    tickets: std::sync::Mutex<Option<Vec<Vec<u8>>>>,
}

struct Link {
    /// Its mixnet client is connected (or was never waiting for tickets).
    connected: AtomicBool,
    next: AtomicU32,
    out: mpsc::UnboundedSender<Vec<u8>>,
    pending: Pending,
    /// Open UDP sockets (calls) and where what arrives on each goes.
    sockets: Sockets,
    alive: Arc<AtomicBool>,
    // Kept with the transport. When it goes, netd's stdin closes and netd
    // exits by itself once what was sent one way has left (at most 10 s),
    // so it isn't killed.
    _child: Box<dyn Send + Sync>,
    /// Its two tasks: stopped with the link, which closes netd's stdin and
    /// stdout both.
    reader: tokio::task::AbortHandle,
    writer: tokio::task::AbortHandle,
    /// netd's stdin, kept hold of to shut it down ([`Link::stop`]).
    held: Option<enclave_platform::process::Held>,
}

impl Link {
    /// Both ends closed, and nothing more sent: netd sees its input end
    /// and goes. Its stdin is shut down first: closing our descriptors of
    /// it wouldn't end it while a reader parked in a read holds another
    /// (`enclave_platform::process::shut_down`).
    fn stop(&self) {
        self.alive.store(false, Ordering::SeqCst);
        if let Some(held) = &self.held {
            enclave_platform::process::shut_down(held);
        }
        self.reader.abort();
        self.writer.abort();
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        // The write side alone isn't netd's end: on Android the helper is
        // on one socket, whose input ends only when every descriptor of
        // ours is closed. Without this a netd let go of (the network
        // started again with a bridge) never noticed, and stayed.
        self.stop();
    }
}

/// Where `enclave-netd` should be: next to this executable (or linked
/// into it, where helpers run as threads: `enclave_platform::process`).
pub fn netd_binary() -> Option<std::path::PathBuf> {
    if enclave_platform::process::registered("enclave-netd") {
        return Some("enclave-netd".into());
    }
    let exe = std::env::current_exe().ok()?;
    let p = exe.with_file_name(format!("enclave-netd{}", std::env::consts::EXE_SUFFIX));
    p.exists().then_some(p)
}

impl Link {
    fn spawn(
        bin: &std::path::Path,
        servers: &[(ServerId, String)],
        extra: &[String],
    ) -> std::io::Result<Self> {
        let mut args: Vec<String> = extra.to_vec();
        for (id, addr) in servers {
            let hex: String = id.iter().map(|b| format!("{b:02x}")).collect();
            args.extend(["--server".to_string(), format!("{hex}={addr}")]);
        }
        type Pipes = (
            Box<dyn tokio::io::AsyncWrite + Send + Unpin>,
            Box<dyn tokio::io::AsyncRead + Send + Unpin>,
            Box<dyn Send + Sync>,
            Option<enclave_platform::process::Held>,
        );
        let (mut stdin, mut stdout, child, held): Pipes =
            match enclave_platform::process::start("enclave-netd", args.clone())? {
                // A thread of this process (Android, iOS).
                Some(p) => {
                    let (w, r) = enclave_ipc::stdio::pipes(p);
                    // The write end kept hold of too, to shut it down.
                    let held = enclave_platform::process::hold(&w);
                    (Box::new(w), Box::new(r), Box::new(()), held)
                }
                None => {
                    let mut cmd = Command::new(bin);
                    enclave_platform::process::no_window(cmd.as_std_mut());
                    cmd.args(&args);
                    let mut child = cmd
                        .stdin(std::process::Stdio::piped())
                        .stdout(std::process::Stdio::piped())
                        .spawn()?;
                    let stdin = child
                        .stdin
                        .take()
                        .ok_or_else(|| std::io::Error::other("no stdin"))?;
                    let stdout = child
                        .stdout
                        .take()
                        .ok_or_else(|| std::io::Error::other("no stdout"))?;
                    let held = enclave_platform::process::hold(&stdin);
                    (
                        Box::new(stdin),
                        Box::new(stdout),
                        Box::new(Mutex::new(child)),
                        held,
                    )
                }
            };
        let (out, mut rx) = mpsc::unbounded_channel::<Vec<u8>>();
        let pending: Pending = Arc::new(Mutex::new(HashMap::new()));
        let sockets: Sockets = Arc::default();
        let alive = Arc::new(AtomicBool::new(true));
        let writer = tokio::spawn(async move {
            while let Some(body) = rx.recv().await {
                if frame::write_frame(&mut stdin, &body).await.is_err() {
                    break;
                }
            }
        });
        let p = Arc::clone(&pending);
        let a = Arc::clone(&alive);
        let socks = Arc::clone(&sockets);
        let reader = tokio::spawn(async move {
            while let Ok(body) = frame::read_frame(&mut stdout).await {
                let Ok(reply) = NetReply::decode(&body) else {
                    break;
                };
                if reply.id & SOCKET_EVENT != 0 {
                    let n = reply.id & !SOCKET_EVENT;
                    if let Ok(mut s) = socks.lock() {
                        match reply.result {
                            Ok(dg) => {
                                if s.get(&n).is_some_and(|tx| tx.send(dg).is_err()) {
                                    s.remove(&n);
                                }
                            }
                            // It closed.
                            Err(_) => {
                                s.remove(&n);
                            }
                        }
                    }
                    continue;
                }
                if let Some(tx) = p.lock().await.remove(&reply.id) {
                    let _ = tx.send(reply.result);
                }
            }
            // netd went away: mark it, then fail everything still waiting.
            a.store(false, Ordering::SeqCst);
            p.lock().await.clear();
            if let Ok(mut s) = socks.lock() {
                s.clear();
            }
        });
        Ok(Self {
            connected: AtomicBool::new(false),
            next: AtomicU32::new(1),
            out,
            pending,
            sockets,
            alive,
            _child: child,
            reader: reader.abort_handle(),
            writer: writer.abort_handle(),
            held,
        })
    }
}

impl PipeTransport {
    /// Close every link: netd (and its spares) sees its input end and goes,
    /// and with it its tord, which then lets go of Tor's state directory
    /// for the next one. What still waits on them is told netd stopped.
    pub fn stop(&self) {
        for l in &self.links {
            l.stop();
        }
    }

    /// Start netd, and [`SPARES`] more, knowing `servers` (id and route,
    /// `nym:ADDRESS` or `HOST:PORT`), with `extra` arguments. Must run
    /// inside a tokio runtime, before the vault confines itself.
    pub fn spawn(
        bin: &std::path::Path,
        servers: &[(ServerId, String)],
        extra: &[String],
    ) -> std::io::Result<Arc<Self>> {
        let mut links = vec![Link::spawn(bin, servers, extra)?];
        // The spares' Tor stands by: one Tor per state directory, the one
        // in use first.
        let mut spare = extra.to_vec();
        if extra.iter().any(|a| a == "--tor") {
            spare.push("--tor-standby".into());
        }
        links.extend((0..SPARES).filter_map(|_| Link::spawn(bin, servers, &spare).ok()));
        // Without --await-tickets every netd's client connects by itself.
        let waits = extra.iter().any(|a| a == "--await-tickets");
        for l in &links {
            l.connected.store(!waits, Ordering::SeqCst);
        }
        if let Ok(mut all) = STARTED.lock() {
            all.extend(links.iter().map(|l| Arc::clone(&l.alive)));
        }
        let t = Arc::new(Self {
            links,
            tickets: std::sync::Mutex::new(None),
        });
        if let Ok(mut live) = LIVE.lock() {
            live.retain(|w| w.strong_count() > 0);
            live.push(Arc::downgrade(&t));
        }
        Ok(t)
    }

    /// netd processes still running.
    pub fn alive(&self) -> usize {
        self.links
            .iter()
            .filter(|l| l.alive.load(Ordering::SeqCst))
            .count()
    }

    /// The netd in use: the first still running.
    fn link(&self) -> enclave_net::Result<&Link> {
        self.links
            .iter()
            .find(|l| l.alive.load(Ordering::SeqCst))
            .ok_or(NetError::Unavailable("netd stopped"))
    }

    async fn call(&self, make: impl FnOnce(u32) -> NetRequest) -> enclave_net::Result<Vec<u8>> {
        let l = self.link()?;
        // A spare taking over connects with the tickets the first had.
        let tickets = self.tickets.lock().ok().and_then(|t| t.clone());
        if let Some(t) = tickets
            && !l.connected.swap(true, Ordering::SeqCst)
        {
            Self::send(l, |id| NetRequest::Connect { id, tickets: t }).await?;
        }
        Self::send(l, make).await
    }

    async fn send(l: &Link, make: impl FnOnce(u32) -> NetRequest) -> enclave_net::Result<Vec<u8>> {
        let id = l.next.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = oneshot::channel();
        l.pending.lock().await.insert(id, tx);
        // A request added after the reader gave up would wait forever.
        if !l.alive.load(Ordering::SeqCst) {
            l.pending.lock().await.remove(&id);
            return Err(NetError::Unavailable("netd stopped"));
        }
        if l.out.send(make(id).encode()).is_err() {
            l.alive.store(false, Ordering::SeqCst);
            return Err(NetError::Unavailable("netd stopped"));
        }
        match rx.await {
            Ok(Ok(bytes)) => Ok(bytes),
            Ok(Err(e)) => Err(NetError::Unreachable(e)),
            Err(_) => Err(NetError::Unavailable("netd stopped")),
        }
    }
}

#[async_trait::async_trait]
impl Transport for PipeTransport {
    async fn exchange(&self, server: &ServerId, request: Vec<u8>) -> enclave_net::Result<Vec<u8>> {
        let server = *server;
        self.call(|id| NetRequest::Exchange {
            id,
            server,
            bytes: request,
        })
        .await
    }

    async fn server_key(&self, server: &ServerId) -> enclave_net::Result<ServerKey> {
        let server = *server;
        let b = self.call(|id| NetRequest::ServerKey { id, server }).await?;
        enclave_net::transport::decode_server_key(&b)
    }

    async fn exchange_oneway(
        &self,
        server: &ServerId,
        request: Vec<u8>,
    ) -> enclave_net::Result<Option<Vec<u8>>> {
        let server = *server;
        // An empty reply: it went one way (a real reply is never empty).
        let b = self
            .call(|id| NetRequest::Oneway {
                id,
                server,
                bytes: request,
            })
            .await?;
        Ok((!b.is_empty()).then_some(b))
    }

    async fn fetch(
        &self,
        method: &str,
        url: &str,
        body: Vec<u8>,
    ) -> enclave_net::Result<(u16, Vec<u8>)> {
        let (method, url) = (method.to_string(), url.to_string());
        let b = self
            .call(|id| NetRequest::Fetch {
                id,
                method,
                url,
                body,
            })
            .await?;
        if b.len() < 2 {
            return Err(NetError::BadReply);
        }
        Ok((u16::from_be_bytes([b[0], b[1]]), b[2..].to_vec()))
    }

    async fn buy_tickets(&self, gate: &str, token: &[u8]) -> enclave_net::Result<Vec<u8>> {
        let (gate, token) = (gate.to_string(), token.to_vec());
        self.call(|id| NetRequest::BuyTickets { id, gate, token })
            .await
    }

    async fn connect_mixnet(&self, tickets: Vec<Vec<u8>>) -> enclave_net::Result<()> {
        if let Ok(mut t) = self.tickets.lock() {
            *t = Some(tickets);
        }
        // `call` connects the netd in use first.
        self.call(|id| NetRequest::Connect {
            id,
            tickets: Vec::new(),
        })
        .await
        .map(|_| ())
    }

    async fn open_udp(&self, remote: &str) -> enclave_net::Result<Datagrams> {
        let l = self.link()?;
        let remote = remote.to_string();
        let b = Self::send(l, |id| NetRequest::UdpOpen { id, remote }).await?;
        let socket = u32::from_be_bytes(b.as_slice().try_into().map_err(|_| NetError::BadReply)?);
        let (deliver, recv) = mpsc::unbounded_channel();
        if let Ok(mut s) = l.sockets.lock() {
            s.insert(socket, deliver);
        }
        let (send, mut outgoing) = mpsc::unbounded_channel::<Vec<u8>>();
        let out = l.out.clone();
        tokio::spawn(async move {
            while let Some(bytes) = outgoing.recv().await {
                if out
                    .send(NetRequest::UdpSend { socket, bytes }.encode())
                    .is_err()
                {
                    return;
                }
            }
            let _ = out.send(NetRequest::UdpClose { socket }.encode());
        });
        Ok(Datagrams { send, recv })
    }

    async fn open_udp_any(&self) -> enclave_net::Result<(Datagrams, Option<std::net::SocketAddr>)> {
        let l = self.link()?;
        let b = Self::send(l, |id| NetRequest::UdpOpen {
            id,
            remote: String::new(),
        })
        .await?;
        let (n, local) = b.split_first_chunk::<4>().ok_or(NetError::BadReply)?;
        let socket = u32::from_be_bytes(*n);
        let local = std::str::from_utf8(local).ok().and_then(|s| s.parse().ok());
        let (deliver, recv) = mpsc::unbounded_channel();
        if let Ok(mut s) = l.sockets.lock() {
            s.insert(socket, deliver);
        }
        let (send, mut outgoing) = mpsc::unbounded_channel::<Vec<u8>>();
        let out = l.out.clone();
        tokio::spawn(async move {
            while let Some(bytes) = outgoing.recv().await {
                if out
                    .send(NetRequest::UdpSend { socket, bytes }.encode())
                    .is_err()
                {
                    return;
                }
            }
            let _ = out.send(NetRequest::UdpClose { socket }.encode());
        });
        Ok((Datagrams { send, recv }, local))
    }

    async fn tor_status(&self) -> enclave_net::Result<u8> {
        let b = self.call(|id| NetRequest::TorStatus { id }).await?;
        b.first().copied().ok_or(NetError::BadReply)
    }

    async fn fast_status(&self) -> enclave_net::Result<u8> {
        let b = self.call(|id| NetRequest::FastStatus { id }).await?;
        b.first().copied().ok_or(NetError::BadReply)
    }

    async fn tickets_spent(&self) -> enclave_net::Result<u64> {
        let b = self.call(|id| NetRequest::TicketsSpent { id }).await?;
        Ok(u64::from_be_bytes(
            b.as_slice().try_into().map_err(|_| NetError::BadReply)?,
        ))
    }

    fn require_private(&self, on: bool) {
        let body = NetRequest::RequirePrivate { on }.encode();
        for l in &self.links {
            let _ = l.out.send(body.clone());
        }
    }

    fn use_fallback(&self, on: bool) {
        let body = NetRequest::UseFallback { on }.encode();
        for l in &self.links {
            let _ = l.out.send(body.clone());
        }
    }

    fn set_pacing(&self, pacing: enclave_net::transport::Pacing) {
        // Only the first netd running has a mixnet client in use; the
        // spares get it too, so one taking over paces the same way.
        let body = NetRequest::SetPacing {
            pacing: pacing.encode().to_vec(),
        }
        .encode();
        for l in &self.links {
            let _ = l.out.send(body.clone());
        }
    }

    fn set_route(&self, server: ServerId, route: enclave_net::transport::Route) {
        // Every netd, so a spare taking over knows the route too.
        let body = NetRequest::SetRoute {
            server,
            route: route.to_string(),
        }
        .encode();
        for l in &self.links {
            let _ = l.out.send(body.clone());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bridges_are_checked_and_become_arguments() {
        assert_eq!(normalize_bridges("  ").as_deref(), Ok(""));
        assert_eq!(normalize_bridges("builtin").as_deref(), Ok("builtin"));
        let line =
            "obfs4 192.0.2.1:443 0123456789ABCDEF0123456789ABCDEF01234567 cert=abc iat-mode=0";
        assert_eq!(
            normalize_bridges(&format!("Bridge {line}\n\n{line}  ")).as_deref(),
            Ok(format!("{line}\n{line}").as_str())
        );
        assert!(normalize_bridges("snowflake 192.0.2.3:80 AAAA").is_err());
        assert!(normalize_bridges("meek_lite 192.0.2.20:80 url=https://x/ front=y").is_err());
        assert!(normalize_bridges("obfs4 192.0.2.1:443").is_err());
        assert_eq!(normalize_bridges(" snowflake ").as_deref(), Ok("snowflake"));
        assert_eq!(normalize_bridges("meek").as_deref(), Ok("meek"));
        let wt = "webtunnel [2001:db8::1]:443 0123456789ABCDEF0123456789ABCDEF01234567 url=https://example.org/a ver=0.0.1";
        assert_eq!(normalize_bridges(wt).as_deref(), Ok(wt));
        assert!(normalize_bridges("webtunnel [2001:db8::1]:443 0123 ver=0.0.1").is_err());

        let dir = std::env::temp_dir().join(format!("enclave-bridges-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(bridge_args(&dir).is_empty());
        std::fs::write(dir.join(BRIDGES_FILE), "builtin").unwrap();
        assert_eq!(bridge_args(&dir), ["--builtin-bridges"]);
        std::fs::write(dir.join(BRIDGES_FILE), "snowflake\n").unwrap();
        assert_eq!(bridge_args(&dir), ["--snowflake"]);
        std::fs::write(dir.join(BRIDGES_FILE), format!("{line}\n{line}")).unwrap();
        assert_eq!(bridge_args(&dir), ["--bridge", line, "--bridge", line]);
        let _ = std::fs::remove_dir_all(dir);
    }
}
