//! The `enclave-tord` program ([`main_with`]; `src/bin/enclave-tord.rs`
//! runs it).
//!
//! `enclave-tord --state DIR [--port N] [--tor-socks HOST:PORT] [--bridge LINE]… [--builtin-bridges] [--snowflake] [--meek] [--pt PATH] [--carrier] [--standby] [--direct] [--report]`
//!
//! Reads the SOCKS5 secret from its stdin (one line), confines itself
//! (IP sockets only; the filesystem limited to `DIR` and what TLS needs),
//! bootstraps Tor keeping its state in `DIR`, listens on a loopback port,
//! and prints `ready PORT`. It exits when its stdin closes (netd went away).
//! If Tor isn't up in time ([`BOOTSTRAP`], or [`BRIDGED_BOOTSTRAP`] with
//! bridges), it prints `blocked` and exits: the
//! network may be blocking Tor, and bridges may get through. `--bridge`
//! (bridge lines, from bridges.torproject.org), `--builtin-bridges` (the
//! Tor Project's built-in obfs4 bridges) and `--snowflake` (its built-in
//! Snowflake bridges) reach Tor through bridges (`docs/09-transport.md`
//! §7): obfs4 in this process, Snowflake and WebTunnel through lyrebird
//! (`--pt`, or next to this program), started before confinement.
//! `--tor-socks HOST:PORT` dials through a system Tor's `SocksPort` instead
//! of the embedded arti (`socks::SocksDialer`): no bootstrap of our own,
//! and C-tor is often the faster ride to an onion service. The system Tor
//! owns its own bridges; `--bridge` and its friends are ignored. `--direct`
//! dials without Tor, in a `dev-direct` build only (tests and
//! the local mixnet). With `--carrier`, after `ready` its stdin and stdout
//! carry netd's requests to servers' onion services and its HTTPS fetches
//! ([`crate::carrier`], RFC 0010) instead of only telling it to exit.
//!
//! One tord at a time keeps Tor's state in a `DIR`: arti's cache can't be
//! set up by two at once. One that finds `DIR` taken prints `waiting`,
//! and `claimed` once it has it. With `--standby` (a spare netd's) it
//! waits for another to take `DIR` first, then for that one to go.

use std::process::ExitCode;
use std::sync::Arc;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt};

/// What TLS and name resolution read (arti's own TLS to the Tor network),
/// and the user and group databases (arti checks who owns its state
/// directory before trusting it).
const READ_ONLY: &[&str] = &[
    "/etc/passwd",
    "/etc/group",
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/usr/share/ca-certificates",
    "/usr/lib/ssl",
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/gai.conf",
    "/run/systemd/resolve",
];

/// The program, given its arguments (without its name). As a thread of the
/// app (Android, iOS; `enclave_platform::process`) it leaves confining the
/// process alone and talks over the pipes it was given.
pub fn main_with(args: Vec<String>) -> ExitCode {
    let standalone = !enclave_platform::process::in_process();
    if standalone {
        let _ = enclave_sandbox::process();
    }
    #[cfg(feature = "tor")]
    crate::install_tls_provider();
    let flag = |n: &str| {
        args.iter()
            .position(|a| a == n)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let direct = args.iter().any(|a| a == "--direct");
    // A system Tor's SocksPort to dial through instead of embedded arti.
    let socks = match flag("--tor-socks") {
        Some(a) => match a.parse() {
            Ok(p) => Some(p),
            Err(_) => {
                eprintln!("enclave-tord: --tor-socks wants HOST:PORT");
                return ExitCode::FAILURE;
            }
        },
        None => None,
    };
    #[cfg_attr(not(feature = "tor"), allow(unused_mut))]
    let mut bridges: Vec<String> = args
        .windows(2)
        .filter(|p| p[0] == "--bridge")
        .map(|p| p[1].trim().to_string())
        .collect();
    #[cfg(feature = "tor")]
    if args.iter().any(|a| a == "--builtin-bridges") {
        bridges.extend(crate::obfs4pt::builtin());
    }
    if args.iter().any(|a| a == "--snowflake") {
        bridges.extend(crate::managed::builtin_snowflake());
    }
    if args.iter().any(|a| a == "--meek") {
        bridges.extend(crate::managed::builtin_meek());
    }
    let report = args.iter().any(|a| a == "--report");
    let carrier = args.iter().any(|a| a == "--carrier");
    let standby = args.iter().any(|a| a == "--standby");
    let Some(state) = flag("--state").map(std::path::PathBuf::from) else {
        eprintln!("enclave-tord: --state DIR is required");
        return ExitCode::FAILURE;
    };
    if std::fs::create_dir_all(&state).is_err() {
        eprintln!("enclave-tord: can't create {}", state.display());
        return ExitCode::FAILURE;
    }
    // obfs4, Snowflake and WebTunnel run in lyrebird, started now: once confined,
    // this process can't start programs. A system Tor brings its own.
    let needed = crate::managed::needed(&bridges);
    let managed = if needed.is_empty() || direct || socks.is_some() {
        None
    } else {
        let started = crate::managed::in_process(&state, &needed).unwrap_or_else(|| {
            let bin = flag("--pt")
                .map(std::path::PathBuf::from)
                .or_else(crate::managed::binary);
            bin.ok_or_else(|| std::io::Error::other("no lyrebird"))
                .and_then(|b| crate::managed::launch(&b, &state, &needed, PT_START, report))
        });
        match started {
            Ok(m) => Some(m),
            // obfs4 alone has a fallback in this process (`obfs4pt`).
            Err(e) if needed == ["obfs4"] => {
                if report {
                    eprintln!("enclave-tord: {e}; obfs4 in this process");
                }
                None
            }
            Err(e) => {
                eprintln!("enclave-tord: {e}");
                return ExitCode::FAILURE;
            }
        }
    };
    let methods = managed
        .as_ref()
        .map(|m| m.methods.clone())
        .unwrap_or_default();
    let ro = read_only();
    if standalone {
        let fs = enclave_sandbox::filesystem(std::slice::from_ref(&state), &ro, false);
        let sc = enclave_sandbox::syscalls(enclave_sandbox::Profile::Netd, false);
        if report {
            eprintln!("enclave-tord: filesystem {fs}, syscalls {sc}");
        }
    }
    if report {
        crate::socks::REPORT.store(true, std::sync::atomic::Ordering::Relaxed);
    }
    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        return ExitCode::FAILURE;
    };
    let Ok(io) = enclave_platform::process::stdio() else {
        return ExitCode::FAILURE;
    };
    let code = rt.block_on(async move {
        let mut stdin = tokio::io::BufReader::new(tokio::fs::File::from_std(io.input));
        let mut stdout = tokio::fs::File::from_std(io.output);
        let mut secret = String::new();
        if stdin.read_line(&mut secret).await.is_err() || secret.trim().len() < 32 {
            eprintln!("enclave-tord: no secret on stdin");
            return ExitCode::FAILURE;
        }
        let secret = Arc::new(secret.trim().to_string());
        // The state directory, ours alone while we run.
        let _claim = match claim(&state, standby, &mut stdin, &mut stdout).await {
            Ok(Some(c)) => c,
            // netd went away while we waited.
            Ok(None) => return ExitCode::SUCCESS,
            Err(e) => {
                eprintln!("enclave-tord: {}: {e}", state.join(CLAIM).display());
                return ExitCode::FAILURE;
            }
        };
        tokio::select! {
            () = arti_let_go(&state) => {}
            () = gone(&mut stdin) => return ExitCode::SUCCESS,
        }
        let budget = bootstrap_budget(&bridges);
        let boot = tokio::time::timeout(
            budget,
            dialer(direct, socks, &state, &bridges, &methods, report),
        );
        let dialer: Arc<dyn crate::Dialer> = tokio::select! {
            r = boot => match r {
                Ok(Ok(d)) => d,
                // arti says the network filters connections to Tor: said as
                // the budget running out is, with time to spare.
                #[cfg(feature = "tor")]
                Ok(Err(e)) if e.get_ref().is_some_and(|c| c.is::<crate::Filtering>()) => {
                    eprintln!("enclave-tord: {e}");
                    let _ = say(&mut stdout, "blocked").await;
                    return ExitCode::FAILURE;
                }
                Ok(Err(e)) => {
                    eprintln!("enclave-tord: {}", chain(&e));
                    return ExitCode::FAILURE;
                }
                Err(_) => {
                    eprintln!("enclave-tord: Tor isn't up after {budget:?}");
                    let _ = say(&mut stdout, "blocked").await;
                    return ExitCode::FAILURE;
                }
            },
            // netd went away while Tor came up: so do we, rather than
            // keep the state directory from the next one.
            () = gone(&mut stdin) => return ExitCode::SUCCESS,
        };
        // The port the app chose, where helpers share its process (the
        // proxy variables name it), else any.
        let port: u16 = flag("--port").and_then(|p| p.parse().ok()).unwrap_or(0);
        let Ok(listener) = tokio::net::TcpListener::bind(("127.0.0.1", port)).await else {
            return ExitCode::FAILURE;
        };
        let Ok(addr) = listener.local_addr() else {
            return ExitCode::FAILURE;
        };
        if say(&mut stdout, &format!("ready {}", addr.port())).await.is_err() {
            return ExitCode::FAILURE;
        }
        if carrier {
            // netd's requests to onion services and its fetches, over our
            // stdin and stdout (RFC 0010); the SOCKS port stays for nymd.
            #[cfg(feature = "carrier-serve")]
            tokio::select! {
                () = crate::serve(listener, secret, Arc::clone(&dialer)) => {}
                // netd closed our stdin: it's gone, so are we.
                () = crate::carrier::serve(dialer, stdin, stdout) => {}
            }
            #[cfg(not(feature = "carrier-serve"))]
            {
                eprintln!("enclave-tord: --carrier needs a build with Tor");
                return ExitCode::FAILURE;
            }
        } else {
            tokio::select! {
                () = crate::serve(listener, secret, dialer) => {}
                // netd closed our stdin: it's gone, so are we.
                _ = async { let mut l = String::new(); while stdin.read_line(&mut l).await.is_ok_and(|n| n > 0) { l.clear(); } } => {}
            }
        }
        drop(managed);
        ExitCode::SUCCESS
    });
    // Gone at once, without waiting for work still on the runtime's
    // threads: on Windows a tord whose netd went away otherwise stayed,
    // holding the state directory from the next one.
    rt.shutdown_background();
    code
}

/// The file in the state directory a running tord holds locked.
const CLAIM: &str = "enclave-tord.lock";

/// What TLS and name resolution may read (arti's own TLS to the Tor
/// network, and the user and group databases), plus, in a development
/// build, the test CA (`ENCLAVE_NYM_TEST_CA`, the same file the fetcher's
/// roots read): without it the confinement would keep the CA out, and
/// every test front's certificate would fail as an unknown issuer. Never
/// in a release build (the `dev-direct` feature isn't in one).
fn read_only() -> Vec<std::path::PathBuf> {
    let ro: Vec<std::path::PathBuf> = READ_ONLY
        .iter()
        .map(std::path::PathBuf::from)
        .filter(|p| p.exists())
        .collect();
    #[cfg(feature = "dev-direct")]
    if let Some(p) = std::env::var_os("ENCLAVE_NYM_TEST_CA") {
        let p = std::path::PathBuf::from(p);
        if p.exists() {
            return [p].into_iter().chain(ro).collect();
        }
    }
    ro
}

/// How often a waiting tord looks at the state directory again.
const CLAIM_POLL: std::time::Duration = std::time::Duration::from_millis(500);

/// Times in a row a standby tord must find the state directory free
/// before it takes it: the one in use, which doesn't wait, gets it first.
const CLAIM_FREE_FOR: u32 = 5;

/// Take the state directory for this process: lock [`CLAIM`] in it,
/// waiting (and saying so: `waiting`, then `claimed`) while another tord
/// has it. A `standby` one waits until it has seen another holding it, so
/// the netd in use always gets Tor first; and once that one is gone, until
/// the directory has stayed free ([`CLAIM_FREE_FOR`]). The tord it saw may
/// have been one on its way out (the network started again, the app opened
/// again): the one in use, starting then, must get the directory, not the
/// spare: left waiting for the spare, it would never have Tor. `None`: our
/// stdin closed while we waited.
async fn claim(
    state: &std::path::Path,
    standby: bool,
    stdin: &mut (impl tokio::io::AsyncBufRead + Unpin),
    out: &mut tokio::fs::File,
) -> std::io::Result<Option<std::fs::File>> {
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(state.join(CLAIM))?;
    let mut seen_held = !standby;
    let mut free_for = 0;
    let mut waited = false;
    loop {
        match try_lock(&f) {
            Ok(true) if !standby || (seen_held && free_for >= CLAIM_FREE_FOR) => break,
            // Not taken yet by the one we stand in for, or taken by it
            // and let go just now.
            Ok(true) => {
                unlock(&f)?;
                free_for += 1;
            }
            Ok(false) => {
                seen_held = true;
                free_for = 0;
            }
            // A system without file locks: Tor starts unguarded rather than
            // not at all.
            Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
                eprintln!("enclave-tord: no lock for {}: {e}", state.display());
                break;
            }
            Err(e) => return Err(e),
        }
        if !waited {
            say(out, "waiting").await?;
            waited = true;
        }
        tokio::select! {
            () = tokio::time::sleep(CLAIM_POLL) => {}
            () = gone(stdin) => return Ok(None),
        }
    }
    if waited {
        say(out, "claimed").await?;
    }
    Ok(Some(f))
}

/// arti's own lock on its state (`state/state/state.lock`, flock'd), which a
/// client with bridges must hold to itself.
const ARTI_LOCK: &str = "state/state/state.lock";

/// How long a tord waits for the arti before it to let go of [`ARTI_LOCK`].
const ARTI_LET_GO_WITHIN: std::time::Duration = std::time::Duration::from_secs(30);

/// Wait (up to [`ARTI_LET_GO_WITHIN`]) until no arti holds its lock in
/// `state`. Where tord is a thread of the app (Android, iOS), the tord
/// before this one (the bridges just changed) has let go of our claim, but
/// its arti can keep arti's lock a while longer, until that runtime's tasks
/// are gone. A client with bridges then failed at once ("another instance
/// of Arti has the lock"), and the switch ended in "Tor didn't start" until
/// the app restarted. A separate tord process lets go of both as it exits.
async fn arti_let_go(state: &std::path::Path) {
    let until = tokio::time::Instant::now() + ARTI_LET_GO_WITHIN;
    while tokio::time::Instant::now() < until {
        // No lock file yet: no arti has run here.
        let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .open(state.join(ARTI_LOCK))
        else {
            return;
        };
        match try_lock(&f) {
            Ok(true) => {
                let _ = unlock(&f);
                return;
            }
            Ok(false) => tokio::time::sleep(CLAIM_POLL).await,
            Err(_) => return,
        }
    }
}

/// Lock `f` for this process alone, if no one has: `false` when another
/// holds it. flock on Unix (std's lock is missing on Android), std's on
/// Windows.
#[cfg(unix)]
fn try_lock(f: &std::fs::File) -> std::io::Result<bool> {
    use rustix::fs::{FlockOperation, flock};
    match flock(f, FlockOperation::NonBlockingLockExclusive) {
        Ok(()) => Ok(true),
        Err(e) if e == rustix::io::Errno::WOULDBLOCK => Ok(false),
        Err(e) => Err(e.into()),
    }
}

#[cfg(unix)]
fn unlock(f: &std::fs::File) -> std::io::Result<()> {
    rustix::fs::flock(f, rustix::fs::FlockOperation::Unlock).map_err(Into::into)
}

#[cfg(not(unix))]
fn try_lock(f: &std::fs::File) -> std::io::Result<bool> {
    match f.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(e)) => Err(e),
    }
}

#[cfg(not(unix))]
fn unlock(f: &std::fs::File) -> std::io::Result<()> {
    f.unlock()
}

/// Returns once `stdin` has closed. Nothing is read from it: before
/// `ready` netd sends nothing more.
async fn gone(stdin: &mut (impl tokio::io::AsyncBufRead + Unpin)) {
    loop {
        match stdin.fill_buf().await {
            Ok(b) if !b.is_empty() => tokio::time::sleep(CLAIM_POLL).await,
            _ => return,
        }
    }
}

/// An error with what caused it (arti's say which file, which check).
fn chain(e: &(dyn std::error::Error + 'static)) -> String {
    let mut s = e.to_string();
    let mut cause = e.source();
    while let Some(c) = cause {
        let c_s = c.to_string();
        if !s.contains(&c_s) {
            s.push_str(": ");
            s.push_str(&c_s);
        }
        cause = c.source();
    }
    s
}

/// How long lyrebird may take to name its transports' ports.
const PT_START: std::time::Duration = std::time::Duration::from_secs(20);

/// One line to the parent.
async fn say(out: &mut tokio::fs::File, line: &str) -> std::io::Result<()> {
    out.write_all(format!("{line}\n").as_bytes()).await?;
    out.flush().await
}

/// How long Tor may take to come up before this says the network may be
/// blocking it.
const BOOTSTRAP: std::time::Duration = std::time::Duration::from_secs(150);

/// The same, with bridges: a pluggable transport has to be found through
/// its own machinery first (Snowflake waits for a volunteer's browser),
/// and bootstraps measured at 147 s on a live bridged network — 150 s is
/// a coin flip there, not a budget. (RFC 0011's benches.)
const BRIDGED_BOOTSTRAP: std::time::Duration = std::time::Duration::from_secs(300);

/// The bootstrap budget for this run: [`BRIDGED_BOOTSTRAP`] with bridges
/// (Snowflake and friends need the room), [`BOOTSTRAP`] without.
fn bootstrap_budget(bridges: &[String]) -> std::time::Duration {
    if bridges.is_empty() {
        BOOTSTRAP
    } else {
        BRIDGED_BOOTSTRAP
    }
}

async fn dialer(
    direct: bool,
    socks: Option<std::net::SocketAddr>,
    state: &std::path::Path,
    bridges: &[String],
    managed: &[(String, std::net::SocketAddr)],
    report: bool,
) -> std::io::Result<Arc<dyn crate::Dialer>> {
    if direct {
        #[cfg(feature = "dev-direct")]
        return Ok(Arc::new(crate::DirectDialer));
        #[cfg(not(feature = "dev-direct"))]
        return Err(std::io::Error::other("--direct needs a dev-direct build"));
    }
    // A system Tor: ready once its SocksPort takes a connection. It may
    // still be bootstrapping behind that; C-tor holds the requests until
    // it isn't, as arti's bootstrap wait did for ours.
    if let Some(proxy) = socks {
        socks_up(proxy).await?;
        return Ok(Arc::new(crate::socks::SocksDialer { proxy }));
    }
    #[cfg(feature = "tor")]
    {
        let d = crate::ArtiDialer::bootstrap(state, bridges, managed, report).await?;
        Ok(Arc::new(d))
    }
    #[cfg(not(feature = "tor"))]
    {
        let _ = (state, bridges, managed, report);
        Err(std::io::Error::other("built without Tor"))
    }
}

/// How long the SocksPort may take to answer a connection.
const SOCKS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// Check that the SocksPort at `proxy` takes a connection. It may still be
/// bootstrapping behind that; C-tor holds requests until it isn't, as our
/// bootstrap wait held them for arti.
async fn socks_up(proxy: std::net::SocketAddr) -> std::io::Result<()> {
    match tokio::time::timeout(SOCKS_WAIT, tokio::net::TcpStream::connect(proxy)).await {
        Ok(Ok(_)) => Ok(()),
        Ok(Err(e)) => Err(std::io::Error::new(
            e.kind(),
            format!("no SOCKS port at {proxy}: is the system Tor running?"),
        )),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("no answer from the SOCKS port at {proxy}"),
        )),
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn bridges_get_the_longer_bootstrap_budget() {
        use super::{BOOTSTRAP, BRIDGED_BOOTSTRAP, bootstrap_budget};
        assert_eq!(bootstrap_budget(&[]), BOOTSTRAP);
        assert_eq!(
            bootstrap_budget(&["snowflake 192.0.2.3:80 fingerprint=x".into()]),
            BRIDGED_BOOTSTRAP
        );
    }
}

#[cfg(all(test, unix))]
mod claim_tests {
    use super::{
        ARTI_LOCK, CLAIM, CLAIM_FREE_FOR, CLAIM_POLL, arti_let_go, claim, try_lock, unlock,
    };

    /// The network started again (or the app was opened again) while the
    /// last tord still held the state directory: once it lets go, the one
    /// in use takes it, not the spare (which saw the last one holding it,
    /// and would keep Tor from the one in use for as long as it ran).
    #[tokio::test]
    async fn the_one_in_use_gets_the_state_directory_before_the_spare() {
        let state = std::env::temp_dir().join(format!("enclave-tord-claim-{}", std::process::id()));
        std::fs::create_dir_all(&state).unwrap();
        let open = |name: &str| {
            tokio::fs::File::from_std(
                std::fs::OpenOptions::new()
                    .create(true)
                    .read(true)
                    .write(true)
                    .truncate(true)
                    .open(state.join(name))
                    .unwrap(),
            )
        };
        // Another tord has the directory, and lets go of it shortly.
        let last = std::fs::OpenOptions::new()
            .create(true)
            .truncate(false)
            .write(true)
            .open(state.join(CLAIM))
            .unwrap();
        assert!(try_lock(&last).unwrap());
        let taker = |standby: bool, said: &'static str| {
            let state = state.clone();
            let (stdin, kept) = tokio::io::duplex(64);
            let mut stdin = tokio::io::BufReader::new(stdin);
            let mut out = open(said);
            tokio::spawn(async move {
                let _kept = kept;
                claim(&state, standby, &mut stdin, &mut out).await
            })
        };
        let mut in_use = taker(false, "in-use.txt");
        tokio::time::sleep(CLAIM_POLL * 4 / 5).await;
        let mut spare = taker(true, "spare.txt");
        tokio::time::sleep(CLAIM_POLL * 3).await;
        let said = |name: &str| std::fs::read_to_string(state.join(name)).unwrap();
        assert_eq!(said("in-use.txt"), "waiting\n");
        assert_eq!(said("spare.txt"), "waiting\n");
        unlock(&last).unwrap();
        drop(last);
        let ours = tokio::time::timeout(CLAIM_POLL * 4, &mut in_use)
            .await
            .expect("the one in use takes the directory at once")
            .unwrap()
            .unwrap();
        assert!(ours.is_some());
        // The spare stands by still: not its turn while the one in use
        // has it, nor right after it was let go.
        let none = tokio::time::timeout(CLAIM_POLL * (CLAIM_FREE_FOR - 2), &mut spare).await;
        assert!(
            none.is_err(),
            "the spare took the directory from the one in use"
        );
        assert_eq!(said("spare.txt"), "waiting\n");
        // The one in use is gone: the spare's turn.
        drop(ours);
        let theirs = tokio::time::timeout(CLAIM_POLL * (CLAIM_FREE_FOR + 4), &mut spare)
            .await
            .expect("the spare takes the directory once it stays free")
            .unwrap()
            .unwrap();
        assert!(theirs.is_some());
        assert_eq!(said("spare.txt"), "waiting\nclaimed\n");
        let _ = std::fs::remove_dir_all(state);
    }

    /// The bridges changed where tord is a thread of the app: the arti
    /// before still holds its lock on the state for a moment. The next
    /// tord waits for it to let go, rather than fail at once.
    #[tokio::test]
    async fn waits_for_the_arti_before_to_let_go() {
        let state = std::env::temp_dir().join(format!("enclave-tord-arti-{}", std::process::id()));
        let lock = state.join(ARTI_LOCK);
        // No arti has run here yet.
        tokio::time::timeout(CLAIM_POLL, arti_let_go(&state))
            .await
            .unwrap();
        std::fs::create_dir_all(lock.parent().unwrap()).unwrap();
        let held = std::fs::File::create(&lock).unwrap();
        assert!(try_lock(&held).unwrap());
        let wait = tokio::spawn({
            let state = state.clone();
            async move { arti_let_go(&state).await }
        });
        tokio::time::sleep(CLAIM_POLL * 3).await;
        assert!(!wait.is_finished());
        unlock(&held).unwrap();
        tokio::time::timeout(CLAIM_POLL * 3, wait)
            .await
            .unwrap()
            .unwrap();
        let _ = std::fs::remove_dir_all(state);
    }
}
