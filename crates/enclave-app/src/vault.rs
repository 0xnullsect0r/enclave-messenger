//! Start the vault process and talk to it (`docs/15-client.md` §1).
//!
//! The UI creates a private directory (mode 0700), listens on a Unix socket
//! inside it, and starts `enclave-vault` from next to its own executable with
//! a fresh 32-byte token on the child's stdin. The first connection must
//! present that token and (where the kernel reports it) be the child's pid;
//! the socket is then unlinked, so nothing else can connect.
//!
//! On Windows the UI instead creates a named pipe `\\.\pipe\enclave-<random>`
//! as its first and only instance, refusing remote clients, before it
//! starts the vault; the vault connects and presents the token the same
//! way. (The kernel's client process id is not checked there yet: that
//! needs the Win32 API, which this crate's no-`unsafe` rule keeps out.)
//!
//! Commands and outputs cross as [`enclave_ipc`] frames. If the vault
//! exits, the UI shows that instead of pretending to work.

use enclave_ipc::{Cmd, Out, Snapshot};
use enclave_vault::Mode;
use tokio::sync::mpsc;

/// Channels to the engine: commands in, outputs out.
pub type Channels = (mpsc::UnboundedSender<Cmd>, mpsc::UnboundedReceiver<Out>);

/// Where the vault binary should be: next to this executable.
pub fn vault_binary() -> Option<std::path::PathBuf> {
    let exe = std::env::current_exe().ok()?;
    let p = exe.with_file_name(format!("enclave-vault{}", std::env::consts::EXE_SUFFIX));
    p.exists().then_some(p)
}

/// On a phone the vault runs on a thread and outlives the window
/// ([`phone::attach`]); returns its channels (never a separate process).
#[cfg(not(desktop))]
pub fn start(mode: Mode, _single_process: bool) -> (Channels, bool) {
    (phone::attach(mode), false)
}

/// Start the engine: as a separate process when possible, otherwise on a
/// thread. Returns the channels and whether the vault is a separate process.
#[cfg(desktop)]
pub fn start(mode: Mode, single_process: bool) -> (Channels, bool) {
    if !single_process && let Some(bin) = vault_binary() {
        match spawn_process(&bin, &mode) {
            Ok(ch) => return (ch, true),
            Err(e) => eprintln!("enclave: vault process unavailable ({e}); running in-process"),
        }
    }
    (enclave_vault::spawn(mode), false)
}

/// A vault process started and waiting for its connection.
#[cfg(unix)]
struct Launched {
    child: std::process::Child,
    listener: std::os::unix::net::UnixListener,
    token: [u8; enclave_ipc::frame::TOKEN_LEN],
    sock: std::path::PathBuf,
    dir: std::path::PathBuf,
}

/// Start the vault binary at `bin`, its socket in a private folder, and
/// give it its token.
#[cfg(unix)]
fn launch(bin: &std::path::Path, mode: &Mode) -> std::io::Result<Launched> {
    use enclave_ipc::frame;
    use std::io::Write;
    use std::os::unix::fs::DirBuilderExt;

    let mut rng = enclave_crypto::rng::HedgedRng::new().map_err(std::io::Error::other)?;
    let token: [u8; frame::TOKEN_LEN] = rng
        .array("app/vault-token")
        .map_err(std::io::Error::other)?;
    let nonce: [u8; 8] = rng.array("app/vault-dir").map_err(std::io::Error::other)?;
    let name: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let dir = std::env::temp_dir().join(format!("enclave-{name}"));
    std::fs::DirBuilder::new().mode(0o700).create(&dir)?;
    let sock = dir.join("vault.sock");

    let listener = std::os::unix::net::UnixListener::bind(&sock)?;
    listener.set_nonblocking(true)?;
    let mut child = std::process::Command::new(bin)
        .arg("--connect")
        .arg(&sock)
        .args(mode.to_args())
        .stdin(std::process::Stdio::piped())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        writeln!(stdin, "{}", frame::token_hex(&token))?;
    }
    Ok(Launched {
        child,
        listener,
        token,
        sock,
        dir,
    })
}

/// Times a session starts the vault again after it asked to
/// ([`enclave_vault::RESTART`]: its network helpers all stopped).
#[cfg(unix)]
const RESTARTS: u32 = 3;

/// Start the vault binary at `bin` as a separate process.
#[cfg(unix)]
pub fn spawn_process(bin: &std::path::Path, mode: &Mode) -> std::io::Result<Channels> {
    let first = launch(bin, mode)?;
    let (bin, mode) = (bin.to_path_buf(), mode.clone());
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Out>();
    std::thread::Builder::new()
        .name("enclave-vault-link".into())
        .spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            else {
                return;
            };
            rt.block_on(async move {
                let mut next = Some(first);
                let mut restarts = 0;
                while let Some(Launched {
                    mut child,
                    listener,
                    token,
                    sock,
                    dir,
                }) = next.take()
                {
                    let child_pid = child.id();
                    let result: enclave_ipc::Result<()> = async {
                        let listener = tokio::net::UnixListener::from_std(listener)?;
                        let accepted = tokio::time::timeout(
                            std::time::Duration::from_secs(30),
                            listener.accept(),
                        )
                        .await
                        .map_err(|_| std::io::Error::other("vault did not connect"))?;
                        // One connection only: nothing else can reach us now.
                        drop(listener);
                        let _ = std::fs::remove_file(&sock);
                        let _ = std::fs::remove_dir(&dir);
                        let (stream, _) = accepted?;
                        // The kernel's word on who connected: it must be our
                        // child (where the platform reports it), as well as
                        // know the token.
                        if let Some(pid) = stream.peer_cred()?.pid()
                            && u32::try_from(pid).ok() != Some(child_pid)
                        {
                            return Err(enclave_ipc::IpcError::Unauthenticated);
                        }
                        relay(stream, &token, &mut cmd_rx, &out_tx).await
                    }
                    .await;
                    let _ = std::fs::remove_file(&sock);
                    let _ = std::fs::remove_dir(&dir);
                    // Gone by itself asking to be started again (every netd
                    // stopped: on a Mac a downloaded app's first start can
                    // lose them), or ended here.
                    let asked = matches!(child.try_wait(), Ok(Some(s)) if s.code() == Some(enclave_vault::RESTART));
                    let _ = child.kill();
                    let _ = child.wait();
                    if asked && restarts < RESTARTS {
                        restarts += 1;
                        eprintln!("enclave: the vault's network stopped; starting it again");
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        match launch(&bin, &mode) {
                            Ok(l) => {
                                next = Some(l);
                                continue;
                            }
                            Err(e) => eprintln!("enclave: couldn't start the vault again: {e}"),
                        }
                    }
                    if let Err(e) = result {
                        let _ = out_tx.send(Out::Snapshot(Box::new(Snapshot {
                            status: format!("Enclave's vault stopped ({e}). Restart Enclave."),
                            ..Default::default()
                        })));
                    }
                }
            });
        })?;
    Ok((cmd_tx, out_rx))
}

/// Check the vault's token, then carry commands to it and outputs back
/// until either side goes away.
async fn relay<S>(
    stream: S,
    token: &[u8; enclave_ipc::frame::TOKEN_LEN],
    cmd_rx: &mut mpsc::UnboundedReceiver<Cmd>,
    out_tx: &mpsc::UnboundedSender<Out>,
) -> enclave_ipc::Result<()>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite,
{
    use enclave_ipc::frame;
    let (mut rd, mut wr) = tokio::io::split(stream);
    frame::check_token(&mut rd, token).await?;
    loop {
        tokio::select! {
            cmd = cmd_rx.recv() => {
                let Some(cmd) = cmd else { return Ok(()) };
                frame::write_frame(&mut wr, &cmd.encode()).await?;
            }
            body = frame::read_frame(&mut rd) => {
                let out = Out::decode(&body?)?;
                if out_tx.send(out).is_err() {
                    return Ok(());
                }
            }
        }
    }
}

/// Start the vault binary at `bin` as a separate process (Windows: over a
/// named pipe).
#[cfg(windows)]
pub fn spawn_process(bin: &std::path::Path, mode: &Mode) -> std::io::Result<Channels> {
    use enclave_ipc::frame;
    use std::io::Write;
    use tokio::net::windows::named_pipe::ServerOptions;

    let mut rng = enclave_crypto::rng::HedgedRng::new().map_err(std::io::Error::other)?;
    let token: [u8; frame::TOKEN_LEN] = rng
        .array("app/vault-token")
        .map_err(std::io::Error::other)?;
    let nonce: [u8; 16] = rng.array("app/vault-dir").map_err(std::io::Error::other)?;
    let hex: String = nonce.iter().map(|b| format!("{b:02x}")).collect();
    let pipe = format!(r"\\.\pipe\enclave-{hex}");
    let bin = bin.to_path_buf();
    let args = mode.to_args();
    let (cmd_tx, mut cmd_rx) = mpsc::unbounded_channel::<Cmd>();
    let (out_tx, out_rx) = mpsc::unbounded_channel::<Out>();
    let (ready_tx, ready_rx) = std::sync::mpsc::channel::<std::io::Result<()>>();
    std::thread::Builder::new()
        .name("enclave-vault-link".into())
        .spawn(move || {
            let rt = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            rt.block_on(async move {
                // The pipe exists, as its only instance, before the vault
                // starts; nothing remote can open it.
                let server = match ServerOptions::new()
                    .first_pipe_instance(true)
                    .reject_remote_clients(true)
                    .max_instances(1)
                    .create(&pipe)
                {
                    Ok(s) => s,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                let mut cmd = std::process::Command::new(&bin);
                enclave_platform::process::no_window(&mut cmd);
                let mut child = match cmd
                    .arg("--connect")
                    .arg(&pipe)
                    .args(&args)
                    .stdin(std::process::Stdio::piped())
                    .spawn()
                {
                    Ok(c) => c,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e));
                        return;
                    }
                };
                if let Some(mut stdin) = child.stdin.take() {
                    let _ = writeln!(stdin, "{}", frame::token_hex(&token));
                }
                let _ = ready_tx.send(Ok(()));
                let result: enclave_ipc::Result<()> = async {
                    tokio::time::timeout(std::time::Duration::from_secs(30), server.connect())
                        .await
                        .map_err(|_| std::io::Error::other("vault did not connect"))??;
                    relay(server, &token, &mut cmd_rx, &out_tx).await
                }
                .await;
                let _ = child.kill();
                let _ = child.wait();
                if let Err(e) = result {
                    let _ = out_tx.send(Out::Snapshot(Box::new(Snapshot {
                        status: format!("Enclave's vault stopped ({e}). Restart Enclave."),
                        ..Default::default()
                    })));
                }
            });
        })?;
    ready_rx
        .recv()
        .map_err(|_| std::io::Error::other("the vault launcher stopped"))??;
    Ok((cmd_tx, out_rx))
}

/// Start the vault binary at `bin` as a separate process.
#[cfg(not(any(unix, windows)))]
pub fn spawn_process(_: &std::path::Path, _: &Mode) -> std::io::Result<Channels> {
    Err(std::io::Error::other("not supported on this platform yet"))
}

/// On a phone the vault runs as long as the process, not the window: the
/// system can destroy and remake the activity, and with the app in the
/// background (Android's foreground service keeping it alive) messages
/// still arrive and are announced. One vault per process; each window
/// attaches to it, and while none is, what it would have shown as a
/// notification goes to the phone's notifications.
#[cfg(not(desktop))]
pub mod phone {
    use super::{Channels, Cmd, Out};
    use enclave_ipc::{CALL_NOTICE, VIDEO_CALL_NOTICE};
    use enclave_vault::Mode;
    use std::sync::{Arc, Mutex, OnceLock};
    use tokio::sync::mpsc;

    struct Shared {
        tx: mpsc::UnboundedSender<Cmd>,
        window: Arc<Mutex<Option<mpsc::UnboundedSender<Out>>>>,
        /// What the vault last said the window shows, for the next window
        /// ([`attach`]).
        shown: Arc<Mutex<Option<Out>>>,
    }

    static ENGINE: OnceLock<Shared> = OnceLock::new();

    /// What the system's call handling (CallKit, Android's
    /// ConnectionService) was told of the call, from each snapshot: the
    /// call's state, and an answer the system's screen gave before the
    /// offer arrived (a push's call screen on iOS).
    #[derive(Default)]
    struct SystemCall {
        state: u8,
        early_answer: bool,
    }

    static SYSTEM_CALL: Mutex<SystemCall> = Mutex::new(SystemCall {
        state: 0,
        early_answer: false,
    });

    /// Tell the system how the call goes. Returns a command when an early
    /// answer is now due.
    fn see_call(s: &enclave_ipc::Snapshot) -> Option<Cmd> {
        use enclave_platform::phone as p;
        let c = &s.call;
        let mut sys = SYSTEM_CALL.lock().ok()?;
        // With previews off, the system's screens (the lock screen, a car)
        // don't name the caller either.
        let name = if s.previews && !c.name.is_empty() {
            c.name.as_str()
        } else {
            "Enclave"
        };
        let was = sys.state;
        sys.state = c.state;
        let live = |st: u8| (1..=4).contains(&st);
        match c.state {
            1 if !live(was) => p::report_outgoing_call(name, c.video),
            2 if !live(was) => {
                p::report_incoming_call(name, c.video);
                if std::mem::take(&mut sys.early_answer) {
                    return Some(Cmd::AnswerCall);
                }
            }
            4 if was != 4 => p::report_call_connected(),
            0 | 5 if live(was) => p::report_call_ended(),
            _ => {}
        }
        None
    }

    /// A button on the system's call screen.
    fn call_button(e: &enclave_platform::phone::Event) -> Option<Cmd> {
        use enclave_platform::phone::Event;
        let mut sys = SYSTEM_CALL.lock().ok()?;
        match e {
            Event::CallAnswered if sys.state == 2 => Some(Cmd::AnswerCall),
            Event::CallAnswered => {
                // Nothing rings yet: answer once the offer is in.
                sys.early_answer = sys.state == 0 || sys.state == 5;
                None
            }
            Event::CallEnded => {
                sys.early_answer = false;
                match sys.state {
                    2 => Some(Cmd::DeclineCall),
                    1 | 3 | 4 => Some(Cmd::EndCall),
                    _ => None,
                }
            }
            Event::CallMuted(on) => Some(Cmd::CallMute(*on)),
            _ => None,
        }
    }

    /// The process's vault, started with `mode` if there is none yet;
    /// whether it was started now.
    fn engine(mode: Mode) -> (&'static Shared, bool) {
        let mut fresh = false;
        let shared = ENGINE.get_or_init(|| {
            fresh = true;
            let (tx, mut out_rx) = enclave_vault::spawn(mode);
            let window: Arc<Mutex<Option<mpsc::UnboundedSender<Out>>>> = Arc::new(Mutex::new(None));
            let shown: Arc<Mutex<Option<Out>>> = Arc::new(Mutex::new(None));
            let saw = Arc::clone(&shown);
            let to = Arc::clone(&window);
            let answer = tx.clone();
            let _ = std::thread::Builder::new()
                .name("enclave-outputs".into())
                .spawn(move || {
                    while let Some(out) = out_rx.blocking_recv() {
                        let out = match out {
                            Out::Snapshot(snap) => {
                                if let Some(cmd) = see_call(&snap) {
                                    let _ = answer.send(cmd);
                                }
                                Out::Snapshot(snap)
                            }
                            // The system's call screen rings (CallKit,
                            // Android's call notification), not a message
                            // notification.
                            Out::Notify(n)
                                if n.title == CALL_NOTICE || n.title == VIDEO_CALL_NOTICE =>
                            {
                                continue;
                            }
                            out => out,
                        };
                        // Not held over the window's lock: `attach` takes
                        // that one first.
                        if matches!(out, Out::Snapshot(_))
                            && let Ok(mut last) = saw.lock()
                        {
                            *last = Some(out.clone());
                        }
                        let Ok(mut w) = to.lock() else {
                            return;
                        };
                        let out = match w.as_ref() {
                            Some(win) => match win.send(out) {
                                Ok(()) => continue,
                                Err(e) => {
                                    // The window is gone.
                                    *w = None;
                                    e.0
                                }
                            },
                            None => out,
                        };
                        if let Out::Notify(n) = out {
                            let n = crate::i18n::notice(n);
                            enclave_platform::phone::notify(
                                &n.title,
                                &crate::format::preview(&n.body),
                            );
                        }
                    }
                });
            // What the phone says on its own becomes commands.
            let events = tx.clone();
            enclave_platform::phone::on_event(move |e| {
                use enclave_platform::phone::Event;
                let cmd = match e {
                    Event::Visible(v) => Cmd::Visible(v),
                    Event::PushToken(p, t) => Cmd::PushToken(p, t),
                    Event::Wake => Cmd::Wake,
                    Event::OpenLink(l) => Cmd::OpenLink(l),
                    e => match call_button(&e) {
                        Some(cmd) => cmd,
                        None => return,
                    },
                };
                let _ = events.send(cmd);
            });
            Shared { tx, window, shown }
        });
        (shared, fresh)
    }

    /// The process's vault (started with `mode` the first time), with a
    /// fresh output channel for this window.
    pub fn attach(mode: Mode) -> Channels {
        let (shared, _) = engine(mode);
        let (out_tx, out_rx) = mpsc::unbounded_channel();
        // What the vault last said comes at once: a vault already going
        // (the system starts it again as an update lands) is asked below,
        // and it used to be a minute until it answered on a slow network
        // (as long as Tor takes to connect the mixnet), the window on
        // "Opening Enclave…" all the while.
        if let Ok(mut w) = shared.window.lock() {
            if let Ok(last) = shared.shown.lock()
                && let Some(last) = &*last
            {
                let _ = out_tx.send(last.clone());
            }
            *w = Some(out_tx);
        }
        // The whole state, from now on this window's: a vault started just
        // now may have said it (the profile opened) before the window was
        // there to hear, and the window then stayed on the welcome screen.
        let _ = shared.tx.send(Cmd::Reattach);
        (shared.tx.clone(), out_rx)
    }

    /// Start the process's vault with no window (Android's background
    /// service), if it isn't running.
    pub fn run(mode: Mode) {
        let _ = engine(mode);
    }

    /// A command to the running vault (a push token, a wake), if there is
    /// one.
    pub fn send(cmd: Cmd) -> bool {
        ENGINE.get().is_some_and(|s| s.tx.send(cmd).is_ok())
    }
}
