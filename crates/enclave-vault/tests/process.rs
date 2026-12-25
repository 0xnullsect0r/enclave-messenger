//! The real vault binary over a Unix socket: token handshake, commands in,
//! snapshots out, and recovery words only on request.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use enclave_ipc::frame::{self, TOKEN_LEN};
use enclave_ipc::{Cmd, Out, Snapshot};
use std::io::Write;
use std::process::{Command, Stdio};
use std::time::Duration;
use tokio::net::UnixListener;

const BIN: &str = env!("CARGO_BIN_EXE_enclave-vault");

async fn next_snapshot<R: tokio::io::AsyncRead + Unpin>(
    rd: &mut R,
    want: impl Fn(&Snapshot) -> bool,
) -> Snapshot {
    loop {
        let body = tokio::time::timeout(Duration::from_secs(300), frame::read_frame(rd))
            .await
            .expect("vault answered in time")
            .unwrap();
        if let Out::Snapshot(s) = Out::decode(&body).unwrap()
            && want(&s)
        {
            return *s;
        }
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn vault_process_serves_the_ui() {
    let dir = std::env::temp_dir().join(format!("enclave-vault-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("v.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let token = [0x5a; TOKEN_LEN];

    let mut child = Command::new(BIN)
        .env("ENCLAVE_KEYSTORE", "file")
        .arg("--connect")
        .arg(&sock)
        .arg("--demo")
        .arg("--report")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", frame::token_hex(&token)).unwrap();

    let (stream, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (mut rd, mut wr) = tokio::io::split(stream);
    frame::check_token(&mut rd, &token).await.unwrap();

    let send = |c: Cmd| c.encode();
    frame::write_frame(&mut wr, &send(Cmd::Create("Robin".into(), String::new())))
        .await
        .unwrap();
    let s = next_snapshot(&mut rd, |s| s.my_name == "Robin" && !s.requests.is_empty()).await;
    assert!(s.recovery_words.is_empty(), "words stay in the vault");
    assert_eq!(s.requests[0].name, "Sam (demo)");

    frame::write_frame(&mut wr, &send(Cmd::RevealWords(true)))
        .await
        .unwrap();
    frame::write_frame(&mut wr, &send(Cmd::Select(String::new())))
        .await
        .unwrap();
    let s = next_snapshot(&mut rd, |s| !s.recovery_words.is_empty()).await;
    assert_eq!(s.recovery_words.len(), 24);
    frame::write_frame(&mut wr, &send(Cmd::RevealWords(false)))
        .await
        .unwrap();
    frame::write_frame(&mut wr, &send(Cmd::Select(String::new())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.recovery_words.is_empty()).await;

    // Accept Sam's request, send a file, then save it back: the bytes cross
    // the process boundary both ways.
    let sam = s.requests[0].id.clone();
    frame::write_frame(&mut wr, &send(Cmd::Accept(sam.clone())))
        .await
        .unwrap();
    frame::write_frame(&mut wr, &send(Cmd::Select(sam.clone())))
        .await
        .unwrap();
    let file: Vec<u8> = (0..70_000u32).map(|i| (i * 7) as u8).collect();
    frame::write_frame(
        &mut wr,
        &send(Cmd::SendFile(
            sam.clone(),
            "notes.txt".into(),
            file.clone(),
            "for you".into(),
        )),
    )
    .await
    .unwrap();
    let s = next_snapshot(&mut rd, |s| {
        s.messages.iter().any(|m| m.file == "notes.txt")
    })
    .await;
    let seq = s
        .messages
        .iter()
        .find(|m| m.file == "notes.txt")
        .unwrap()
        .seq;
    frame::write_frame(&mut wr, &send(Cmd::SaveFile(sam, seq)))
        .await
        .unwrap();
    let saved = loop {
        let body = tokio::time::timeout(Duration::from_secs(120), frame::read_frame(&mut rd))
            .await
            .unwrap()
            .unwrap();
        if let Out::File(name, bytes) = Out::decode(&body).unwrap() {
            break (name, bytes);
        }
    };
    assert_eq!(saved, ("notes.txt".to_string(), file));

    // The UI goes away: the vault exits, reporting its hardening.
    drop(rd);
    drop(wr);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let report = String::from_utf8_lossy(&out.stderr);
    assert!(report.contains("no_core_dumps: true"), "{report}");
    if cfg!(target_os = "linux") {
        assert!(report.contains("not_dumpable: true"), "{report}");
        assert!(report.contains("no_new_privs: true"), "{report}");
        assert!(report.contains("syscalls: \"filtered\""), "{report}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn vault_refuses_to_start_without_a_token() {
    let mut child = Command::new(BIN)
        .env("ENCLAVE_KEYSTORE", "file")
        .args(["--connect", "/nonexistent", "--demo"])
        .stdin(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "not-a-token").unwrap();
    assert!(!child.wait().unwrap().success());
    let status = Command::new(BIN)
        .env("ENCLAVE_KEYSTORE", "file")
        .status()
        .unwrap();
    assert!(!status.success());
}

/// A minimal dev server over TCP (the framing `enclave-server` uses), with
/// a real identity and key bundle. Returns its address and id.
async fn dev_server() -> (std::net::SocketAddr, [u8; 16]) {
    let (addr, id, _) = dev_server_with_identity().await;
    (addr, id)
}

/// [`dev_server`], with the server's identity key too (for a server list).
async fn dev_server_with_identity() -> (
    std::net::SocketAddr,
    [u8; 16],
    enclave_crypto::sig::CompositePublic,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let now = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
    };
    let mut rng = enclave_crypto::rng::HedgedRng::new().unwrap();
    let identity = enclave_crypto::sig::CompositeSigningKey::generate(&mut rng).unwrap();
    let id = enclave_federation::server_id(identity.public());
    let public = identity.public().clone();
    let mut server = enclave_server::Server::new(
        enclave_server::Config {
            id,
            effort_request: 4,
            effort_claim: 1,
            blob_tokens_per_day: 64,
            ..Default::default()
        },
        (now() / 86_400) as u32,
    )
    .unwrap();
    let key = server.public_key().unwrap();
    server.set_key_bundle(
        enclave_federation::KeyBundle::sign(&identity, &[key], &mut rng)
            .unwrap()
            .encode(),
    );
    let server = std::sync::Arc::new(tokio::sync::Mutex::new(server));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                return;
            };
            let server = std::sync::Arc::clone(&server);
            tokio::spawn(async move {
                loop {
                    let mut len = [0u8; 4];
                    if sock.read_exact(&mut len).await.is_err() {
                        return;
                    }
                    let mut buf = vec![0u8; u32::from_be_bytes(len) as usize];
                    if sock.read_exact(&mut buf).await.is_err() {
                        return;
                    }
                    let reply = {
                        let mut s = server.lock().await;
                        if buf.is_empty() {
                            s.key_bundle().to_vec()
                        } else {
                            s.handle(&buf, now())
                        }
                    };
                    if sock
                        .write_all(&(reply.len() as u32).to_be_bytes())
                        .await
                        .is_err()
                        || sock.write_all(&reply).await.is_err()
                    {
                        return;
                    }
                }
            });
        }
    });
    (addr, id, public)
}

/// Start the vault binary on `profile` against `addr` and connect to it.
async fn start_vault(
    dir: &std::path::Path,
    (addr, id): (std::net::SocketAddr, [u8; 16]),
    profile: &std::path::Path,
    name: &str,
) -> (
    std::process::Child,
    tokio::io::ReadHalf<tokio::net::UnixStream>,
    tokio::io::WriteHalf<tokio::net::UnixStream>,
) {
    let sock = dir.join(name);
    let listener = UnixListener::bind(&sock).unwrap();
    let token = [0x33; TOKEN_LEN];
    let mut child = Command::new(BIN)
        .env("ENCLAVE_KEYSTORE", "file")
        .arg("--connect")
        .arg(&sock)
        .args(["--server", &format!("{}={addr}", hex(&id)), "--profile"])
        .arg(profile)
        .arg("--report")
        .stdin(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", frame::token_hex(&token)).unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (mut rd, wr) = tokio::io::split(stream);
    frame::check_token(&mut rd, &token).await.unwrap();
    (child, rd, wr)
}

/// A profile on disk against a TCP server, with the vault confined to its
/// profile directory: creating the account (database, keystore) still works,
/// and an Enclave PIN locks it: "Lock now", a wrong PIN, the right one, a
/// restarted vault that starts locked and asks for 6 digits, a PIN that
/// isn't 4 or 6 digits refused, a change to 4 digits, and wrong tries that
/// a restart doesn't forget.
#[tokio::test(flavor = "multi_thread")]
async fn sandboxed_vault_keeps_its_profile() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-fs-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "v1.sock").await;
    let send = |c: Cmd| c.encode();
    frame::write_frame(&mut wr, &send(Cmd::Create("Robin".into(), "246810".into())))
        .await
        .unwrap();
    let s = next_snapshot(&mut rd, |s| s.my_name == "Robin").await;
    assert!(s.my_link.starts_with("enclave:") && s.can_lock);
    assert_eq!(s.pin_length, 6, "the window asks for 6 digits");
    assert!(profile.join("profile.redb").exists());

    frame::write_frame(&mut wr, &send(Cmd::Lock)).await.unwrap();
    let s = next_snapshot(&mut rd, |s| s.locked).await;
    assert!(s.my_name.is_empty(), "nothing shown while locked");
    frame::write_frame(&mut wr, &send(Cmd::Unlock("135790".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.locked && !s.unlock_error.is_empty()).await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("246810".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    drop(rd);
    drop(wr);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let report = String::from_utf8_lossy(&out.stderr);
    assert!(!report.contains("filesystem: \"error\""), "{report}");
    // The account was created against the server, through netd (when it
    // was built: `cargo test --workspace` builds it, `-p enclave-vault`
    // alone doesn't).
    let netd = std::path::Path::new(BIN).with_file_name("enclave-netd");
    if cfg!(target_os = "linux") && netd.exists() {
        assert!(report.contains("network: \"netd\""), "{report}");
    }
    if netd.with_file_name("enclave-mediad").exists() {
        assert!(report.contains("media: \"mediad\""), "{report}");
    }
    if cfg!(target_os = "linux") {
        assert!(report.contains("syscalls: \"filtered\""), "{report}");
    }
    eprintln!("{report}");

    // A new vault on the same profile starts locked.
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "v2.sock").await;
    frame::write_frame(&mut wr, &send(Cmd::Select(String::new())))
        .await
        .unwrap();
    let s = next_snapshot(&mut rd, |s| s.locked).await;
    assert_eq!(s.pin_length, 6, "known before the profile opens (lock.bin)");
    frame::write_frame(&mut wr, &send(Cmd::Unlock("246810".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    // Not a PIN: refused.
    for bad in ["battery staple", "12345"] {
        frame::write_frame(&mut wr, &send(Cmd::SetPassphrase(bad.into())))
            .await
            .unwrap();
        next_snapshot(&mut rd, |s| {
            s.status.contains("4 or 6") || s.status.contains("digits only")
        })
        .await;
    }
    // Change it to 4 digits: the old one stops working after a restart,
    // the new one opens.
    frame::write_frame(&mut wr, &send(Cmd::SetPassphrase("1357".into())))
        .await
        .unwrap();
    let s = next_snapshot(&mut rd, |s| s.status.starts_with("Enclave PIN set")).await;
    assert_eq!(s.pin_length, 4);
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "v3.sock").await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("246810".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.locked && !s.unlock_error.is_empty()).await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("1357".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    // Five wrong tries, then a restart: the sixth still has to wait.
    frame::write_frame(&mut wr, &send(Cmd::Lock)).await.unwrap();
    next_snapshot(&mut rd, |s| s.locked).await;
    for i in 0..5 {
        frame::write_frame(&mut wr, &send(Cmd::Unlock(format!("000{i}"))))
            .await
            .unwrap();
        next_snapshot(&mut rd, |s| {
            s.locked && s.unlock_error.contains("isn't right")
        })
        .await;
    }
    // Commands go in order: this one answering means all five counted.
    frame::write_frame(&mut wr, &send(Cmd::Unlock("1357".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| {
        s.locked && s.unlock_error.starts_with("Too many tries")
    })
    .await;
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "v4.sock").await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("1357".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| {
        s.locked && s.unlock_error.starts_with("Too many tries")
    })
    .await;
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The idle lock of a profile behind its Enclave PIN covers the screen
/// only (`docs/14-storage.md` §5): the profile stays open (and so keeps
/// receiving), the PIN opens it at once (no Argon2id run), a wrong one is
/// refused, and after the close-after time the profile itself closes.
#[tokio::test(flavor = "multi_thread")]
async fn the_idle_lock_covers_the_screen_and_the_profile_closes_later() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-sl-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "s1.sock").await;
    let send = |c: Cmd| c.encode();
    frame::write_frame(&mut wr, &send(Cmd::Create("Robin".into(), "2468".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.my_name == "Robin").await;
    frame::write_frame(&mut wr, &send(Cmd::SetCloseAfter(60)))
        .await
        .unwrap();
    frame::write_frame(&mut wr, &send(Cmd::SetLockTimeout(1)))
        .await
        .unwrap();
    // Locked by the idle timeout: the PIN pad (not the app PIN's), and the
    // profile still open.
    let s = next_snapshot(&mut rd, |s| s.locked).await;
    assert!(!s.pin_lock && s.pin_length == 4 && s.can_lock, "{s:?}");
    assert!(s.my_name.is_empty(), "nothing shown while locked");
    frame::write_frame(&mut wr, &send(Cmd::Unlock("1111".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| {
        s.locked && s.unlock_error.contains("isn't right")
    })
    .await;
    let t = std::time::Instant::now();
    frame::write_frame(&mut wr, &send(Cmd::Unlock("2468".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    assert!(
        t.elapsed() < Duration::from_secs(3),
        "the held PIN, not an Argon2id run: {:?}",
        t.elapsed()
    );
    // Locked again, and left: after a minute the profile closes.
    let s = next_snapshot(&mut rd, |s| s.locked).await;
    assert!(s.can_lock);
    let s = tokio::time::timeout(
        Duration::from_secs(120),
        next_snapshot(&mut rd, |s| s.locked && !s.can_lock),
    )
    .await
    .expect("closed after the close-after time");
    assert_eq!(s.pin_length, 4);
    // It opens with the PIN as at a start.
    frame::write_frame(&mut wr, &send(Cmd::Unlock("2468".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The emergency PIN on a profile closed behind its Enclave PIN: the store
/// is tried first (one Argon2id run for the right PIN), and only a PIN that
/// doesn't open it is checked against the emergency one, which erases.
#[tokio::test(flavor = "multi_thread")]
async fn the_emergency_pin_erases_a_closed_profile() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-ep-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "e1.sock").await;
    let send = |c: Cmd| c.encode();
    frame::write_frame(&mut wr, &send(Cmd::Create("Robin".into(), "2468".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.my_name == "Robin").await;
    frame::write_frame(&mut wr, &send(Cmd::SetEmergencyPin("8642".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| s.status.starts_with("Emergency PIN set")).await;
    frame::write_frame(&mut wr, &send(Cmd::Lock)).await.unwrap();
    next_snapshot(&mut rd, |s| s.locked).await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("1111".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| {
        s.locked && s.unlock_error.contains("isn't right")
    })
    .await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("2468".into())))
        .await
        .unwrap();
    next_snapshot(&mut rd, |s| !s.locked && s.my_name == "Robin").await;
    frame::write_frame(&mut wr, &send(Cmd::Lock)).await.unwrap();
    next_snapshot(&mut rd, |s| s.locked).await;
    frame::write_frame(&mut wr, &send(Cmd::Unlock("8642".into())))
        .await
        .unwrap();
    loop {
        let body = tokio::time::timeout(Duration::from_secs(120), frame::read_frame(&mut rd))
            .await
            .unwrap()
            .unwrap();
        if matches!(
            Out::decode(&body).unwrap(),
            Out::Effect(enclave_ipc::Effect::Erased)
        ) {
            break;
        }
    }
    let s = next_snapshot(&mut rd, |s| !s.locked).await;
    assert!(s.my_name.is_empty(), "a new start");
    // The welcome screen offers setup again, not "Opening your profile…".
    assert!(!s.has_profile, "nothing is on the device after the erase");
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A profile without a passphrase (a phone's, or a desktop's when none was
/// set) opens again in the next vault, with no step: the window shows the
/// account, not the welcome screen. Quitting and starting again forgot it
/// on Android and on KDE.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_without_a_passphrase_opens_again() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-np-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "n1.sock").await;
    frame::write_frame(
        &mut wr,
        &Cmd::Create("Robin".into(), String::new()).encode(),
    )
    .await
    .unwrap();
    next_snapshot(&mut rd, |s| s.my_name == "Robin").await;
    drop(rd);
    drop(wr);
    let out = tokio::task::spawn_blocking(move || child.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    // Nothing sent: the state the vault starts with is the account.
    let (child, mut rd, wr) = start_vault(&dir, addr, &profile, "n2.sock").await;
    let s = next_snapshot(&mut rd, |s| !s.my_name.is_empty() || !s.status.is_empty()).await;
    assert_eq!(s.my_name, "Robin", "status: {}", s.status);
    assert!(!s.locked);
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// A profile that is there but doesn't open (here: not a database at all)
/// is said, after its tries, and setting up again is refused: the file is
/// left as it was, not replaced by a new account.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_that_doesnt_open_is_never_replaced() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-bad-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let profile = dir.join("profile");
    std::fs::create_dir_all(&profile).unwrap();
    let junk = b"not a database".to_vec();
    std::fs::write(profile.join("profile.redb"), &junk).unwrap();
    let (child, mut rd, mut wr) = start_vault(&dir, addr, &profile, "b1.sock").await;
    let s = next_snapshot(&mut rd, |s| s.status.contains("didn't open")).await;
    assert!(s.my_name.is_empty());
    assert!(s.has_profile && s.open_failed, "the window offers no setup");
    frame::write_frame(
        &mut wr,
        &Cmd::Create("Robin".into(), String::new()).encode(),
    )
    .await
    .unwrap();
    let s = next_snapshot(&mut rd, |s| s.status.contains("Nothing was changed")).await;
    assert!(s.my_name.is_empty(), "no new account");
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait_with_output()).await;
    assert_eq!(std::fs::read(profile.join("profile.redb")).unwrap(), junk);
    let _ = std::fs::remove_dir_all(&dir);
}

/// The profile open in one vault (a copy of Enclave still running or
/// still closing) and a second vault started on it: the second says it is
/// waiting, never offers to set up, and opens the account once the first
/// one's window is gone (it exits). Before, it gave up after 20 tries and
/// the window showed setup over the account.
#[tokio::test(flavor = "multi_thread")]
async fn a_profile_open_in_another_copy_is_waited_for() {
    let addr = dev_server().await;
    let dir = std::env::temp_dir().join(format!("enclave-vault-two-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let profile = dir.join("profile");
    let (first, mut rd1, mut wr1) = start_vault(&dir, addr, &profile, "t1.sock").await;
    frame::write_frame(
        &mut wr1,
        &Cmd::Create("Robin".into(), String::new()).encode(),
    )
    .await
    .unwrap();
    next_snapshot(&mut rd1, |s| s.my_name == "Robin").await;
    let (second, mut rd2, wr2) = start_vault(&dir, addr, &profile, "t2.sock").await;
    let s = next_snapshot(&mut rd2, |s| s.status.contains("Waiting for it to close")).await;
    assert!(s.has_profile, "no setup over it");
    assert!(!s.open_failed);
    assert!(s.my_name.is_empty());
    // The first copy's window goes: it exits, and the second opens.
    drop(rd1);
    drop(wr1);
    let out = tokio::task::spawn_blocking(move || first.wait_with_output())
        .await
        .unwrap()
        .unwrap();
    assert!(out.status.success(), "{:?}", out.status);
    let s = next_snapshot(&mut rd2, |s| s.my_name == "Robin").await;
    assert!(!s.status.contains("didn't open"), "status: {}", s.status);
    drop(rd2);
    drop(wr2);
    let _ = tokio::task::spawn_blocking(move || second.wait_with_output()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// The app lock and the emergency PIN (`docs/14-storage.md` §5): the window
/// locks after the idle time and only the app PIN opens it; the emergency
/// PIN can't be the app PIN, and entered at the lock screen it erases
/// everything and goes back to the welcome screen.
#[tokio::test(flavor = "multi_thread")]
async fn app_lock_and_emergency_pin() {
    let dir = std::env::temp_dir().join(format!("enclave-vault-lock-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let sock = dir.join("v.sock");
    let listener = UnixListener::bind(&sock).unwrap();
    let token = [0x6b; TOKEN_LEN];
    let mut child = Command::new(BIN)
        .env("ENCLAVE_KEYSTORE", "file")
        .arg("--connect")
        .arg(&sock)
        .arg("--demo")
        .stdin(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    writeln!(child.stdin.take().unwrap(), "{}", frame::token_hex(&token)).unwrap();
    let (stream, _) = tokio::time::timeout(Duration::from_secs(30), listener.accept())
        .await
        .unwrap()
        .unwrap();
    let (mut rd, mut wr) = tokio::io::split(stream);
    frame::check_token(&mut rd, &token).await.unwrap();
    macro_rules! send {
        ($c:expr) => {
            frame::write_frame(&mut wr, &$c.encode()).await.unwrap()
        };
    }

    send!(Cmd::Create("Robin".into(), String::new()));
    next_snapshot(&mut rd, |s| s.my_name == "Robin").await;
    send!(Cmd::SetAppLock("12".into()));
    next_snapshot(&mut rd, |s| s.status.contains("at least")).await;
    send!(Cmd::SetAppLock("2468".into()));
    next_snapshot(&mut rd, |s| s.app_lock).await;
    send!(Cmd::SetEmergencyPin("2468".into()));
    next_snapshot(&mut rd, |s| s.status.contains("app PIN")).await;
    send!(Cmd::SetEmergencyPin("1357".into()));
    next_snapshot(&mut rd, |s| s.status.starts_with("Emergency PIN set")).await;
    // Idle for a second: locked at the next tick, and nothing shows.
    send!(Cmd::SetLockTimeout(1));
    let s = next_snapshot(&mut rd, |s| s.locked).await;
    assert!(s.pin_lock && s.my_name.is_empty() && s.contacts.is_empty());
    send!(Cmd::Select(String::new()));
    send!(Cmd::Unlock("0000".into()));
    next_snapshot(&mut rd, |s| s.locked && !s.unlock_error.is_empty()).await;
    send!(Cmd::Unlock("2468".into()));
    let s = next_snapshot(&mut rd, |s| !s.locked).await;
    assert_eq!(s.my_name, "Robin");
    assert_eq!(s.lock_timeout, 1);

    // The emergency PIN at the lock screen: everything goes.
    send!(Cmd::Lock);
    next_snapshot(&mut rd, |s| s.locked).await;
    send!(Cmd::Unlock("1357".into()));
    let erased = loop {
        let body = tokio::time::timeout(Duration::from_secs(60), frame::read_frame(&mut rd))
            .await
            .unwrap()
            .unwrap();
        match Out::decode(&body).unwrap() {
            Out::Effect(enclave_ipc::Effect::Erased) => break true,
            _ => continue,
        }
    };
    assert!(erased);
    let s = next_snapshot(&mut rd, |s| !s.locked).await;
    assert!(s.my_name.is_empty() && !s.app_lock, "a new start");
    drop(rd);
    drop(wr);
    let _ = tokio::task::spawn_blocking(move || child.wait()).await;
    let _ = std::fs::remove_dir_all(&dir);
}

/// The server picker, moving the account and voting a group onto another
/// server (`docs/15-client.md` §1.1a, `docs/12-servers.md` §4,
/// `docs/07-groups.md` §4): with a signed list and no home named, the vault
/// offers the listed servers taking accounts (not one with weight 0),
/// picks one, takes another choice, sets up there, and moves when asked.
#[tokio::test(flavor = "multi_thread")]
async fn picks_a_server_from_the_list_and_moves() {
    use enclave_federation::{FoundationKey, ListedServer, ServerList};
    let (a_addr, a, a_pk) = dev_server_with_identity().await;
    let (b_addr, b, b_pk) = dev_server_with_identity().await;
    let (c_addr, c, c_pk) = dev_server_with_identity().await;
    let mut rng = enclave_crypto::rng::HedgedRng::new().unwrap();
    let foundation = FoundationKey::generate(&mut rng).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let listed = |identity, domain: &str, weight| ListedServer {
        identity,
        domain: domain.into(),
        operator: format!("Operator of {domain}"),
        family: domain.into(),
        nym_address: String::new(),
        onion: String::new(),
        weight,
        kt: None,
    };
    let list = ServerList {
        seq: 1,
        issued: now,
        expires: now + 30 * 86_400,
        witness_threshold: 0,
        servers: vec![
            listed(a_pk, "a.example", 1),
            listed(b_pk, "b.example", 0),
            listed(c_pk, "c.example", 1),
        ],
        witnesses: Vec::new(),
        relays: Vec::new(),
        push: Vec::new(),
        credgates: Vec::new(),
    };
    let dir = std::env::temp_dir().join(format!("enclave-vault-pick-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(dir.join("list"), list.sign(&foundation, &mut rng).unwrap()).unwrap();
    std::fs::write(dir.join("foundation"), foundation.public().encode()).unwrap();
    let route = |addr: std::net::SocketAddr| enclave_net::transport::Route::Tcp(addr);
    let mode = enclave_vault::Mode::Server {
        profile: dir.join("profile"),
        home: None,
        // Development routes to all three (a list would give Nym ones).
        others: vec![(a, route(a_addr)), (b, route(b_addr)), (c, route(c_addr))],
        nym_env: false,
        kt_pins: None,
        foundation: Some(dir.join("foundation")),
        server_list: Some(dir.join("list")),
        shaping: false,
    };
    assert_eq!(
        enclave_vault::Mode::from_args(&mode.to_args()).unwrap(),
        mode,
        "round trip without a home"
    );
    enclave_vault::keystore::use_files_only();
    let (tx, mut rx) = enclave_vault::spawn(mode);
    async fn wait(
        rx: &mut tokio::sync::mpsc::UnboundedReceiver<Out>,
        what: &str,
        f: impl Fn(&enclave_ipc::Snapshot) -> bool,
    ) -> enclave_ipc::Snapshot {
        tokio::time::timeout(Duration::from_secs(120), async {
            loop {
                match rx.recv().await {
                    Some(Out::Snapshot(s)) if f(&s) => return *s,
                    Some(_) => {}
                    None => panic!("the engine stopped"),
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("no snapshot with {what}"))
    }
    tx.send(Cmd::Select(String::new())).unwrap();
    let s = wait(&mut rx, "the picker", |s| !s.servers.is_empty()).await;
    let ids: Vec<_> = s.servers.iter().map(|r| r.id.clone()).collect();
    assert_eq!(ids, vec![hex(&a), hex(&c)], "b takes no new accounts");
    assert!(
        s.home == hex(&a) || s.home == hex(&c),
        "picked one: {}",
        s.home
    );
    // b can't be picked; c can.
    tx.send(Cmd::PickServer(hex(&b))).unwrap();
    tx.send(Cmd::PickServer(hex(&c))).unwrap();
    wait(&mut rx, "c picked", |s| s.home == hex(&c)).await;
    tx.send(Cmd::Create("Robin".into(), String::new())).unwrap();
    let s = wait(&mut rx, "the account", |s| s.my_name == "Robin").await;
    assert_eq!(s.home, hex(&c));
    assert!(s.can_move && !s.moving);

    // A group of one: our vote is the majority, and it moves tomorrow.
    tx.send(Cmd::CreateGroup("Book club".into())).unwrap();
    let s = wait(&mut rx, "the group", |s| {
        s.contacts.iter().any(|r| r.kind == 1)
    })
    .await;
    let gid = s.contacts.iter().find(|r| r.kind == 1).unwrap().id.clone();
    tx.send(Cmd::Select(gid)).unwrap();
    let s = wait(&mut rx, "the group's server", |s| !s.group_host.is_empty()).await;
    assert_eq!(s.group_host, hex(&c), "made on our server");
    tx.send(Cmd::VoteGroupHost(hex(&a))).unwrap();
    let s = wait(&mut rx, "the vote", |s| {
        s.status.contains("moves to that server")
    })
    .await;
    assert_eq!(s.group_next, hex(&a));

    // Move the account to a.
    tx.send(Cmd::MoveHome(hex(&a))).unwrap();
    wait(&mut rx, "the move started", |s| {
        s.status.starts_with("Moving")
    })
    .await;
    wait(&mut rx, "the new home", |s| s.home == hex(&a) && !s.moving).await;
    drop(tx);
    let _ = std::fs::remove_dir_all(&dir);
}

/// RFC 0010: a list of onion services only needs Tor, so the vault starts
/// no mixnet client and buys no tickets; a server on the mixnet in the list,
/// or a Nym route given, still does.
#[test]
fn a_tor_only_list_starts_no_mixnet() {
    use enclave_federation::{FoundationKey, ListedServer, ServerList};
    let mut rng = enclave_crypto::rng::HedgedRng::new().unwrap();
    let foundation = FoundationKey::generate(&mut rng).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let identity = enclave_crypto::sig::CompositeSigningKey::generate(&mut rng)
        .unwrap()
        .public()
        .clone();
    let dir = std::env::temp_dir().join(format!("enclave-vault-tor-only-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let write_list = |name: &str, nym: &str| {
        let list = ServerList {
            seq: 1,
            issued: now,
            expires: now + 30 * 86_400,
            witness_threshold: 0,
            servers: vec![ListedServer {
                identity: identity.clone(),
                domain: "a.example".into(),
                operator: "Operator of a.example".into(),
                family: "a.example".into(),
                nym_address: nym.into(),
                onion: format!("{}.onion", "a".repeat(56)),
                weight: 1,
                kt: None,
            }],
            witnesses: Vec::new(),
            relays: Vec::new(),
            push: Vec::new(),
            credgates: Vec::new(),
        };
        let mut rng = enclave_crypto::rng::HedgedRng::new().unwrap();
        std::fs::write(dir.join(name), list.sign(&foundation, &mut rng).unwrap()).unwrap();
        dir.join(name)
    };
    let mode = |list: Option<std::path::PathBuf>, others| enclave_vault::Mode::Server {
        profile: dir.join("profile"),
        home: None,
        others,
        nym_env: false,
        kt_pins: None,
        foundation: None,
        server_list: list,
        shaping: true,
    };
    let tor_only = write_list("tor-only", "");
    assert!(!mode(Some(tor_only.clone()), Vec::new()).uses_mixnet());
    let with_nym = write_list("with-nym", "nym-address");
    assert!(mode(Some(with_nym), Vec::new()).uses_mixnet());
    let nym_route = vec![(
        [7; 16],
        enclave_net::transport::Route::Nym("ingress".into()),
    )];
    assert!(mode(Some(tor_only), nym_route).uses_mixnet());
    let _ = std::fs::remove_dir_all(&dir);
}
