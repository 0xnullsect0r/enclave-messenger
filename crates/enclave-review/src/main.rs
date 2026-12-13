//! The App Review account (`docs/19-ops.md` §6).
//!
//! Enclave has no sign-in: an account is its keys, made on a device. An
//! app store reviewer therefore can't be handed a user name and password
//! the way review notes expect. This program stands in for it: it holds a
//! demo account ("App Review", the primary device) and a contact on the
//! same server ("Sam") who answers, and serves one web page behind a
//! password. A reviewer installs the app, chooses **I already have
//! Enclave**, and pastes the link code the app shows into that page; the
//! program links the device as the account's primary would (it picks the
//! matching words itself, [`LinkOffer::right_choice`]), and the reviewer's
//! app opens the account with Sam already in it.
//!
//! ```text
//! enclave-review --state DIR --server ID[=ROUTE] --foundation FILE --server-list FILE
//!                --password-file FILE [--listen ADDR] [--tord PATH]
//! enclave-review probe --state DIR --server ID[=ROUTE] --foundation FILE
//!                --server-list FILE [--tord PATH]
//! ```
//!
//! `probe` checks a running page end to end as a reviewer's device: it
//! prints a link code to paste into the page, then checks Sam answers.
//!
//! Without a route, the server's onion service from the list. `ROUTE` is `onion:NAME.onion`, `exit:DOMAIN[:PORT]` or
//! `direct:DOMAIN[:PORT]` (through `enclave-tord` at `--tord`, as a device
//! reaches its server), or `HOST:PORT` in a build with the development
//! transport (`--features enclave-net/dev-transport`: tests only).
//! `--listen` defaults to `127.0.0.1:8099`; put it behind the stack's TLS
//! proxy. The password file holds one line, the password the review notes
//! give.
//!
//! The account and Sam are made on the first run and kept in `--state`.
//! The account holds at most [`MAX_DEVICES`] devices: a link past that
//! removes the oldest reviewer's, and every reviewer's device is removed
//! [`KEEP_DEVICE_SECS`] after it was linked. Sam accepts whoever writes
//! to them and answers each message from a short list.

use enclave_core::client::LinkOffer;
use enclave_core::{Client, Event, Options};
use enclave_crypto::pwhash::PwParams;
use enclave_federation::{FoundationPublic, ServerList};
use enclave_net::transport::{Transport, parse_route};
use enclave_proto::manifest::MAX_DEVICES;
use enclave_service::config::flag;
use enclave_store::FileKeystore;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use subtle::ConstantTimeEq;
use tokio::sync::{mpsc, oneshot};

/// How long a reviewer's device stays on the account.
const KEEP_DEVICE_SECS: u64 = 14 * 24 * 3600;
/// Write tokens for Sam the account keeps at least (a link gives half
/// to the new device).
const MIN_TOKENS: usize = 40;
/// How often the account and Sam sync.
const TICK: Duration = Duration::from_secs(3);
/// How long waiting for something over Tor may take (each request takes
/// seconds).
const LINK_PATIENCE: Duration = Duration::from_secs(180);
/// A link is let finish: stopping one half way helps nobody. This only
/// guards against one that hangs.
const LINK_GUARD: Duration = Duration::from_secs(900);
/// How long the page waits for a link before saying it is under way:
/// under the TLS proxy's 60–90 s, which otherwise answers 504 (seen at 90 s).
const PAGE_WAIT: Duration = Duration::from_secs(50);
/// Syncs failing in a row before the program exits for its restart
/// (compose `restart: unless-stopped`) with Tor started afresh.
const FAILS_BEFORE_RESTART: u32 = 10;
/// No round or link finishing for this long: something hangs; exit for the
/// restart.
const WATCHDOG: Duration = Duration::from_secs(1200);
/// Exit status asking for a restart.
const RESTART: i32 = 75;

/// When the main loop last got something done (seconds since start).
static PROGRESS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

fn progressed(since: std::time::Instant) {
    PROGRESS.store(
        since.elapsed().as_secs(),
        std::sync::atomic::Ordering::Relaxed,
    );
}
/// The account's name, as the reviewer's app shows it.
const ACCOUNT_NAME: &str = "App Review";
const SAM_NAME: &str = "Sam";
const SAM_HELLO: &str =
    "Hi, I'm Sam, a demo contact for App Review. Send me a message and I'll answer.";
const SAM_REPLIES: [&str; 5] = [
    "Got it! Everything you send here is end-to-end encrypted.",
    "Try a photo or a voice message next.",
    "You can check my security code under my name, at the top of this conversation.",
    "Messages can disappear on a timer: tap my name to set one.",
    "Thanks for trying Enclave.",
];
/// Sam answers at most this many messages from one person per hour.
const SAM_REPLIES_PER_HOUR: u32 = 30;

type R<T> = Result<T, String>;

fn e(x: impl std::fmt::Display) -> String {
    x.to_string()
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(err) => {
            eprintln!("enclave-review: {err}");
            return ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(&args)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("enclave-review: {err}");
            ExitCode::FAILURE
        }
    }
}

/// A link request from the page, answered when the link is done.
struct LinkJob {
    code: String,
    done: oneshot::Sender<R<()>>,
}

/// The server from `--server ID[=ROUTE]`, checked against the server list
/// (`--foundation`, `--server-list`), with its route.
fn resolve(
    args: &[String],
) -> R<(
    [u8; 16],
    enclave_net::transport::Route,
    FoundationPublic,
    Vec<u8>,
)> {
    let need = |n: &str| flag(args, n).ok_or_else(|| format!("missing {n}"));
    let given = need("--server")?;
    let foundation =
        FoundationPublic::decode(&std::fs::read(need("--foundation")?).map_err(e)?).map_err(e)?;
    let list = std::fs::read(need("--server-list")?).map_err(e)?;
    let parsed = ServerList::verify(&list, &foundation, unix_now(), 0).map_err(e)?;
    // `ID` alone: the onion service the list gives for it.
    let given = if given.contains('=') {
        given
    } else {
        let id = parse_route(&format!("{given}=onion:x.onion"))
            .ok_or("--server: ID or ID=ROUTE")?
            .0;
        let listed = parsed
            .server(&id)
            .ok_or("--server isn't in the server list")?;
        if listed.onion.is_empty() {
            return Err("the list gives no onion service for --server: give ID=ROUTE".into());
        }
        format!("{given}=onion:{}", listed.onion)
    };
    let (server, route) = parse_route(&given).ok_or("--server: ID or ID=ROUTE")?;
    if parsed.server(&server).is_none() {
        return Err("--server isn't in the server list".into());
    }
    Ok((server, route, foundation, list))
}

/// `enclave-review probe --state DIR --server … --foundation … --server-list
/// … [--tord PATH]`: a reviewer's device, to check a running page end to
/// end. It prints its link code on stdout and waits (10 minutes at most)
/// for someone to paste it into the page; then Sam must be a contact and
/// answer a message. Exits non-zero with what went wrong.
async fn probe(args: &[String]) -> R<()> {
    use enclave_core::{LinkProgress, LinkingDevice};
    use std::io::Write as _;
    let state = PathBuf::from(flag(args, "--state").ok_or("missing --state")?);
    std::fs::create_dir_all(&state).map_err(e)?;
    let (server, route, foundation, list) = resolve(args)?;
    let (transport, _tord) = net::transport(server, route, flag(args, "--tord"), &state).await?;
    let memory = Options {
        path: None,
        keystore: Arc::new(enclave_store::MemoryKeystore::default()),
        passphrase: None,
        pw_params: PwParams::FLOOR,
    };
    let mut n = LinkingDevice::start(memory, transport, server)
        .await
        .map_err(|x| format!("link code: {x}"))?;
    println!("{}", n.code());
    let _ = std::io::stdout().flush();
    let start = std::time::Instant::now();
    loop {
        if n.poll().await.map_err(e)? == LinkProgress::Ready {
            break;
        }
        if start.elapsed() > Duration::from_secs(600) {
            return Err("not linked after 10 minutes".into());
        }
        tokio::time::sleep(Duration::from_secs(3)).await;
    }
    let mut phone = n.finish().await.map_err(|x| format!("the account: {x}"))?;
    phone.set_foundation(foundation).map_err(e)?;
    // As a phone has it: the list's log pins with it.
    let _ = phone.offer_server_list(&list);
    eprintln!("enclave-review probe: linked as \"{}\"", phone.name());
    let account = phone.card().root;
    match phone.kt_check(&server, &account).await {
        Ok(what) => eprintln!("enclave-review probe: the account in the log: {what}"),
        Err(err) => eprintln!("enclave-review probe: the account in the log: {err}"),
    }
    let sam = phone
        .contacts()
        .into_iter()
        .find(|c| c.name == SAM_NAME)
        .ok_or("Sam isn't a contact")?;
    phone
        .send_text(&sam.root, "Hello from the probe")
        .await
        .map_err(|x| format!("sending to Sam: {x}"))?;
    let asked = std::time::Instant::now();
    loop_until_for(
        &mut phone,
        Duration::from_secs(600),
        "answer from Sam",
        |ev| match ev {
            Event::Message { root, message } if *root == sam.root && !message.outgoing => Some(()),
            _ => None,
        },
    )
    .await?;
    eprintln!(
        "enclave-review probe: Sam answered after {} s",
        asked.elapsed().as_secs()
    );
    Ok(())
}

async fn run(args: &[String]) -> R<()> {
    if args.first().map(String::as_str) == Some("probe") {
        return probe(args).await;
    }
    let need = |n: &str| flag(args, n).ok_or_else(|| format!("missing {n}"));
    let state = PathBuf::from(need("--state")?);
    std::fs::create_dir_all(&state).map_err(e)?;
    let password = std::fs::read_to_string(need("--password-file")?).map_err(e)?;
    let password = password.trim().to_string();
    if password.len() < 12 {
        return Err("the password must be at least 12 characters".into());
    }
    let listen: std::net::SocketAddr = flag(args, "--listen")
        .unwrap_or_else(|| "127.0.0.1:8099".into())
        .parse()
        .map_err(e)?;
    let (server, route, foundation, list) = resolve(args)?;

    let (transport, _tord) = net::transport(server, route, flag(args, "--tord"), &state).await?;
    let mut bot = Bot::start(&state, transport, server, Some((foundation, &list))).await?;

    let (jobs, mut queue) = mpsc::channel::<LinkJob>(4);
    let listener = tokio::net::TcpListener::bind(listen).await.map_err(e)?;
    eprintln!("enclave-review: serving the link page on {listen}");
    let app = page::router(page::Page {
        password: Arc::new(password),
        jobs,
    });
    tokio::spawn(async move {
        if let Err(err) = axum::serve(listener, app).await {
            eprintln!("enclave-review: the page stopped: {err}");
        }
    });

    // A hang anywhere (Tor wedged inside a request) ends the process, and
    // the restart starts Tor afresh.
    let began = std::time::Instant::now();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(Duration::from_secs(30));
            let last = PROGRESS.load(std::sync::atomic::Ordering::Relaxed);
            if began.elapsed().as_secs().saturating_sub(last) > WATCHDOG.as_secs() {
                eprintln!("enclave-review: nothing finished for {WATCHDOG:?}; restarting");
                std::process::exit(RESTART);
            }
        }
    });
    let mut tick = tokio::time::interval(TICK);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            _ = tick.tick() => {
                bot.tick().await;
                progressed(began);
                if bot.failing >= FAILS_BEFORE_RESTART {
                    eprintln!("enclave-review: the server unreachable {FAILS_BEFORE_RESTART} rounds in a row; restarting with a fresh Tor");
                    std::process::exit(RESTART);
                }
            }
            job = queue.recv() => {
                let Some(job) = job else { return Ok(()) };
                let result = tokio::time::timeout(LINK_GUARD, bot.link(&job.code))
                    .await
                    .unwrap_or_else(|_| Err("Linking took too long. Try again.".into()));
                match &result {
                    Ok(()) => eprintln!("enclave-review: linked a device"),
                    Err(err) => eprintln!("enclave-review: a link failed: {err}"),
                }
                let _ = job.done.send(result);
                progressed(began);
            }
            _ = tokio::signal::ctrl_c() => return Ok(()),
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

fn options(dir: &Path) -> R<Options> {
    std::fs::create_dir_all(dir).map_err(e)?;
    Ok(Options {
        path: Some(dir.join("profile.redb")),
        keystore: Arc::new(FileKeystore::new(dir.join("keys")).map_err(e)?),
        passphrase: None,
        pw_params: PwParams::FLOOR,
    })
}

/// The account and Sam.
struct Bot {
    account: Client,
    sam: Client,
    replies: usize,
    /// Per person: the hour and how many answers in it.
    answered: HashMap<[u8; 64], (u64, u32)>,
    /// Rounds in a row whose syncs both failed.
    failing: u32,
    /// When Sam last topped up the account's write tokens.
    topped_up: Option<std::time::Instant>,
    /// Greetings Sam held at the last round.
    sam_held: usize,
}

impl Bot {
    /// Open both profiles, or make them on the first run.
    async fn start(
        state: &Path,
        transport: Arc<dyn Transport>,
        server: [u8; 16],
        trust: Option<(FoundationPublic, &[u8])>,
    ) -> R<Self> {
        let trusted = |c: &mut Client| -> R<()> {
            if let Some((foundation, list)) = &trust {
                c.set_foundation(foundation.clone()).map_err(e)?;
                // An older list than the one held is refused: fine.
                let _ = c.offer_server_list(list);
            }
            Ok(())
        };
        let made = state.join("made");
        let (acc_dir, sam_dir) = (state.join("account"), state.join("sam"));
        if made.exists() {
            let mut account = Client::open(options(&acc_dir)?, Arc::clone(&transport))
                .map_err(|x| format!("open the account: {x}"))?;
            let mut sam = Client::open(options(&sam_dir)?, transport)
                .map_err(|x| format!("open Sam: {x}"))?;
            trusted(&mut account)?;
            trusted(&mut sam)?;
            return Ok(Self::new(account, sam));
        }
        // A run that stopped half way left a profile behind: start over.
        for d in [&acc_dir, &sam_dir] {
            if d.exists() {
                std::fs::remove_dir_all(d).map_err(e)?;
            }
        }
        eprintln!("enclave-review: making the account and Sam (a minute or two)");
        let (mut account, _words) = Client::create(
            options(&acc_dir)?,
            Arc::clone(&transport),
            server,
            ACCOUNT_NAME,
        )
        .await
        .map_err(|x| format!("make the account: {x}"))?;
        let (mut sam, _) = Client::create(options(&sam_dir)?, transport, server, SAM_NAME)
            .await
            .map_err(|x| format!("make Sam: {x}"))?;
        trusted(&mut account)?;
        trusted(&mut sam)?;
        sam.add_contact(&account.card(), SAM_HELLO)
            .await
            .map_err(|x| format!("Sam's request: {x}"))?;
        // The account accepts Sam; Sam sees it accepted.
        let root = loop_until(&mut account, "Sam's request", |ev| match ev {
            Event::Request { root, .. } => Some(*root),
            _ => None,
        })
        .await?;
        account.accept(&root).await.map_err(e)?;
        loop_until(&mut sam, "the account's answer", |ev| match ev {
            Event::Accepted { .. } => Some(()),
            _ => None,
        })
        .await?;
        let account_root = account.card().root;
        sam.send_text(&account_root, SAM_REPLIES[0])
            .await
            .map_err(e)?;
        std::fs::write(&made, b"").map_err(e)?;
        eprintln!("enclave-review: made");
        Ok(Self::new(account, sam))
    }

    fn new(account: Client, sam: Client) -> Self {
        Self {
            account,
            sam,
            replies: 1,
            answered: HashMap::new(),
            failing: 0,
            topped_up: None,
            sam_held: 0,
        }
    }

    /// One round: both sync, Sam answers, old devices go.
    async fn tick(&mut self) {
        let mut failed = 0;
        if let Err(err) = self.account.sync().await {
            eprintln!("enclave-review: account sync: {err}");
            failed += 1;
        }
        match self.sam.sync().await {
            Ok(events) => {
                // What Sam gets (kinds only: who wrote what stays out of
                // the log), and greetings it holds back.
                let held = self.sam.held_greetings();
                if !events.is_empty() || held.0 != self.sam_held {
                    let kinds: Vec<String> = events
                        .iter()
                        .map(|ev| {
                            let d = format!("{ev:?}");
                            d.split([' ', '(', '{']).next().unwrap_or("").to_string()
                        })
                        .collect();
                    eprintln!(
                        "enclave-review: Sam's sync: {kinds:?}, {} greetings held (next look {:?})",
                        held.0,
                        held.1.map(|t| t.saturating_sub(unix_now()))
                    );
                    self.sam_held = held.0;
                }
                for ev in events {
                    self.sam_answers(ev).await;
                }
            }
            Err(err) => {
                eprintln!("enclave-review: Sam's sync: {err}");
                failed += 1;
            }
        }
        self.failing = if failed == 2 { self.failing + 1 } else { 0 };
        if failed == 0 {
            self.top_up().await;
        }
        let now = unix_now();
        for id in expired(&self.account.devices(), now) {
            match self.account.remove_device(&id).await {
                Ok(()) => eprintln!("enclave-review: removed a reviewer's device after 14 days"),
                Err(err) => eprintln!("enclave-review: removing an old device: {err}"),
            }
        }
    }

    /// Each link hands half of the account's write tokens for Sam to the
    /// reviewer's device, which is removed later with them, and refills
    /// come only as the account writes: after a few links a reviewer
    /// linked with none ("no write tokens left for this contact", seen on
    /// the live page). Sam keeps the account above [`MIN_TOKENS`], at most
    /// once a minute (the tokens arrive at the account's next sync).
    async fn top_up(&mut self) {
        let Some(sam) = self
            .account
            .contacts()
            .into_iter()
            .find(|c| c.name == SAM_NAME)
        else {
            return;
        };
        if self.account.tokens_held(&sam.root) >= MIN_TOKENS
            || self
                .topped_up
                .is_some_and(|t| t.elapsed() < Duration::from_secs(60))
        {
            return;
        }
        self.topped_up = Some(std::time::Instant::now());
        // A top-up is shared by the account's devices (up to five): enough
        // of them to aim at twice the minimum, four at most a minute.
        let held = self.account.tokens_held(&sam.root);
        let per = enclave_core::content::MAX_TOKENS;
        let devices = self.account.devices().len().max(1);
        let gifts = ((2 * MIN_TOKENS).saturating_sub(held) * devices)
            .div_ceil(per)
            .clamp(1, 4);
        let root = self.account.card().root;
        for _ in 0..gifts {
            if let Err(err) = self.sam.give_tokens(&root, per).await {
                eprintln!("enclave-review: Sam's top-up: {err}");
                return;
            }
        }
        eprintln!(
            "enclave-review: Sam topped up the account's tokens ({held} held, {gifts} gifts)"
        );
    }

    async fn sam_answers(&mut self, ev: Event) {
        let root = match ev {
            Event::Request { root, .. } => {
                if let Err(err) = self.sam.accept(&root).await {
                    eprintln!("enclave-review: Sam accepting: {err}");
                    return;
                }
                root
            }
            Event::Message { root, message } if !message.outgoing => root,
            _ => return,
        };
        let hour = unix_now() / 3600;
        let n = self.answered.entry(root).or_insert((hour, 0));
        if n.0 != hour {
            *n = (hour, 0);
        }
        if n.1 >= SAM_REPLIES_PER_HOUR {
            return;
        }
        n.1 += 1;
        self.answered.retain(|_, (h, _)| *h == hour);
        let reply = SAM_REPLIES[self.replies % SAM_REPLIES.len()];
        self.replies += 1;
        match self.sam.send_text(&root, reply).await {
            Ok(_) => eprintln!("enclave-review: Sam answered"),
            Err(err) => eprintln!("enclave-review: Sam's answer: {err}"),
        }
    }

    /// Link the device whose code a reviewer pasted.
    async fn link(&mut self, code: &str) -> R<()> {
        let code = code.trim();
        if !code.starts_with("enclave:") || code.len() > 4096 {
            return Err("That isn't a link code: copy the whole code the app shows.".into());
        }
        // Room for the new device: the oldest reviewer's goes.
        if self.account.devices().len() >= MAX_DEVICES
            && let Some(id) = oldest(&self.account.devices())
        {
            self.account.remove_device(&id).await.map_err(e)?;
        }
        let began = std::time::Instant::now();
        let offer: LinkOffer =
            self.account.link_prepare(code).await.map_err(|x| {
                format!("Couldn't read that code ({x}). Is the app still showing it?")
            })?;
        let read = began.elapsed();
        let right = offer.right_choice();
        let done = self
            .account
            .link_confirm(offer, right)
            .await
            .map_err(|x| format!("Couldn't finish linking ({x}). Try again."));
        eprintln!(
            "enclave-review: reading the code took {} s, linking {} s",
            read.as_secs(),
            (began.elapsed() - read).as_secs()
        );
        done
    }
}

/// Sync `c` until `want` picks an event.
async fn loop_until<T>(c: &mut Client, what: &str, want: impl Fn(&Event) -> Option<T>) -> R<T> {
    loop_until_for(c, LINK_PATIENCE, what, want).await
}

/// [`loop_until`] with its own patience.
async fn loop_until_for<T>(
    c: &mut Client,
    patience: Duration,
    what: &str,
    want: impl Fn(&Event) -> Option<T>,
) -> R<T> {
    let start = std::time::Instant::now();
    loop {
        for ev in c.sync().await.map_err(e)? {
            if let Some(t) = want(&ev) {
                return Ok(t);
            }
        }
        if start.elapsed() > patience {
            return Err(format!("no {what} after {patience:?}"));
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// Reviewers' devices linked longer ago than [`KEEP_DEVICE_SECS`].
fn expired(devices: &[enclave_core::client::DeviceInfo], now: u64) -> Vec<[u8; 16]> {
    devices
        .iter()
        .filter(|d| !d.primary && !d.this_device)
        .filter(|d| d.added_at.saturating_add(KEEP_DEVICE_SECS) <= now)
        .map(|d| d.id)
        .collect()
}

/// The reviewer's device linked first.
fn oldest(devices: &[enclave_core::client::DeviceInfo]) -> Option<[u8; 16]> {
    devices
        .iter()
        .filter(|d| !d.primary && !d.this_device)
        .min_by_key(|d| d.added_at)
        .map(|d| d.id)
}

/// Whether `given` is the password, in time independent of where they differ.
fn password_ok(password: &str, given: &str) -> bool {
    let a = enclave_crypto::hash::sha3_512(password.as_bytes());
    let b = enclave_crypto::hash::sha3_512(given.as_bytes());
    bool::from(a.ct_eq(&b))
}

mod page {
    //! The one page: a password and a link code.
    use super::{LinkJob, password_ok};
    use axum::Router;
    use axum::body::Bytes;
    use axum::extract::State;
    use axum::http::{StatusCode, header};
    use axum::response::{Html, IntoResponse, Response};
    use axum::routing::get;
    use std::sync::Arc;
    use tokio::sync::{Mutex, mpsc, oneshot};

    #[derive(Clone)]
    pub struct Page {
        pub password: Arc<String>,
        pub jobs: mpsc::Sender<LinkJob>,
    }

    /// One wrong password at a time, each answered after a pause.
    static WRONG: Mutex<()> = Mutex::const_new(());

    pub fn router(page: Page) -> Router {
        Router::new()
            .route("/", get(form).post(submit))
            .with_state(page)
    }

    async fn form() -> Response {
        html(StatusCode::OK, "")
    }

    async fn submit(State(page): State<Page>, body: Bytes) -> Response {
        if body.len() > 8192 {
            return html(StatusCode::PAYLOAD_TOO_LARGE, "That's too long.");
        }
        let mut password = String::new();
        let mut code = String::new();
        for (k, v) in form_urlencoded::parse(&body) {
            match &*k {
                // Pasted from review notes: spaces and a line end around it are not part of it.
                "password" => password = v.trim().to_string(),
                "code" => code = v.into_owned(),
                _ => {}
            }
        }
        if !password_ok(&page.password, &password) {
            let _one = WRONG.lock().await;
            tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            return html(StatusCode::FORBIDDEN, "That password isn't right.");
        }
        let (done, answer) = oneshot::channel();
        if page.jobs.try_send(LinkJob { code, done }).is_err() {
            return html(
                StatusCode::SERVICE_UNAVAILABLE,
                "Another device is being linked. Try again in a minute.",
            );
        }
        // Over Tor a link can take minutes: past PAGE_WAIT the page says
        // so, and the link goes on.
        let Ok(answer) = tokio::time::timeout(super::PAGE_WAIT, answer).await else {
            return html(
                StatusCode::ACCEPTED,
                "Linking is under way; over Tor it can take a few minutes. Go back to the app: it opens the account when it's ready.",
            );
        };
        match answer {
            Ok(Ok(())) => html(
                StatusCode::OK,
                "Linked. The app opens the account in a moment; Sam is in your conversations.",
            ),
            Ok(Err(why)) => html(StatusCode::BAD_REQUEST, &why),
            Err(_) => html(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Something went wrong; try again.",
            ),
        }
    }

    fn escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
    }

    fn html(status: StatusCode, note: &str) -> Response {
        let note = if note.is_empty() {
            String::new()
        } else {
            format!("<p class=note>{}</p>", escape(note))
        };
        let body = format!(
            r#"<!doctype html>
<html lang=en><head><meta charset=utf-8>
<meta name=viewport content="width=device-width,initial-scale=1">
<meta name=robots content=noindex>
<title>Enclave: App Review</title>
<style>
body{{font:16px/1.5 system-ui,sans-serif;background:#0e1214;color:#e6eef0;max-width:34rem;margin:2rem auto;padding:0 1rem}}
input,textarea,button{{font:inherit;width:100%;box-sizing:border-box;margin:.25rem 0 1rem;padding:.6rem;border-radius:.5rem;border:1px solid #2b3a3f;background:#151c1f;color:inherit}}
button{{background:#1AA3AE;color:#04191b;border:0;font-weight:600}}
.note{{background:#151c1f;border-left:3px solid #1AA3AE;padding:.6rem .8rem}}
</style></head><body>
<h1>Enclave: App Review</h1>
{note}
<ol>
<li>Open Enclave and choose <b>I already have Enclave</b>.</li>
<li>Copy the link code it shows (it starts with <code>enclave:</code>).</li>
<li>Paste it below with the password from the review notes.</li>
</ol>
<form method=post>
<label>Password<input type=password name=password autocomplete=current-password required></label>
<label>Link code<textarea name=code rows=4 required></textarea></label>
<button>Link this device</button>
</form>
<p>The app then opens a demo account with one contact, Sam, who answers messages.</p>
</body></html>"#
        );
        (
            status,
            [
                (header::CACHE_CONTROL, "no-store"),
                (header::X_FRAME_OPTIONS, "DENY"),
            ],
            Html(body),
        )
            .into_response()
    }
}

mod net {
    //! Reaching the server the way a device does: tord's carrier to the
    //! stack's onion service or front, or (tests) the development TCP route.
    use super::{R, e};
    use enclave_net::transport::{Route, Transport};
    use std::collections::HashMap;
    use std::path::Path;
    use std::sync::Arc;

    pub async fn transport(
        server: [u8; 16],
        route: Route,
        tord: Option<String>,
        state: &Path,
    ) -> R<(Arc<dyn Transport>, Option<enclave_tord::launch::Running>)> {
        let to = match route {
            Route::Onion(host) => To::Onion(host),
            Route::Exit(d, p) => To::Front(d, p, false),
            Route::Direct(d, p) => To::Front(d, p, true),
            Route::Tcp(addr) => {
                return Ok((
                    Arc::new(enclave_net::transport::TcpTransport::new(HashMap::from([
                        (server, addr),
                    ]))),
                    None,
                ));
            }
            _ => return Err("--server: use an onion:, exit: or direct: route".into()),
        };
        let bin = tord.ok_or("onion and front routes need --tord PATH")?;
        let secret: String = enclave_crypto::rng::HedgedRng::new()
            .and_then(|mut r| r.array::<32>("review/tor-secret"))
            .map_err(e)?
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        // Tor's state from an earlier run can leave it "up" with circuits
        // that never open (seen after a restart): it starts afresh.
        let _ = std::fs::remove_dir_all(state.join("tor"));
        let running = enclave_tord::launch::start(
            Path::new(&bin),
            &state.join("tor"),
            secret,
            false,
            true,
            true,
            &[],
            std::time::Duration::from_secs(300),
        )
        .await?;
        let carrier = running
            .carrier
            .clone()
            .ok_or("enclave-tord didn't start as a carrier")?;
        eprintln!("enclave-review: Tor is up");
        Ok((
            Arc::new(Carried {
                carrier,
                server,
                to,
            }),
            Some(running),
        ))
    }

    enum To {
        Onion(String),
        Front(String, u16, bool),
    }

    /// The one server, through tord's carrier.
    struct Carried {
        carrier: Arc<enclave_tord::carrier::Client>,
        server: [u8; 16],
        to: To,
    }

    impl Carried {
        async fn carry(
            &self,
            server: &[u8; 16],
            request: &[u8],
            oneway: bool,
        ) -> enclave_net::Result<Vec<u8>> {
            if *server != self.server {
                return Err(enclave_net::NetError::Unreachable("unknown server".into()));
            }
            Ok(match &self.to {
                To::Onion(host) => {
                    self.carrier
                        .exchange(host, enclave_net::transport::ONION_PORT, request, oneway)
                        .await?
                }
                To::Front(domain, port, direct) => {
                    self.carrier
                        .front(domain, *port, request, *direct, oneway)
                        .await?
                }
            })
        }
    }

    #[async_trait::async_trait]
    impl Transport for Carried {
        async fn exchange(
            &self,
            server: &[u8; 16],
            request: Vec<u8>,
        ) -> enclave_net::Result<Vec<u8>> {
            self.carry(server, &request, false).await
        }

        async fn exchange_oneway(
            &self,
            server: &[u8; 16],
            request: Vec<u8>,
        ) -> enclave_net::Result<Option<Vec<u8>>> {
            self.carry(server, &request, true).await.map(|_| None)
        }

        async fn server_key(
            &self,
            server: &[u8; 16],
        ) -> enclave_net::Result<enclave_rpc::ServerKey> {
            let bundle = self.carry(server, &[], false).await?;
            enclave_net::transport::verify_key_bundle(server, &bundle, self.now())
        }

        async fn fetch(
            &self,
            method: &str,
            url: &str,
            body: Vec<u8>,
        ) -> enclave_net::Result<(u16, Vec<u8>)> {
            Ok(self.carrier.fetch(method, url, &body).await?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use enclave_core::client::DeviceInfo;

    fn dev(id: u8, primary: bool, added_at: u64) -> DeviceInfo {
        DeviceInfo {
            id: [id; 16],
            primary,
            added_at,
            this_device: primary,
        }
    }

    #[test]
    fn old_reviewer_devices_go_and_the_primary_stays() {
        let now = 100 * 24 * 3600;
        let ds = [
            dev(1, true, 0),
            dev(2, false, now - KEEP_DEVICE_SECS),
            dev(3, false, now - KEEP_DEVICE_SECS + 1),
        ];
        assert_eq!(expired(&ds, now), vec![[2; 16]]);
        assert_eq!(oldest(&ds), Some([2; 16]));
        assert_eq!(oldest(&ds[..1]), None);
    }

    /// A reviewer's device links through the page's path and finds Sam,
    /// who answers; the account restarts from its state.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_reviewer_links_and_sam_answers() {
        use enclave_core::{LinkProgress, LinkingDevice};
        const S: [u8; 16] = [1; 16];
        let net = enclave_sim::LocalTransport::new();
        net.add_server(enclave_server::Config {
            id: S,
            effort_request: 4,
            effort_claim: 1,
            blob_tokens_per_day: 64,
            effort_username: 1,
            effort_inbox: 1,
            ..Default::default()
        })
        .unwrap();
        let t: Arc<dyn Transport> = Arc::new(net.clone());
        let state = std::env::temp_dir().join(format!("enclave-review-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state);
        let mut bot = Bot::start(&state, Arc::clone(&t), S, None).await.unwrap();

        assert!(bot.link("not a code").await.is_err());
        let memory = || Options {
            path: None,
            keystore: Arc::new(enclave_store::MemoryKeystore::default()),
            passphrase: None,
            pw_params: PwParams::FLOOR,
        };
        let mut n = LinkingDevice::start(memory(), Arc::clone(&t), S)
            .await
            .unwrap();
        bot.link(&n.code()).await.unwrap();
        // The words were picked already: the package is there at once.
        assert_eq!(n.poll().await.unwrap(), LinkProgress::Ready);
        let mut phone = n.finish().await.unwrap();
        let sam = phone
            .contacts()
            .into_iter()
            .find(|c| c.name == SAM_NAME)
            .expect("Sam is a contact");
        phone.send_text(&sam.root, "hello").await.unwrap();
        let mut answered = false;
        for _ in 0..20 {
            bot.tick().await;
            for ev in phone.sync().await.unwrap() {
                if let Event::Message { message, .. } = ev
                    && !message.outgoing
                {
                    answered = true;
                }
            }
            if answered {
                break;
            }
        }
        assert!(answered, "Sam answered the reviewer");

        // Restarted, the same account links the next reviewer.
        drop(bot);
        let mut bot = Bot::start(&state, Arc::clone(&t), S, None).await.unwrap();
        let n = LinkingDevice::start(memory(), Arc::clone(&t), S)
            .await
            .unwrap();
        bot.link(&n.code()).await.unwrap();
        assert_eq!(bot.account.devices().len(), 3);

        // Reviewer after reviewer (each link hands half of the account's
        // tokens for Sam on): Sam tops them up between links, so the last
        // can still write. Without it the sixth had none.
        let mut held = Vec::new();
        for _ in 0..6 {
            for _ in 0..3 {
                bot.topped_up = None;
                bot.tick().await;
            }
            let sam = bot
                .account
                .contacts()
                .into_iter()
                .find(|c| c.name == SAM_NAME)
                .unwrap();
            held.push(bot.account.tokens_held(&sam.root));
            let mut n = LinkingDevice::start(memory(), Arc::clone(&t), S)
                .await
                .unwrap();
            bot.link(&n.code()).await.unwrap();
            assert_eq!(n.poll().await.unwrap(), LinkProgress::Ready);
            let mut phone = n.finish().await.unwrap();
            let sam = phone
                .contacts()
                .into_iter()
                .find(|c| c.name == SAM_NAME)
                .unwrap();
            phone.send_text(&sam.root, "hello again").await.unwrap();
            // Past the cap too (the oldest reviewer's device went first):
            // Sam answers the new one.
            let mut answered = false;
            for _ in 0..30 {
                bot.tick().await;
                for ev in phone.sync().await.unwrap() {
                    if let Event::Message { message, .. } = ev
                        && !message.outgoing
                    {
                        answered = true;
                    }
                }
                if answered {
                    break;
                }
            }
            assert!(
                answered,
                "Sam answered reviewer {} ({} devices)",
                held.len(),
                bot.account.devices().len()
            );
        }
        // What each reviewer found held (a top-up is shared by the account's
        // devices, so how much varies): every one could write and was
        // answered above, which is what counts.
        eprintln!("tokens held at each link: {held:?}");
        let _ = std::fs::remove_dir_all(&state);
    }

    #[test]
    fn password_is_compared_whole() {
        assert!(password_ok(
            "correct horse battery",
            "correct horse battery"
        ));
        assert!(!password_ok("correct horse battery", "correct horse"));
        assert!(!password_ok("correct horse battery", ""));
    }
}
