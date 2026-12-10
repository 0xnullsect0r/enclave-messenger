//! The account's line to its servers: netd's transport behind a switch
//! and a door.
//!
//! * The switch: the network is started again under the line when a bridge
//!   is set ([`crate::netd::stop_all`]), and whatever holds the line (the
//!   account's client, a link in progress, a backup) follows without being
//!   made again. They used to keep the netd that was stopped, and the
//!   account stayed offline until Enclave was started again.
//! * The door: what the person asked for goes first. The engine's round
//!   of network work runs on the task that takes the window's commands, so
//!   a tap waited for the round (over a slow bridge, tens of seconds).
//!   While a round is under way, no request is sent once a command waits:
//!   it is set aside ([`enclave_net::NetError::SetAside`]) as one that got
//!   no answer is, and the round goes on at the next tick. A request on
//!   its way is let go too ([`Line::door`]): one waiting for its answer,
//!   for its turn in the shaped stream (Standard privacy sends one every
//!   few seconds, and a round of them held a tap for ten seconds and
//!   more), or for the mixnet connect ([`Line::connect`]; netd goes on
//!   with it). What was let go is sent again as one that got no answer is,
//!   with the same replay id: the server refuses it a second time and a
//!   contact drops a duplicate.
//! * The connect: a command's handling begins it and doesn't wait (the tap
//!   isn't held, as long as Tor and the gateway take); what needs the
//!   mixnet waits for it when it asks ([`Line::connected`]). The engine's
//!   round waits for it and learns how it ended.

use enclave_ipc::Cmd;
use enclave_net::transport::{Datagrams, Pacing, Route, ServerId, Transport};
use enclave_net::{NetError, Result};
use enclave_rpc::ServerKey;
use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::mpsc;

/// The engine's commands, as many as wait for it: the receiver, and those
/// already taken off it to be looked at, in order.
pub(super) struct Commands(Mutex<(mpsc::UnboundedReceiver<Cmd>, VecDeque<Cmd>)>);

impl Commands {
    pub(super) fn new(rx: mpsc::UnboundedReceiver<Cmd>) -> Arc<Self> {
        Arc::new(Self(Mutex::new((rx, VecDeque::new()))))
    }

    fn with(&self) -> std::sync::MutexGuard<'_, (mpsc::UnboundedReceiver<Cmd>, VecDeque<Cmd>)> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The next command, when one comes ([`mpsc::UnboundedReceiver::recv`],
    /// by hand: the receiver is looked at by the line between commands).
    pub(super) fn poll(&self, cx: &mut std::task::Context<'_>) -> std::task::Poll<Option<Cmd>> {
        let mut g = self.with();
        if let Some(cmd) = g.1.pop_front() {
            return std::task::Poll::Ready(Some(cmd));
        }
        g.0.poll_recv(cx)
    }

    /// Whether a command the window waits on waits for the engine. The
    /// quiet ones (keystrokes, a call's microphone and camera) come all
    /// the time in a call and don't hold the round up: it carries the
    /// call's signalling.
    fn waiting(&self) -> bool {
        let mut g = self.with();
        let (rx, seen) = &mut *g;
        while let Ok(cmd) = rx.try_recv() {
            seen.push_back(cmd);
        }
        seen.iter().any(|c| !c.quiet())
    }

    /// What waits its turn, in words ([`crate::labels`]), in order: for
    /// the window's "Next: …" under the bar ([`enclave_ipc::Out::Queued`]).
    pub(super) fn waiting_labels(&self) -> Vec<String> {
        let mut g = self.with();
        let (rx, seen) = &mut *g;
        while let Ok(cmd) = rx.try_recv() {
            seen.push_back(cmd);
        }
        seen.iter()
            .filter_map(crate::labels::label)
            .take(enclave_ipc::MAX_QUEUED)
            .map(str::to_string)
            .collect()
    }
}

/// netd's transport, for whatever holds the line.
type Shared = Arc<dyn Transport>;

/// How often the mixnet connect under way looks for a waiting command.
const CONNECT_ASK: Duration = Duration::from_millis(100);

/// How the mixnet connect under way ended, once it did (netd's error as
/// it says it, as [`Transport::connect_mixnet`] above netd reports it).
type Ended = Option<std::result::Result<(), String>>;

/// The account's line to its servers: a [`Transport`] over the transport
/// netd gave, which can be started again under it ([`Line::swap`]), that
/// sets requests aside for a waiting command while the engine's round of
/// network work is under way ([`Line::rounding`]).
pub(super) struct Line {
    inner: RwLock<Shared>,
    /// What the line was told about reaching servers, for the transport
    /// that comes next: it starts knowing none of it.
    routes: Mutex<HashMap<ServerId, Route>>,
    private: AtomicBool,
    fallback: AtomicBool,
    /// The engine's round of network work is under way.
    rounding: AtomicBool,
    /// The mixnet connect under way ([`Line::connect`]): netd goes on with
    /// it whatever the engine does, and the next ask joins it.
    connecting: Mutex<Option<tokio::sync::watch::Receiver<Ended>>>,
    /// Whether a connect asked for is waited for ([`Line::wait_for_connect`]).
    connect_wait: AtomicBool,
    commands: Arc<Commands>,
}

impl Line {
    pub(super) fn new(inner: Shared, commands: Arc<Commands>) -> Self {
        Self {
            inner: RwLock::new(inner),
            routes: Mutex::new(HashMap::new()),
            private: AtomicBool::new(false),
            fallback: AtomicBool::new(false),
            rounding: AtomicBool::new(false),
            connecting: Mutex::new(None),
            connect_wait: AtomicBool::new(true),
            commands,
        }
    }

    /// The network started again: `to` is netd's transport from now on, for
    /// whatever holds the line, told what the last was about reaching
    /// servers.
    pub(super) fn swap(&self, to: Shared) {
        to.require_private(self.private.load(Ordering::SeqCst));
        to.use_fallback(self.fallback.load(Ordering::SeqCst));
        for (server, route) in self
            .routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
        {
            to.set_route(*server, route.clone());
        }
        *self
            .inner
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = to;
        // A connect under way went with the transport it was sent by.
        *self
            .connecting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
    }

    /// Whether a mixnet connect asked for is waited for. The engine's round
    /// waits (it learns how the connect ended); a command's handling
    /// doesn't, so the window's tap isn't held for as long as Tor and the
    /// gateway take.
    pub(super) fn wait_for_connect(&self, wait: bool) {
        self.connect_wait.store(wait, Ordering::SeqCst);
    }

    /// netd's mixnet connect, begun now or joined if one is under way (netd
    /// would say a second is connected while the first isn't done). Waited
    /// for when [`Line::connect_wait`] is set: then, once the window asks
    /// for something, the engine is let go (`SetAside`) and netd goes on
    /// connecting, and the round that waits again says how it ended.
    async fn connect(&self, tickets: Vec<Vec<u8>>) -> Result<()> {
        self.ask()?;
        let mut how = self.begun(tickets);
        if !self.connect_wait.load(Ordering::SeqCst) {
            return Ok(());
        }
        let ended = how.wait_for(|how| how.is_some());
        tokio::pin!(ended);
        loop {
            tokio::select! {
                biased;
                ended = &mut ended => {
                    // Ended: the next connect asked for is a new one.
                    *self
                        .connecting
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
                    return Self::learned(ended);
                }
                _ = tokio::time::sleep(CONNECT_ASK) => {
                    if self.ask().is_err() {
                        return Err(NetError::SetAside);
                    }
                }
            }
        }
    }

    /// The connect under way, begun with `tickets` if none is.
    fn begun(&self, tickets: Vec<Vec<u8>>) -> tokio::sync::watch::Receiver<Ended> {
        let mut c = self
            .connecting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(under_way) = c.as_ref() {
            return under_way.clone();
        }
        let (say, under_way) = tokio::sync::watch::channel(None);
        let by = self.by();
        tokio::spawn(async move {
            let _ = say.send(Some(
                by.connect_mixnet(tickets).await.map_err(|e| e.to_string()),
            ));
        });
        *c = Some(under_way.clone());
        under_way
    }

    /// A request over the mixnet: the connect under way ends first (netd
    /// answers nothing over the mixnet until it has).
    async fn connected(&self) -> Result<()> {
        let under_way = self
            .connecting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        let Some(mut how) = under_way else {
            return Ok(());
        };
        Self::learned(how.wait_for(|how| how.is_some()).await)
    }

    /// How a waited-for connect ended, as netd said it.
    fn learned(
        ended: std::result::Result<
            tokio::sync::watch::Ref<'_, Ended>,
            tokio::sync::watch::error::RecvError,
        >,
    ) -> Result<()> {
        match ended {
            Ok(ended) => ended
                .clone()
                .unwrap_or(Ok(()))
                .map_err(NetError::Unreachable),
            // The task ended without saying how (it can't).
            Err(_) => Err(NetError::Unavailable("netd stopped")),
        }
    }

    /// While this is held the engine's round of network work is under way:
    /// a request is set aside if a command waits.
    pub(super) fn rounding(self: Arc<Self>) -> Rounding {
        self.rounding.store(true, Ordering::SeqCst);
        Rounding(self)
    }

    /// The transport to send by: taken before the request, so the network
    /// can be started again while it is on its way.
    fn by(&self) -> Shared {
        let inner = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&inner)
    }

    /// A request on its way (waiting for its answer, its turn in the
    /// shaped stream, or the connect under way): during the engine's
    /// round, let go once the window asks for something, as one that got
    /// no answer is (`SetAside`); the engine already sends again what got
    /// none. Over a slow bridge it held the tap for as long as its answer
    /// took (up to a minute). Outside a round it is waited for.
    async fn door<T>(&self, f: impl std::future::Future<Output = Result<T>>) -> Result<T> {
        self.ask()?;
        if !self.rounding.load(Ordering::SeqCst) {
            return f.await;
        }
        tokio::pin!(f);
        loop {
            tokio::select! {
                biased;
                r = &mut f => return r,
                _ = tokio::time::sleep(CONNECT_ASK) => self.ask()?,
            }
        }
    }

    /// Whether the request is sent now.
    fn ask(&self) -> Result<()> {
        if self.rounding.load(Ordering::SeqCst) && self.commands.waiting() {
            Err(NetError::SetAside)
        } else {
            Ok(())
        }
    }
}

/// Held while the engine's round of network work is under way.
pub(super) struct Rounding(Arc<Line>);

impl Drop for Rounding {
    fn drop(&mut self) {
        self.0.rounding.store(false, Ordering::SeqCst);
    }
}

#[async_trait::async_trait]
impl Transport for Line {
    async fn exchange(&self, server: &ServerId, request: Vec<u8>) -> Result<Vec<u8>> {
        self.door(async {
            self.connected().await?;
            self.by().exchange(server, request).await
        })
        .await
    }

    async fn exchange_droppable(&self, server: &ServerId, request: Vec<u8>) -> Result<Vec<u8>> {
        self.door(async {
            self.connected().await?;
            self.by().exchange_droppable(server, request).await
        })
        .await
    }

    async fn exchange_oneway(
        &self,
        server: &ServerId,
        request: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        self.door(async {
            self.connected().await?;
            self.by().exchange_oneway(server, request).await
        })
        .await
    }

    async fn exchange_deferred(
        &self,
        server: &ServerId,
        request: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        self.door(async {
            self.connected().await?;
            self.by().exchange_deferred(server, request).await
        })
        .await
    }

    async fn exchange_droppable_oneway(
        &self,
        server: &ServerId,
        request: Vec<u8>,
    ) -> Result<Option<Vec<u8>>> {
        self.door(async {
            self.connected().await?;
            self.by().exchange_droppable_oneway(server, request).await
        })
        .await
    }

    fn set_bulk(&self, on: bool) {
        self.by().set_bulk(on)
    }

    async fn server_key(&self, server: &ServerId) -> Result<ServerKey> {
        self.door(async {
            self.connected().await?;
            self.by().server_key(server).await
        })
        .await
    }

    fn set_route(&self, server: ServerId, route: Route) {
        self.routes
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(server, route.clone());
        self.by().set_route(server, route);
    }

    fn set_pacing(&self, pacing: Pacing) {
        self.by().set_pacing(pacing)
    }

    fn require_private(&self, on: bool) {
        self.private.store(on, Ordering::SeqCst);
        self.by().require_private(on)
    }

    fn use_fallback(&self, on: bool) {
        self.fallback.store(on, Ordering::SeqCst);
        self.by().use_fallback(on)
    }

    async fn tor_status(&self) -> Result<u8> {
        self.by().tor_status().await
    }

    async fn fast_status(&self) -> Result<u8> {
        self.by().fast_status().await
    }

    async fn flush(&self, within: Duration) -> Result<bool> {
        self.by().flush(within).await
    }

    async fn fetch(&self, method: &str, url: &str, body: Vec<u8>) -> Result<(u16, Vec<u8>)> {
        self.ask()?;
        self.by().fetch(method, url, body).await
    }

    async fn buy_tickets(&self, gate: &str, token: &[u8]) -> Result<Vec<u8>> {
        self.ask()?;
        self.connected().await?;
        self.by().buy_tickets(gate, token).await
    }

    async fn connect_mixnet(&self, tickets: Vec<Vec<u8>>) -> Result<()> {
        self.connect(tickets).await
    }

    async fn tickets_spent(&self) -> Result<u64> {
        self.by().tickets_spent().await
    }

    async fn open_udp(&self, remote: &str) -> Result<Datagrams> {
        self.by().open_udp(remote).await
    }

    async fn open_udp_any(&self) -> Result<(Datagrams, Option<std::net::SocketAddr>)> {
        self.by().open_udp_any().await
    }

    fn now(&self) -> u64 {
        self.by().now()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    /// A transport that answers with its name, and remembers what it was
    /// asked for.
    #[derive(Default)]
    struct Fake {
        name: &'static str,
        asked: AtomicUsize,
        told: Mutex<Vec<String>>,
        /// Mixnet connects begun, what lets each end, and whether it ends
        /// connected.
        connects: AtomicUsize,
        gate: tokio::sync::Notify,
        gateway: AtomicBool,
        /// Exchanges wait for `answer` (a slow bridge).
        slow: AtomicBool,
        answer: tokio::sync::Notify,
    }

    #[async_trait::async_trait]
    impl Transport for Fake {
        async fn exchange(&self, _: &ServerId, _: Vec<u8>) -> Result<Vec<u8>> {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.slow.load(Ordering::SeqCst) {
                self.answer.notified().await;
            }
            Ok(self.name.as_bytes().to_vec())
        }
        async fn server_key(&self, _: &ServerId) -> Result<ServerKey> {
            unreachable!("not asked here")
        }
        fn set_route(&self, server: ServerId, route: Route) {
            self.told
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("{server:?} {route:?}"));
        }
        fn require_private(&self, on: bool) {
            self.told
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("private {on}"));
        }
        fn use_fallback(&self, on: bool) {
            self.told
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(format!("fallback {on}"));
        }
        async fn connect_mixnet(&self, _: Vec<Vec<u8>>) -> Result<()> {
            self.connects.fetch_add(1, Ordering::SeqCst);
            // As long as a gateway takes, then as `gateway` says.
            self.gate.notified().await;
            if self.gateway.load(Ordering::SeqCst) {
                Ok(())
            } else {
                Err(NetError::Unreachable("no gateway".into()))
            }
        }
    }

    fn fake(name: &'static str) -> (Arc<Fake>, Shared) {
        let f = Arc::new(Fake {
            name,
            ..Default::default()
        });
        let shared = Arc::clone(&f) as Shared;
        (f, shared)
    }

    fn told(f: &Fake) -> Vec<String> {
        f.told
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// A bridge was set: the network starts again under the line, and what
    /// holds it (the account's client) goes on over the new one, told what
    /// the last was about reaching servers. It used to keep the stopped
    /// one, and the account stayed offline.
    #[tokio::test]
    async fn the_account_follows_the_network_started_again() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let commands = Commands::new(rx);
        let (old, first) = fake("old");
        let line = Arc::new(Line::new(first, commands));
        let transport: Shared = line.clone();
        assert_eq!(
            transport.exchange(&[1; 16], Vec::new()).await.unwrap(),
            b"old"
        );
        assert_eq!(old.asked.load(Ordering::SeqCst), 1);
        transport.set_route([7; 16], Route::Onion("a.onion".into()));
        transport.require_private(true);

        let (new, second) = fake("new");
        line.swap(second);
        assert_eq!(
            transport.exchange(&[1; 16], Vec::new()).await.unwrap(),
            b"new"
        );
        assert_eq!(new.asked.load(Ordering::SeqCst), 1);
        assert_eq!(old.asked.load(Ordering::SeqCst), 1);
        // The new transport knows what the last was told.
        assert_eq!(
            told(&new),
            [
                "private true".to_string(),
                "fallback false".to_string(),
                format!("{:?} {:?}", [7u8; 16], Route::Onion("a.onion".into())),
            ]
        );
    }

    /// While the engine's round of network work is under way, a request is
    /// set aside once the window has asked for something: that goes first.
    /// With nothing waiting, or outside a round, it is sent.
    #[tokio::test]
    async fn what_the_window_asked_for_goes_first() {
        let (tx, rx) = mpsc::unbounded_channel();
        let line = Arc::new(Line::new(fake("netd").1, Commands::new(rx)));
        let transport: Shared = line.clone();
        let ask = || transport.exchange(&[1; 16], Vec::new());

        {
            let _rounding = line.clone().rounding();
            assert_eq!(ask().await.unwrap(), b"netd");
        }
        tx.send(Cmd::Reattach).unwrap();
        {
            let _rounding = line.clone().rounding();
            assert!(matches!(ask().await, Err(NetError::SetAside)));
        }
        // The round over: sent, though the command still waits.
        assert_eq!(ask().await.unwrap(), b"netd");
    }

    /// A call's microphone and camera send commands all the time: they
    /// don't set the round aside (it carries the call's signalling), and
    /// what the window asked for behind them still does, in order.
    #[tokio::test]
    async fn a_calls_media_doesnt_hold_up_the_round() {
        let (tx, rx) = mpsc::unbounded_channel();
        let line = Arc::new(Line::new(fake("netd").1, Commands::new(rx)));
        let transport: Shared = line.clone();
        let ask = || transport.exchange(&[1; 16], Vec::new());
        tx.send(Cmd::CallMic(vec![0; 4])).unwrap();
        {
            let _rounding = line.clone().rounding();
            assert_eq!(ask().await.unwrap(), b"netd");
        }
        tx.send(Cmd::Reattach).unwrap();
        {
            let _rounding = line.clone().rounding();
            assert!(matches!(ask().await, Err(NetError::SetAside)));
        }
        let next = || std::future::poll_fn(|cx| line.commands.poll(cx));
        assert!(matches!(next().await, Some(Cmd::CallMic(_))));
        assert!(matches!(next().await, Some(Cmd::Reattach)));
        {
            let _rounding = line.clone().rounding();
            assert_eq!(ask().await.unwrap(), b"netd");
        }
    }

    /// The mixnet connect takes as long as Tor and the gateway take. The
    /// engine's round, waiting for it, is let go once the window asks for
    /// something; netd goes on connecting, and the round that asks again
    /// joins that connect instead of starting another, and says how it
    /// ended.
    #[tokio::test]
    async fn the_round_waiting_for_the_connect_is_let_go_and_joins_it() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (f, t) = fake("netd");
        let line = Arc::new(Line::new(t, Commands::new(rx)));
        let transport: Shared = line.clone();
        let connect = || {
            let t = Arc::clone(&transport);
            tokio::spawn(async move { t.connect_mixnet(Vec::new()).await })
        };
        let settles = || async {
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
        };
        let round = Arc::clone(&line).rounding();
        let first = connect();
        settles().await;
        assert_eq!(f.connects.load(Ordering::SeqCst), 1);

        tx.send(Cmd::Reattach).unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), first)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r, Err(NetError::SetAside)));
        assert_eq!(f.connects.load(Ordering::SeqCst), 1);

        // The command handled (taken by the engine), the round asks again:
        // joined, and how it ended is said.
        // (The engine's own look at its commands.)
        let taken = std::future::poll_fn(|cx| line.commands.poll(cx)).await;
        assert!(matches!(taken, Some(Cmd::Reattach)));
        let joined = connect();
        settles().await;
        assert_eq!(f.connects.load(Ordering::SeqCst), 1);
        f.gateway.store(false, Ordering::SeqCst);
        f.gate.notify_one();
        let r = tokio::time::timeout(Duration::from_secs(5), joined)
            .await
            .unwrap()
            .unwrap();
        // (netd's error, as it says it.)
        assert!(matches!(r, Err(NetError::Unreachable(w)) if w == "unreachable: no gateway"));
        drop(round);

        // Ended: the next ask is a new connect.
        let again = connect();
        settles().await;
        assert_eq!(f.connects.load(Ordering::SeqCst), 2);
        f.gate.notify_one();
        assert!(
            tokio::time::timeout(Duration::from_secs(5), again)
                .await
                .unwrap()
                .unwrap()
                .is_err()
        );
    }

    /// A command's handling asks for the connect and doesn't wait: what
    /// needs the mixnet (a request) waits for it instead, and goes once it
    /// ended connected.
    #[tokio::test]
    async fn a_command_doesnt_wait_for_the_connect_its_requests_do() {
        let (_tx, rx) = mpsc::unbounded_channel();
        let (f, t) = fake("netd");
        let line = Arc::new(Line::new(t, Commands::new(rx)));
        let transport: Shared = line.clone();
        let settles = || async {
            for _ in 0..50 {
                tokio::task::yield_now().await;
            }
        };
        line.wait_for_connect(false);
        let begun =
            tokio::time::timeout(Duration::from_secs(1), transport.connect_mixnet(Vec::new()))
                .await
                .unwrap();
        assert!(begun.is_ok());
        settles().await;
        assert_eq!(f.connects.load(Ordering::SeqCst), 1);

        let request = {
            let t = Arc::clone(&transport);
            tokio::spawn(async move { t.exchange(&[1; 16], Vec::new()).await })
        };
        settles().await;
        // The gateway is still connecting.
        assert!(!request.is_finished());
        f.gateway.store(true, Ordering::SeqCst);
        f.gate.notify_one();
        let r = tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.unwrap(), b"netd");
        assert_eq!(f.asked.load(Ordering::SeqCst), 1);
    }

    /// A request on its way over a slow bridge: during the round, the
    /// window's tap no longer waits for its answer. It is let go, as one
    /// that got no answer is; outside a round it is waited for.
    #[tokio::test]
    async fn a_request_on_its_way_is_let_go_for_a_tap() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (f, t) = fake("netd");
        f.slow.store(true, Ordering::SeqCst);
        let line = Arc::new(Line::new(t, Commands::new(rx)));
        let transport: Shared = line.clone();
        let round = Arc::clone(&line).rounding();
        let request = {
            let t = Arc::clone(&transport);
            tokio::spawn(async move { t.exchange(&[1; 16], Vec::new()).await })
        };
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert_eq!(f.asked.load(Ordering::SeqCst), 1);
        assert!(!request.is_finished());
        tx.send(Cmd::Reattach).unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r, Err(NetError::SetAside)));
        drop(round);

        // Outside a round, waited for, command or not.
        let request = {
            let t = Arc::clone(&transport);
            tokio::spawn(async move { t.exchange(&[1; 16], Vec::new()).await })
        };
        tokio::time::sleep(CONNECT_ASK * 3).await;
        assert!(!request.is_finished());
        f.answer.notify_one();
        let r = tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r.unwrap(), b"netd");
    }

    /// A request waiting for the mixnet connect under way is let go too.
    #[tokio::test]
    async fn a_request_waiting_for_the_connect_is_let_go_for_a_tap() {
        let (tx, rx) = mpsc::unbounded_channel();
        let (f, t) = fake("netd");
        let line = Arc::new(Line::new(t, Commands::new(rx)));
        let transport: Shared = line.clone();
        line.wait_for_connect(false);
        transport.connect_mixnet(Vec::new()).await.unwrap();
        let round = Arc::clone(&line).rounding();
        let request = {
            let t = Arc::clone(&transport);
            tokio::spawn(async move { t.exchange_oneway(&[1; 16], Vec::new()).await })
        };
        for _ in 0..50 {
            tokio::task::yield_now().await;
        }
        assert!(!request.is_finished());
        tx.send(Cmd::Reattach).unwrap();
        let r = tokio::time::timeout(Duration::from_secs(5), request)
            .await
            .unwrap()
            .unwrap();
        assert!(matches!(r, Err(NetError::SetAside)));
        assert_eq!(f.connects.load(Ordering::SeqCst), 1);
        drop(round);
        f.gate.notify_one();
    }
}
