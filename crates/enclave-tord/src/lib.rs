//! Tor for the mixnet client (`docs/09-transport.md` §1): a SOCKS5 server
//! on a loopback port that dials only through Tor, so the Nym entry gateway
//! sees a Tor exit instead of the device's address.
//!
//! nym-sdk can't link arti into the same process (they need different
//! SQLite versions), so `enclave-tord` runs next to `enclave-nymd`, which
//! dials its gateway through it (our nym-gateway-client patch,
//! `third_party/PATCHES.md`). The port answers only a client that knows the
//! secret netd gave both of them (RFC 1929 user/password), and only
//! `CONNECT`: no `BIND`, no UDP.
//!
//! With `--tor-socks HOST:PORT` (a system Tor's SocksPort, named by the
//! profile's `tor-socks.txt`), the daemon dials through that instead of the
//! embedded arti ([`socks::SocksDialer`]): C-tor is often the faster ride
//! to an onion service, and it needs no bootstrap of our own.
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod socks;

#[cfg(feature = "tor")]
pub mod obfs4pt;

pub mod managed;

pub mod daemon;

pub mod carrier;

#[cfg(feature = "carrier-serve")]
pub mod fetch;

pub mod forward;

#[cfg(feature = "launch")]
pub mod launch;

pub use socks::{Dialer, serve};

/// The SOCKS5 user name; the password is the per-run secret.
pub const USER: &str = "enclave";

/// Install the TLS provider arti's connections to the Tor network use (it
/// takes rustls's process-wide one, and a build may enable none or two).
#[cfg(feature = "tor")]
pub fn install_tls_provider() {
    // Deprecated in rustls 0.23.48 for having no post-quantum key exchange;
    // the Tor network's TLS doesn't offer one either.
    #[allow(deprecated)]
    let _ = rustls::crypto::ring::default_provider().install_default();
}

/// Dials through Tor.
#[cfg(feature = "tor")]
pub struct ArtiDialer(pub std::sync::Arc<arti_client::TorClient<tor_rtcompat::PreferredRuntime>>);

/// arti reports that the network filters connections to Tor: they open, and
/// the handshake is cut, again and again, or none gets through at all for
/// 40 s ([`ArtiDialer::bootstrap`]). tord then tells netd Tor is blocked,
/// as when the bootstrap budget ran out.
#[cfg(feature = "tor")]
#[derive(Debug)]
pub struct Filtering;

#[cfg(feature = "tor")]
impl std::fmt::Display for Filtering {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the network filters connections to Tor")
    }
}

#[cfg(feature = "tor")]
impl std::error::Error for Filtering {}

#[cfg(feature = "tor")]
mod arti {
    use super::{ArtiDialer, Filtering};
    use crate::socks::{Dialer, Stream};

    /// How often arti's view is asked while Tor comes up.
    const WATCH: std::time::Duration = std::time::Duration::from_secs(1);
    /// Times in a row arti must report [`super::Filtering`] before it is
    /// said: a verdict arti goes back on isn't one.
    const FILTERED_FOR: u32 = 3;
    /// Seconds in a row arti may find no way to Tor at all (it is "offline"
    /// or "can't reach Tor": connections time out, as on a network that
    /// drops packets to every relay rather than cutting the handshake)
    /// before that is said as [`super::Filtering`] too, without bridges.
    /// A network that drops Tor's packets used to cost the whole 150 s
    /// budget before the app offered bridges (`ci/tor/blocked-net.sh`).
    const UNREACHED_FOR: u32 = 40;

    impl ArtiDialer {
        /// Bootstrap a Tor client keeping its state and cache under `dir`,
        /// through `bridges` (bridge lines) if any are given, each through
        /// its transport's SOCKS5 port in `managed` (lyrebird,
        /// [`crate::managed`]); obfs4 without one runs in this process
        /// ([`crate::obfs4pt`]).
        pub async fn bootstrap(
            dir: &std::path::Path,
            bridges: &[String],
            managed: &[(String, std::net::SocketAddr)],
            report: bool,
        ) -> std::io::Result<Self> {
            use arti_client::config::pt::TransportConfigBuilder;
            let mut b = arti_client::config::TorClientConfigBuilder::from_directories(
                dir.join("state"),
                dir.join("cache"),
            );
            let mut obfs4 = false;
            for line in bridges {
                let kind = line.split_whitespace().next().unwrap_or_default();
                match kind {
                    k if managed.iter().any(|(n, _)| n == k) => {}
                    "obfs4" => obfs4 = true,
                    _ => {
                        return Err(std::io::Error::other(format!(
                            "no transport for this bridge: {line}"
                        )));
                    }
                }
                let bridge: arti_client::config::BridgeConfigBuilder =
                    line.parse().map_err(std::io::Error::other)?;
                b.bridges().bridges().push(bridge);
            }
            let name = |n: &str| n.parse().map_err(std::io::Error::other);
            if obfs4 {
                let pt = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
                let addr = pt.local_addr()?;
                tokio::spawn(crate::obfs4pt::serve(pt));
                let mut t = TransportConfigBuilder::default();
                t.protocols(vec![name("obfs4")?]).proxy_addr(addr);
                b.bridges().transports().push(t);
            }
            for (n, addr) in managed {
                let mut t = TransportConfigBuilder::default();
                t.protocols(vec![name(n)?]).proxy_addr(*addr);
                b.bridges().transports().push(t);
            }
            // More exit circuits kept warm than arti's default (2 below a
            // threshold of 12): the carrier's fetches leave through exits,
            // and one ready is one round trip saved. Nothing here speeds the
            // onion paths themselves — their six hops are what they are.
            b.preemptive_circuits()
                .min_exit_circs_for_port(3)
                .disable_at_threshold(16);
            let cfg = b.build().map_err(std::io::Error::other)?;
            let client = arti_client::TorClient::builder()
                .config(cfg)
                .create_unbootstrapped()
                .map_err(std::io::Error::other)?;
            // Not `create_bootstrapped`: while Tor comes up, arti's own view
            // of what keeps it from getting through is watched.
            let made = {
                let boot = client.bootstrap();
                tokio::pin!(boot);
                let mut filtered_for = 0;
                let mut unreached_for = 0;
                let mut said: Option<String> = None;
                loop {
                    tokio::select! {
                        r = &mut boot => break r.map_err(std::io::Error::other),
                        _ = tokio::time::sleep(WATCH) => {
                            // arti says the network filters connections to
                            // Tor: they open, and the handshake is cut,
                            // again and again. Without bridges that is said
                            // at once, and the app offers bridges ([`Filtering`])
                            // rather than when the budget runs out. With
                            // bridges it isn't: a slow bridge is still coming
                            // up, and this is said of it too.
                            use arti_client::status::BlockageKind as K;
                            let status = client.bootstrap_status();
                            let blocked = status.blocked();
                            let kind = blocked.as_ref().map(|b| b.kind());
                            if report {
                                let now = blocked.as_ref().map(|b| b.to_string());
                                if now != said {
                                    eprintln!(
                                        "enclave-tord: tor {:.0}%: {}",
                                        status.as_frac() * 100.0,
                                        now.as_deref().unwrap_or("no blockage")
                                    );
                                    said = now;
                                }
                            }
                            let filtered = bridges.is_empty() && matches!(kind, Some(K::Filtering));
                            filtered_for = if filtered { filtered_for + 1 } else { 0 };
                            let unreached = bridges.is_empty()
                                && matches!(kind, Some(K::Offline | K::CantReachTor));
                            unreached_for = if unreached { unreached_for + 1 } else { 0 };
                            if filtered_for >= FILTERED_FOR || unreached_for >= UNREACHED_FOR {
                                break Err(std::io::Error::other(Filtering));
                            }
                        }
                    }
                }
            };
            made?;
            Ok(Self(client))
        }
    }

    #[async_trait::async_trait]
    impl Dialer for ArtiDialer {
        async fn dial(&self, host: &str, port: u16) -> std::io::Result<Box<dyn Stream>> {
            let s = self
                .0
                .connect((host, port))
                .await
                .map_err(std::io::Error::other)?;
            Ok(Box::new(s))
        }
    }
}

/// In a `dev-direct` build this string is in the binary; release builds
/// must not contain it (CI checks with `strings`).
#[cfg(feature = "dev-direct")]
pub const DEV_DIRECT_MARKER: &str = "ENCLAVE-DEV-DIRECT-ENABLED";

/// Dials directly: tests and the local mixnet only (`dev-direct`). An
/// onion service named in [`DEV_ONION_MAP`] (`NAME.onion=HOST:PORT,…`) is
/// dialled at that address instead, so the onion route runs without the
/// Tor network (the CI stacks).
#[cfg(any(test, feature = "dev-direct"))]
pub struct DirectDialer;

/// The variable naming where development onion services really are.
#[cfg(any(test, feature = "dev-direct"))]
pub const DEV_ONION_MAP: &str = "ENCLAVE_DEV_ONION_MAP";

/// Where `host` is in `map` (`NAME.onion=HOST:PORT,…`).
#[cfg(any(test, feature = "dev-direct"))]
pub fn dev_onion(map: &str, host: &str) -> Option<String> {
    map.split(',')
        .filter_map(|e| e.trim().split_once('='))
        .find(|(name, _)| *name == host)
        .map(|(_, to)| to.to_string())
}

/// Dials the front of a stack directly, with no Tor in between: the
/// consented direct fast route (RFC 0011), which asks for speed over the
/// server not learning this device's address. Only ever used for a front
/// (`https://domain/net` under the Enclave TLS profile), never for an
/// onion service.
#[derive(Clone, Copy, Debug, Default)]
pub struct TcpDialer;

#[async_trait::async_trait]
impl Dialer for TcpDialer {
    async fn dial(&self, host: &str, port: u16) -> std::io::Result<Box<dyn socks::Stream>> {
        let s = tokio::net::TcpStream::connect((host, port)).await?;
        s.set_nodelay(true)?;
        Ok(Box::new(s))
    }
}

#[cfg(any(test, feature = "dev-direct"))]
#[async_trait::async_trait]
impl Dialer for DirectDialer {
    async fn dial(&self, host: &str, port: u16) -> std::io::Result<Box<dyn socks::Stream>> {
        #[cfg(feature = "dev-direct")]
        std::hint::black_box(DEV_DIRECT_MARKER);
        if host.ends_with(".onion") {
            let to = std::env::var(DEV_ONION_MAP)
                .ok()
                .and_then(|m| dev_onion(&m, host))
                .ok_or_else(|| std::io::Error::other(format!("{host}: not in {DEV_ONION_MAP}")))?;
            let s = tokio::net::TcpStream::connect(to).await?;
            s.set_nodelay(true)?;
            return Ok(Box::new(s));
        }
        let s = tokio::net::TcpStream::connect((host, port)).await?;
        s.set_nodelay(true)?;
        Ok(Box::new(s))
    }
}
