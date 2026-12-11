//! Enclave's HTTPS front (`docs/12-servers.md` §4.3, `13-operators.md`).
//!
//! The key-holding server has no HTTP surface. The front is the one
//! process of a stack that faces the web:
//!
//! ```text
//! https://<domain>/.well-known/enclave   the server's signed descriptor (public_dir/descriptor.bin)
//! https://<domain>/i, /call            the page behind invite and call links (`INVITE_PAGE`)
//! https://<domain>/witness/v1/…          the stack's witness, proxied to it on the internal network
//! https://<domain>/net                   one sealed request a POST carries to the server (RFC 0011)
//! https://<domain>/healthz               "ok"
//! http://<domain>/.well-known/acme-challenge/<token>   ACME HTTP-01 answers
//! http://<domain>…                      redirected to https
//! ```
//!
//! HTTPS uses the Enclave TLS profile (`enclave-tls`: TLS 1.3, hybrid
//! SecP384r1MLKEM1024 only). Certificates come from ACME ([`acme`]), from
//! files, or (development) are self-signed; they're swapped in place on
//! renewal ([`CertStore`]). The front logs no requests and keeps no client
//! addresses. It also fetches the release update bundle for the server to
//! relay to clients over the mixnet ([`updates`]).
#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod acme;
pub mod updates;

use axum::Router;
use axum::body::Body;
use axum::extract::{Path, State};
use axum::http::{HeaderValue, Request, StatusCode, Uri, header};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{any, get};
use http_body_util::BodyExt;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::{Arc, RwLock};

/// Longest body proxied to the witness.
const MAX_PROXY_BODY: usize = 8 << 20;

/// ACME HTTP-01 answers in flight: token → key authorization.
pub type Challenges = Arc<RwLock<HashMap<String, String>>>;

/// The certificate the front presents, replaceable while running.
#[derive(Debug, Default)]
pub struct CertStore(RwLock<Option<Arc<CertifiedKey>>>);

impl CertStore {
    /// Install a certificate chain and key (PEM).
    pub fn set_pem(&self, chain: &str, key: &str) -> Result<(), String> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let certs = CertificateDer::pem_slice_iter(chain.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| format!("certificate: {e}"))?;
        if certs.is_empty() {
            return Err("certificate: empty chain".into());
        }
        let key = PrivateKeyDer::from_pem_slice(key.as_bytes()).map_err(|e| format!("key: {e}"))?;
        let ck = CertifiedKey::from_der(certs, key, &enclave_tls::provider())
            .map_err(|e| format!("certificate and key: {e}"))?;
        if let Ok(mut g) = self.0.write() {
            *g = Some(Arc::new(ck));
        }
        Ok(())
    }

    /// Whether a certificate is installed.
    pub fn ready(&self) -> bool {
        self.0.read().map(|g| g.is_some()).unwrap_or(false)
    }
}

impl ResolvesServerCert for CertStore {
    fn resolve(&self, _hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.0.read().ok()?.clone()
    }
}

/// A self-signed certificate for `domain` (development), as PEM chain and key.
pub fn self_signed(domain: &str) -> Result<(String, String), String> {
    let ck =
        rcgen::generate_simple_self_signed(vec![domain.to_string()]).map_err(|e| e.to_string())?;
    Ok((ck.cert.pem(), ck.signing_key.serialize_pem()))
}

/// What the HTTPS routes serve.
#[derive(Clone)]
pub struct Site {
    /// The directory the server writes its public files to.
    pub public_dir: PathBuf,
    /// The stack's witness on the internal network (`http://witness:7446`).
    pub witness: Option<String>,
    /// The foundation's credential gate on the internal network
    /// (`http://credgate:7448`), on the stack that runs one.
    pub credgate: Option<String>,
    /// The server's federation API (`http://server:7447`, RFC 0012):
    /// pushed lists and applications to hand to the registrar.
    pub federation: Option<String>,
    /// The registrar (`http://registrar:7451`, RFC 0012): the foundation
    /// stack's front proxies `/registrar/v1/*` to it.
    pub registrar: Option<String>,
    /// The server on the internal network (`server:7443`) for the fast
    /// route (RFC 0011): `POST /net` carries one sealed request to it and
    /// its reply back. `None` (the default): the route answers 404, and the
    /// stack is reached only through its onion service.
    pub net: Option<Arc<Net>>,
    http: hyper_util::client::legacy::Client<
        hyper_util::client::legacy::connect::HttpConnector,
        http_body_util::Full<bytes::Bytes>,
    >,
}

impl Site {
    /// Serve `public_dir`, proxying the witness API to `witness`.
    pub fn new(public_dir: PathBuf, witness: Option<String>) -> Self {
        let http =
            hyper_util::client::legacy::Client::builder(hyper_util::rt::TokioExecutor::new())
                .build_http();
        Self {
            public_dir,
            witness: witness.map(|w| w.trim_end_matches('/').to_string()),
            credgate: None,
            federation: None,
            registrar: None,
            net: None,
            http,
        }
    }

    /// Also proxy the credential gate's API (`/credgate/v1/*`) to `url`.
    pub fn with_credgate(mut self, url: Option<String>) -> Self {
        self.credgate = url.map(|u| u.trim_end_matches('/').to_string());
        self
    }

    /// Also proxy the federation API (`/federation/*`, RFC 0012) to the
    /// server's internal listener (`http://server:7447`).
    pub fn with_federation(mut self, url: Option<String>) -> Self {
        self.federation = url.map(|u| u.trim_end_matches('/').to_string());
        self
    }

    /// Also proxy the registrar (`/registrar/v1/*`, RFC 0012) to the
    /// foundation stack's registrar (`http://registrar:7451`).
    pub fn with_registrar(mut self, url: Option<String>) -> Self {
        self.registrar = url.map(|u| u.trim_end_matches('/').to_string());
        self
    }

    /// Also carry sealed requests (`POST /net`) to the server at `addr`
    /// (RFC 0011). `None` keeps the route closed.
    pub fn with_net(mut self, addr: Option<String>) -> Self {
        self.net = addr.map(|a| {
            Arc::new(Net {
                addr: a.trim_end_matches('/').to_string(),
                idle: Default::default(),
            })
        });
        self
    }

    /// The HTTPS routes.
    pub fn router(self) -> Router {
        Router::new()
            .route("/.well-known/enclave", get(descriptor))
            .route("/healthz", get(|| async { "ok" }))
            .route("/i", get(invite_page))
            .route("/call", get(invite_page))
            .route("/witness/v1/{*rest}", any(witness))
            .route("/credgate/v1/{*rest}", any(credgate))
            .route("/federation/{*rest}", any(federation))
            .route("/registrar/v1/{*rest}", any(registrar))
            .route("/net", axum::routing::post(net))
            .with_state(Arc::new(self))
    }
}

/// The page behind an `https://<domain>/i#…` invite link (`docs/03-identity.md`
/// §9.2). The invite is in the fragment, which the browser never sends, so
/// the page is the same for every link: it says to open the link in
/// Enclave. No script, no outside resources, nothing kept.
async fn invite_page() -> Response {
    (
        [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("text/html; charset=utf-8"),
            ),
            (
                header::CACHE_CONTROL,
                HeaderValue::from_static("max-age=86400"),
            ),
            (
                header::REFERRER_POLICY,
                HeaderValue::from_static("no-referrer"),
            ),
            (
                header::CONTENT_SECURITY_POLICY,
                HeaderValue::from_static(INVITE_CSP),
            ),
        ],
        INVITE_PAGE,
    )
        .into_response()
}

/// The page's one script: it copies the fragment (the invite, which never
/// reaches this server) into the "Open in Enclave" button's `enclave:`
/// link, in the browser. Nothing else may run or load (`INVITE_CSP`).
macro_rules! open_script {
    () => {
        "var h=location.hash.slice(1),k=location.pathname==='/call'?'call':'add',a=document.getElementById('open');if(h){a.href='enclave:'+k+'#'+h;a.hidden=false}"
    };
}

/// Only the script above (by its SHA-256) and inline styles; no loads, no
/// connections, no forms.
pub const INVITE_CSP: &str = "default-src 'none'; style-src 'unsafe-inline'; script-src 'sha256-lnE8HcVg1/AjCI9AXwq1bD+lzxkQecBcNvSfHWH3r50='; form-action 'none'; base-uri 'none'";

/// The script, for checking its hash.
pub const INVITE_SCRIPT: &str = open_script!();

/// The page behind `https://<domain>/i#…` and `/call#…` links.
pub const INVITE_PAGE: &str = concat!(
    "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">",
    "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
    "<title>An Enclave link</title>",
    "<style>body{font:17px/1.5 system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem;color:#1c2321;background:#f6f4ef}",
    "h1{font-size:1.4rem}a.open{display:inline-block;padding:.6rem 1.2rem;border-radius:.5rem;background:#1f4d3f;color:#fff;font-weight:600;text-decoration:none}",
    "@media(prefers-color-scheme:dark){body{color:#e8e6e1;background:#141816}}</style></head><body>",
    "<h1>Someone sent you an Enclave link</h1>",
    "<p><a class=\"open\" id=\"open\" hidden>Open in Enclave</a></p>",
    "<p>If Enclave doesn't open, copy this whole link into Enclave's ",
    "<b>Add someone</b> screen. What the link carries is in the part after the <code>#</code>, ",
    "which never reached this server.</p>",
    "<p>Don't have Enclave yet? Install it, then open the link again.</p>",
    "<script>",
    open_script!(),
    "</script></body></html>\n"
);

async fn descriptor(State(site): State<Arc<Site>>) -> Response {
    match tokio::fs::read(site.public_dir.join("descriptor.bin")).await {
        Ok(b) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (
                    header::CACHE_CONTROL,
                    HeaderValue::from_static("max-age=300"),
                ),
            ],
            b,
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Pass a witness API request through to the stack's witness.
async fn witness(
    State(site): State<Arc<Site>>,
    Path(rest): Path<String>,
    req: Request<Body>,
) -> Response {
    match &site.witness {
        Some(base) => proxy(&site, &format!("{base}/witness/v1/{rest}"), req).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Pass a registrar request through to the registrar (RFC 0012).
async fn registrar(
    State(site): State<Arc<Site>>,
    Path(rest): Path<String>,
    req: Request<Body>,
) -> Response {
    match &site.registrar {
        Some(base) => proxy(&site, &format!("{base}/registrar/v1/{rest}"), req).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Pass a federation request through to the server's API (RFC 0012).
async fn federation(
    State(site): State<Arc<Site>>,
    Path(rest): Path<String>,
    req: Request<Body>,
) -> Response {
    match &site.federation {
        Some(base) => proxy(&site, &format!("{base}/federation/{rest}"), req).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Pass a credential gate request through to the gate.
async fn credgate(
    State(site): State<Arc<Site>>,
    Path(rest): Path<String>,
    req: Request<Body>,
) -> Response {
    match &site.credgate {
        Some(base) => proxy(&site, &format!("{base}/credgate/v1/{rest}"), req).await,
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Only the method, path and body go upstream; no client address or other
/// header does.
async fn proxy(site: &Site, uri: &str, req: Request<Body>) -> Response {
    let method = req.method().clone();
    let Ok(body) = http_body_util::Limited::new(req.into_body(), MAX_PROXY_BODY)
        .collect()
        .await
        .map(|b| b.to_bytes())
    else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    let Ok(upstream) = hyper::Request::builder()
        .method(method)
        .uri(uri)
        .header(header::CONTENT_TYPE, "application/octet-stream")
        .body(http_body_util::Full::new(body))
    else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match site.http.request(upstream).await {
        Ok(res) => {
            let status = res.status();
            match res.into_body().collect().await {
                Ok(b) => (status, b.to_bytes()).into_response(),
                Err(_) => StatusCode::BAD_GATEWAY.into_response(),
            }
        }
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// The server the fast route reaches, and the connections kept warm to it
/// (RFC 0011): the same framing the onion route's streams carry
/// (`u32 len ‖ body`, `docs/09-transport.md` §1).
pub struct Net {
    /// `host:port` on the internal network.
    addr: String,
    /// Connections not in use. One is taken out for an exchange and put
    /// back when it answers; a stale one is dropped and the exchange tried
    /// once more on a new one.
    idle: std::sync::Mutex<Vec<tokio::net::TcpStream>>,
}

/// Longest a request POSTed to `/net` may be (a unit is 16,384 B).
const MAX_NET_BODY: usize = 64 << 10;
/// Longest a reply read back may be (as the carrier's own answer).
const MAX_NET_REPLY: usize = 1 << 20;
/// How long the server may take to answer one (as a stream on the onion
/// route has: 60 s).
const NET_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);
/// Connections kept warm to the server: a burst leaves no pile of idle
/// ones behind.
const NET_IDLE: usize = 8;

fn poisoned<T>(_: T) -> std::io::Error {
    std::io::Error::other("net pool poisoned")
}

impl Net {
    /// One exchange on a warm connection, or a new one.
    async fn exchange(&self, request: &[u8], oneway: bool) -> std::io::Result<Vec<u8>> {
        for attempt in 0..2 {
            let conn = self.idle.lock().map_err(poisoned)?.pop();
            let mut conn = match conn {
                Some(c) => c,
                None => {
                    let c = tokio::net::TcpStream::connect(&self.addr).await?;
                    c.set_nodelay(true)?;
                    c
                }
            };
            match tokio::time::timeout(NET_TIMEOUT, one(&mut conn, request, oneway)).await {
                Ok(Ok(reply)) => {
                    let mut idle = self.idle.lock().map_err(poisoned)?;
                    while idle.len() >= NET_IDLE {
                        idle.pop();
                    }
                    idle.push(conn);
                    return Ok(reply);
                }
                // A warm connection gone stale: once more, on a new one.
                Ok(Err(_)) | Err(_) if attempt == 0 => continue,
                Ok(Err(e)) => return Err(e),
                Err(_) => return Err(std::io::Error::other("the server didn't answer in time")),
            }
        }
        unreachable!("the second attempt returns")
    }
}

/// One framed exchange on `conn`: `u32 len ‖ request` out, `u32 len ‖
/// reply` back. With `oneway`, the length's top bit is set, as the onion
/// route's streams do (`enclave_wire::STREAM_ONEWAY`), and the server
/// answers an empty frame.
async fn one(
    conn: &mut tokio::net::TcpStream,
    request: &[u8],
    oneway: bool,
) -> std::io::Result<Vec<u8>> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut len = request.len() as u32;
    if oneway {
        len |= 0x8000_0000;
    }
    conn.write_all(&len.to_be_bytes()).await?;
    conn.write_all(request).await?;
    conn.flush().await?;
    let mut len = [0u8; 4];
    conn.read_exact(&mut len).await?;
    let n = (u32::from_be_bytes(len) & !0x8000_0000) as usize;
    if n > MAX_NET_REPLY {
        return Err(std::io::Error::other("reply too long"));
    }
    let mut reply = vec![0u8; n];
    conn.read_exact(&mut reply).await?;
    Ok(reply)
}

/// `POST /net` (RFC 0011): the body is one sealed request to this stack's
/// server; the reply body is its sealed answer. An `Enclave-One-Way: 1`
/// header asks the server for no reply (an empty answer). Nothing about
/// the client reaches the server but the bytes.
async fn net(State(site): State<Arc<Site>>, req: Request<Body>) -> Response {
    let Some(backend) = &site.net else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let oneway = req.headers().contains_key("enclave-one-way");
    let Ok(body) = http_body_util::Limited::new(req.into_body(), MAX_NET_BODY)
        .collect()
        .await
        .map(|b| b.to_bytes())
    else {
        return StatusCode::PAYLOAD_TOO_LARGE.into_response();
    };
    match backend.exchange(&body, oneway).await {
        Ok(reply) => (
            [
                (
                    header::CONTENT_TYPE,
                    HeaderValue::from_static("application/octet-stream"),
                ),
                (header::CACHE_CONTROL, HeaderValue::from_static("no-store")),
            ],
            reply,
        )
            .into_response(),
        Err(_) => StatusCode::BAD_GATEWAY.into_response(),
    }
}

/// The plain-HTTP routes: ACME answers, and a redirect to HTTPS for the rest.
pub fn http_router(domain: String, challenges: Challenges) -> Router {
    Router::new()
        .route(
            "/.well-known/acme-challenge/{token}",
            get(
                |State(c): State<Challenges>, Path(token): Path<String>| async move {
                    c.read()
                        .ok()
                        .and_then(|m| m.get(&token).cloned())
                        .ok_or(StatusCode::NOT_FOUND)
                },
            ),
        )
        .with_state(challenges)
        .fallback(move |uri: Uri| {
            let domain = domain.clone();
            async move {
                let path = uri.path_and_query().map_or("/", |p| p.as_str());
                Redirect::permanent(&format!("https://{domain}{path}"))
            }
        })
}

/// Serve `router` over HTTPS with the Enclave TLS profile and the
/// certificate in `certs`.
pub async fn serve_https(
    listener: tokio::net::TcpListener,
    router: Router,
    certs: Arc<CertStore>,
) -> std::io::Result<()> {
    let cfg = enclave_tls::server_config_with_resolver(certs)
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
    loop {
        // The address is dropped here: nothing below sees it.
        let (sock, _) = listener.accept().await?;
        let acceptor = acceptor.clone();
        let router = router.clone();
        tokio::spawn(async move {
            let Ok(stream) = acceptor.accept(sock).await else {
                return;
            };
            let svc = hyper_util::service::TowerToHyperService::new(router);
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                .await;
        });
    }
}
