use crate::cert::LocalCa;
use crate::config::Config;
use anyhow::{anyhow, Context, Result};
use bytes::Bytes;
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, TRANSFER_ENCODING};
use http::{Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Empty, Full};
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::mpsc;
use std::sync::{Arc, RwLock};
use std::thread::{self, JoinHandle};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tokio_util::sync::CancellationToken;

type BodyError = anyhow::Error;
type BoxedBody = BoxBody<Bytes, BodyError>;

#[derive(Clone, Debug)]
struct RedirectTarget {
    ip: String,
    port: u16,
}

/// Credentials collected in the launcher UI for this session. Held only in
/// RAM (or loaded from the OS keyring); never written to `config.toml`.
/// The proxy already terminates TLS for these hosts, so handing it the
/// credentials does not widen what it can already see.
#[derive(Clone)]
pub struct LoginCreds {
    pub username: String,
    pub password: String,
    /// Whether the password may be persisted (keyring on the launcher side
    /// and the WebView's own "remember" checkbox on the page).
    pub remember: bool,
}

impl std::fmt::Debug for LoginCreds {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LoginCreds")
            .field("username", &self.username)
            .field("password", &"[redacted]")
            .field("remember", &self.remember)
            .finish()
    }
}

/// Credentials shared between the launcher UI and the proxy. The UI may
/// rewrite them while the game is running; the proxy re-reads them on
/// every oauth page load, so edits apply without restarting the game.
pub type SharedLoginCreds = Arc<RwLock<LoginCreds>>;

/// Hostnames that must resolve to 127.0.0.1 for the in-game WebView.
/// The user pastes the generated snippet into /etc/hosts (needs root).
pub const DNS_REDIRECT_HOSTS: &[&str] = &[
    "sdkapi-of-global.inutan.com",
    "te-of.inutan.com",
    "dsp-global-of.inutan.com",
];

/// SANs on the certificate served by the direct TLS listener. A wildcard keeps
/// the listener working for SDK subdomains that are not in the explicit list.
const SDK_CERT_HOSTS: &[&str] = &[
    "*.inutan.com",
    "sdkapi-of-global.inutan.com",
    "te-of.inutan.com",
    "dsp-global-of.inutan.com",
];

pub fn hosts_snippet() -> String {
    let mut text = String::from(
        "# BEGIN ofps-launcher — paste into /etc/hosts (root required)\n",
    );
    for host in DNS_REDIRECT_HOSTS {
        text.push_str(&format!("127.0.0.1 {host}\n"));
    }
    text.push_str("# END ofps-launcher\n");
    text
}

/// Write the hosts fragment next to the CA so the user can copy it easily.
pub fn write_hosts_snippet(data_dir: &Path) -> Result<PathBuf> {
    std::fs::create_dir_all(data_dir)
        .with_context(|| format!("failed to create {}", data_dir.display()))?;
    let path = data_dir.join("hosts.ofps");
    std::fs::write(&path, hosts_snippet())
        .with_context(|| format!("failed to write {}", path.display()))?;
    Ok(path)
}

#[derive(Clone, Copy, Debug)]
struct ProxyInfo {
    addr: SocketAddr,
    direct_443: bool,
    direct_80: bool,
}

/// Owns the background Tokio runtime that runs the local proxy.
pub struct RunningProxy {
    pub addr: SocketAddr,
    /// True when the direct TLS listener on 127.0.0.1:443 is active.
    pub direct_443: bool,
    /// True when the direct HTTP listener on 127.0.0.1:80 is active.
    pub direct_80: bool,
    token: CancellationToken,
    thread: Option<JoinHandle<()>>,
}

impl RunningProxy {
    pub fn start(ca: LocalCa, cfg: Config, creds: Option<SharedLoginCreds>) -> Result<Self> {
        install_rustls_provider();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .worker_threads(2)
            .thread_name("ofps-proxy")
            .build()
            .context("failed to create proxy runtime")?;

        let token = CancellationToken::new();
        let worker_token = token.clone();
        let (tx, rx) = mpsc::channel::<ProxyInfo>();

        let thread = thread::spawn(move || {
            runtime.block_on(async move {
                let preferred = format!("127.0.0.1:{}", cfg.proxy_port);
                let listener = match TcpListener::bind(&preferred).await {
                    Ok(l) => l,
                    Err(err) => {
                        log::warn!("{preferred} unavailable ({err}), using dynamic port");
                        match TcpListener::bind("127.0.0.1:0").await {
                            Ok(l) => l,
                            Err(err) => {
                                log::error!("failed to bind proxy listener: {err}");
                                let _ = tx.send(ProxyInfo {
                                    addr: SocketAddr::from(([127, 0, 0, 1], 0)),
                                    direct_443: false,
                                    direct_80: false,
                                });
                                return;
                            }
                        }
                    }
                };

                let addr = match listener.local_addr() {
                    Ok(addr) => addr,
                    Err(err) => {
                        log::error!("failed to read listener address: {err}");
                        return;
                    }
                };

                let ca = Arc::new(ca);
                let target = RedirectTarget {
                    ip: cfg.server_ip.clone(),
                    port: cfg.server_port,
                };

                // DNS-redirect fallback: WebView/CEF may ignore proxy settings
                // entirely. These listeners catch requests after /etc/hosts maps
                // SDK hostnames to loopback.
                let acceptor = match build_direct_acceptor(&ca) {
                    Ok(acceptor) => Some(Arc::new(acceptor)),
                    Err(err) => {
                        log::warn!("cannot build direct TLS acceptor: {err:#}");
                        None
                    }
                };
                let direct_443 = match (TcpListener::bind("127.0.0.1:443").await, &acceptor) {
                    (Ok(l), Some(_)) => {
                        log::info!("Direct TLS listener ready on 127.0.0.1:443");
                        Some(l)
                    }
                    (Ok(_), None) => {
                        log::warn!("443 bind ok but TLS acceptor unavailable");
                        None
                    }
                    (Err(err), _) => {
                        log::warn!(
                            "cannot bind 127.0.0.1:443 ({err}); run: sudo setcap cap_net_bind_service=+ep <launcher>"
                        );
                        None
                    }
                };
                let direct_80 = match TcpListener::bind("127.0.0.1:80").await {
                    Ok(l) => {
                        log::info!("Direct HTTP listener ready on 127.0.0.1:80");
                        Some(l)
                    }
                    Err(err) => {
                        log::warn!("cannot bind 127.0.0.1:80 ({err})");
                        None
                    }
                };
                let direct_443_bound = direct_443.is_some();
                let direct_80_bound = direct_80.is_some();

                match write_hosts_snippet(&Config::data_dir()) {
                    Ok(path) => log::info!("DNS redirect snippet: {}", path.display()),
                    Err(err) => log::warn!("cannot write hosts.ofps: {err:#}"),
                }

                let _ = tx.send(ProxyInfo {
                    addr,
                    direct_443: direct_443_bound,
                    direct_80: direct_80_bound,
                });
                log::info!("Local proxy listening on http://{addr}");

                loop {
                    tokio::select! {
                        _ = worker_token.cancelled() => break,
                        accepted = listener.accept() => {
                            match accepted {
                                Ok((stream, _peer)) => {
                                    let ca = ca.clone();
                                    let target = target.clone();
                                    let creds = creds.clone();
                                    tokio::spawn(async move {
                                        serve_connection(stream, ca, target, creds).await;
                                    });
                                }
                                Err(err) => log::warn!("proxy accept failed: {err}"),
                            }
                        }
                        accepted = accept_or_pending(direct_443.as_ref()) => {
                            match accepted {
                                Ok((stream, _peer)) => {
                                    let target = target.clone();
                                    let acceptor = acceptor.clone().unwrap();
                                    let creds = creds.clone();
                                    tokio::spawn(async move {
                                        serve_direct_tls(stream, acceptor, target, creds).await;
                                    });
                                }
                                Err(err) => log::warn!("direct TLS accept failed: {err}"),
                            }
                        }
                        accepted = accept_or_pending(direct_80.as_ref()) => {
                            match accepted {
                                Ok((stream, _peer)) => {
                                    let target = target.clone();
                                    let creds = creds.clone();
                                    tokio::spawn(async move {
                                        if let Err(err) =
                                            serve_private_http(stream, target, "DIRECT HTTP", creds).await
                                        {
                                            log::warn!("direct HTTP connection error: {err:#}");
                                        }
                                    });
                                }
                                Err(err) => log::warn!("direct HTTP accept failed: {err}"),
                            }
                        }
                    }
                }
                log::info!("Local proxy stopped");
            });
        });

        let info = rx
            .recv_timeout(Duration::from_secs(5))
            .context("proxy failed to report its listening address")?;
        if info.addr.port() == 0 {
            return Err(anyhow!("failed to bind local proxy port"));
        }

        Ok(Self {
            addr: info.addr,
            direct_443: info.direct_443,
            direct_80: info.direct_80,
            token,
            thread: Some(thread),
        })
    }

    pub fn stop(mut self) {
        self.token.cancel();
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

impl Drop for RunningProxy {
    fn drop(&mut self) {
        self.token.cancel();
    }
}

fn install_rustls_provider() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

fn http_client() -> Client<hyper_util::client::legacy::connect::HttpConnector, BoxedBody> {
    Client::builder(TokioExecutor::new()).build_http::<BoxedBody>()
}

async fn serve_connection(
    stream: TcpStream,
    ca: Arc<LocalCa>,
    target: RedirectTarget,
    creds: Option<SharedLoginCreds>,
) {
    let io = TokioIo::new(stream);
    let client = http_client();

    let result = http1::Builder::new()
        .serve_connection(
            io,
            service_fn(move |req| {
                let ca = ca.clone();
                let target = target.clone();
                let client = client.clone();
                let creds = creds.clone();
                async move { route(req, client, ca, target, None, &creds).await }
            }),
        )
        .with_upgrades()
        .await;

    if let Err(err) = result {
        log::debug!("proxy connection ended: {err}");
    }
}

async fn accept_or_pending(
    listener: Option<&TcpListener>,
) -> std::io::Result<(TcpStream, SocketAddr)> {
    match listener {
        Some(listener) => listener.accept().await,
        None => std::future::pending().await,
    }
}

/// Send the leaf followed by the local CA so clients can build the chain even
/// though the CA is not a public root.
fn cert_chain(ca: &LocalCa, leaf_der: Vec<u8>) -> Vec<CertificateDer<'static>> {
    vec![
        CertificateDer::from(leaf_der),
        CertificateDer::from(ca.cert_der()),
    ]
}

/// One certificate for every redirected SDK host: a client connecting by IP
/// cannot supply SNI, so relying on per-host certificates would fail.
fn build_direct_acceptor(ca: &LocalCa) -> Result<TlsAcceptor> {
    let (leaf_der, key_der) = ca.issue_leaf_for_hosts(SDK_CERT_HOSTS)?;
    let mut config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(
            cert_chain(ca, leaf_der),
            PrivatePkcs8KeyDer::from(key_der).into(),
        )
        .context("failed to build direct TLS config")?;
    // CEF must not negotiate h2: this server only speaks HTTP/1.1.
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

async fn serve_direct_tls(
    stream: TcpStream,
    acceptor: Arc<TlsAcceptor>,
    target: RedirectTarget,
    creds: Option<SharedLoginCreds>,
) {
    // TcpStream already implements Tokio's AsyncRead/Write; wrapping it in
    // TokioIo would select hyper's IO impl and fail to satisfy rustls.
    let tls_stream = match acceptor.accept(stream).await {
        Ok(stream) => stream,
        Err(err) => {
            log::warn!("direct TLS handshake failed: {err}");
            return;
        }
    };
    if let Err(err) = serve_private_http(tls_stream, target, "DIRECT TLS", creds).await {
        log::warn!("direct TLS connection error: {err:#}");
    }
}

/// Serve plain HTTP over an already accepted (possibly TLS) stream and send
/// every request to the private server with its original Host header intact.
async fn serve_private_http<I>(
    io: I,
    target: RedirectTarget,
    label: &'static str,
    creds: Option<SharedLoginCreds>,
) -> Result<()>
where
    I: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let client = http_client();
    let result = http1::Builder::new()
        .serve_connection(
            TokioIo::new(io),
            service_fn(move |req| {
                let client = client.clone();
                let target = target.clone();
                let creds = creds.clone();
                async move {
                    let host = req
                        .headers()
                        .get(http::header::HOST)
                        .and_then(|value| value.to_str().ok())
                        .map(str::to_string)
                        .or_else(|| {
                            req.uri()
                                .authority()
                                .map(|authority| authority.host().to_string())
                        })
                        .unwrap_or_else(|| DNS_REDIRECT_HOSTS[0].to_string());
                    let method = req.method().to_string();
                    let path_and_query = req
                        .uri()
                        .path_and_query()
                        .map(|path| path.as_str())
                        .unwrap_or("/")
                        .to_string();
                    log::info!("{label} REQUEST {method} {host}{path_and_query}");

                    let response = match forward(
                        req,
                        &client,
                        &target.ip,
                        target.port,
                        Some(&host),
                        "http",
                        &creds,
                    )
                    .await
                    {
                        Ok(response) => response,
                        Err(err) => {
                            log::warn!("upstream error for {host}: {err:#}");
                            empty_response(StatusCode::BAD_GATEWAY, "private server unavailable")
                        }
                    };
                    Ok::<Response<BoxedBody>, BodyError>(response)
                }
            }),
        )
        .with_upgrades()
        .await;
    result.with_context(|| format!("{label} HTTP connection failed"))
}

fn is_inutan(host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    host.ends_with(".inutan.com")
}

fn is_cdn(host: &str) -> bool {
    host.eq_ignore_ascii_case("cdn-of.inutan.com")
}

fn empty_response(status: StatusCode, message: &str) -> Response<BoxedBody> {
    let body = Full::new(Bytes::from(message.to_string()))
        .map_err(|never: std::convert::Infallible| match never {})
        .boxed();
    Response::builder().status(status).body(body).unwrap()
}

async fn route(
    req: Request<Incoming>,
    client: Client<hyper_util::client::legacy::connect::HttpConnector, BoxedBody>,
    ca: Arc<LocalCa>,
    target: RedirectTarget,
    origin_host: Option<String>,
    creds: &Option<SharedLoginCreds>,
) -> Result<Response<BoxedBody>> {
    if req.method() == hyper::Method::CONNECT {
        return handle_connect(req, ca, target, creds.clone()).await;
    }

    let authority = req.uri().authority().cloned();
    let host = origin_host.or_else(|| authority.as_ref().map(|a| a.host().to_string()));

    let Some(host) = host else {
        return Ok(empty_response(
            StatusCode::BAD_REQUEST,
            "missing Host / origin host",
        ));
    };

    let method = req.method().to_string();
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    log::info!("PROXY REQUEST {method} http://{host}{path_and_query}");

    if is_inutan(&host) && !is_cdn(&host) {
        return forward(req, &client, &target.ip, target.port, Some(&host), "http", creds).await;
    }

    if let Some(auth) = authority {
        let port = auth.port_u16().unwrap_or(80);
        return forward(req, &client, auth.host(), port, Some(&host), "http", creds).await;
    }

    Ok(empty_response(
        StatusCode::BAD_GATEWAY,
        "cannot route origin-form request",
    ))
}

async fn handle_connect(
    mut req: Request<Incoming>,
    ca: Arc<LocalCa>,
    target: RedirectTarget,
    creds: Option<SharedLoginCreds>,
) -> Result<Response<BoxedBody>> {
    let Some(authority) = req.uri().authority().cloned() else {
        return Ok(empty_response(
            StatusCode::BAD_REQUEST,
            "missing CONNECT authority",
        ));
    };

    let host = authority.host().to_string();
    let port = authority.port_u16().unwrap_or(443);
    let intercept = is_inutan(&host) && !is_cdn(&host);
    log::info!("CONNECT {host}:{port} intercept={intercept}");

    tokio::spawn(async move {
        let upgraded = match hyper::upgrade::on(&mut req).await {
            Ok(upgraded) => upgraded,
            Err(err) => {
                log::warn!("CONNECT upgrade failed for {host}: {err}");
                return;
            }
        };

        let result = if intercept {
            mitm(upgraded, host.clone(), ca, target, creds.clone()).await
        } else {
            tunnel(upgraded, host.clone(), port).await
        };

        if let Err(err) = result {
            log::warn!("tunnel/mitm for {host} ended with error: {err:#}");
        }
    });

    let body = Empty::<Bytes>::new()
        .map_err(|never: std::convert::Infallible| match never {})
        .boxed();
    Ok(Response::builder().status(200).body(body).unwrap())
}

async fn tunnel(upgraded: hyper::upgrade::Upgraded, host: String, port: u16) -> Result<()> {
    let mut upstream = TcpStream::connect((host.as_str(), port))
        .await
        .with_context(|| format!("failed to connect tunnel target {host}:{port}"))?;

    // TokioIo<Upgraded> implements Tokio's AsyncRead/Write; the raw TcpStream does too.
    let mut client_io = TokioIo::new(upgraded);
    tokio::io::copy_bidirectional(&mut client_io, &mut upstream).await?;
    Ok(())
}

async fn mitm(
    upgraded: hyper::upgrade::Upgraded,
    host: String,
    ca: Arc<LocalCa>,
    target: RedirectTarget,
    creds: Option<SharedLoginCreds>,
) -> Result<()> {
    let host_for_task = host.clone();
    let ca_for_task = ca.clone();
    let (leaf_der, key_der) =
        tokio::task::spawn_blocking(move || ca_for_task.issue_leaf(&host_for_task))
            .await
            .context("leaf certificate task failed")??;

    let key = PrivatePkcs8KeyDer::from(key_der).into();
    let chain = cert_chain(&ca, leaf_der);

    let server_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(chain, key)
        .context("failed to build rustls server config")?;
    let acceptor = TlsAcceptor::from(Arc::new(server_config));
    let tls_stream = acceptor
        .accept(TokioIo::new(upgraded))
        .await
        .context("TLS handshake with game client failed")?;

    serve_private_http(tls_stream, target, "MITM", creds).await
}

async fn forward(
    req: Request<Incoming>,
    client: &Client<hyper_util::client::legacy::connect::HttpConnector, BoxedBody>,
    host: &str,
    port: u16,
    host_header: Option<&str>,
    scheme: &str,
    creds: &Option<SharedLoginCreds>,
) -> Result<Response<BoxedBody>> {
    let path_and_query = req
        .uri()
        .path_and_query()
        .map(|p| p.as_str())
        .unwrap_or("/")
        .to_string();
    let is_get = req.method() == hyper::Method::GET;
    let path = req.uri().path().to_string();
    let uri: Uri = format!("{scheme}://{host}:{port}{path_and_query}")
        .parse()
        .with_context(|| format!("failed to build upstream URI for {host}:{port}"))?;

    let (mut parts, body) = req.into_parts();
    parts.uri = uri;
    if let Some(value) = host_header {
        parts.headers.insert(
            HOST,
            http::HeaderValue::from_str(value)
                .unwrap_or_else(|_| http::HeaderValue::from_static("localhost")),
        );
    }
    parts.headers.remove("proxy-authorization");
    parts.headers.remove("proxy-connection");
    // The WebView asks for gzip/br, but a compressed oauth page cannot
    // be rewritten. Ask the server for plain HTML on the two login pages
    // only, so the pre-fill injection below always sees uncompressed markup.
    if path == "/open/oauth" || path == "/openapi/oauth" {
        parts.headers.remove("accept-encoding");
    }

    let upstream = Request::from_parts(parts, body.map_err(BodyError::from).boxed());
    let response = client
        .request(upstream)
        .await
        .context("upstream request failed")?;
    log::debug!(
        "UPSTREAM {scheme}://{host}:{port}{path_and_query} -> {}",
        response.status()
    );
    let response = response.map(|body| body.map_err(BodyError::from).boxed());
    // The rewrite check must see the host the client originally asked
    // for (e.g. sdkapi-of-global.inutan.com), not the upstream target
    // this request was forwarded to (e.g. 173.212.202.60).
    let original_host = host_header.unwrap_or(host);
    rewrite_oauth_page(response, original_host, &path, is_get, creds).await
}


/// Pre-fill the login form when the game loads the OAuth page. Only the
/// small HTML page is rewritten; every other response passes through
/// untouched, and the login itself still happens in the WebView exactly as
/// before (POST /api/login, then the successUrl redirect).
///
/// The `host` argument is the original host the client asked for, not
/// the upstream target IP the request was forwarded to.
async fn rewrite_oauth_page(
    response: Response<BoxedBody>,
    host: &str,
    path: &str,
    is_get: bool,
    creds: &Option<SharedLoginCreds>,
) -> Result<Response<BoxedBody>> {
    // Only the two login pages are ever rewritten; everything else passes
    // through silently so the terminal log stays quiet.
    let is_oauth_path = is_get && (path == "/open/oauth" || path == "/openapi/oauth");
    if !is_oauth_path {
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    }
    if !is_inutan(host) {
        log::info!("oauth inject skipped for {host}{path}: host is not an inutan host");
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    }
    // Snapshot the live credentials. The read lock is released before any
    // await below, so an edit in the launcher UI never blocks the proxy.
    let creds: Option<LoginCreds> = creds
        .as_ref()
        .and_then(|shared| shared.read().ok().map(|guard| guard.clone()));
    let Some(creds) = creds.as_ref() else {
        log::info!("oauth inject skipped for {host}{path}: no credentials in the launcher login card");
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    };
    if response.status() != StatusCode::OK {
        log::info!("oauth inject skipped for {host}{path}: upstream status {}", response.status());
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    }
    let is_html = response
        .headers()
        .get(CONTENT_TYPE)
        .and_then(|value| value.to_str().ok())
        .map(|value| value.starts_with("text/html"))
        .unwrap_or(false);
    if !is_html {
        log::info!("oauth inject skipped for {host}{path}: content-type is not text/html");
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    }
    if response.headers().contains_key(CONTENT_ENCODING) {
        log::info!(
            "oauth inject skipped for {host}{path}: response is compressed ({:?})",
            response.headers().get(CONTENT_ENCODING)
        );
        return Ok(response.map(|body| body.map_err(BodyError::from).boxed()));
    }
    let (parts, body) = response.into_parts();
    let bytes = match body.collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => {
            log::warn!("could not read oauth page body for injection: {err:#}");
            return Ok(empty_response(
                StatusCode::BAD_GATEWAY,
                "oauth page unavailable",
            ));
        }
    };
    let text = match String::from_utf8(bytes.to_vec()) {
        Ok(text) => text,
        Err(_) => {
            log::info!("oauth inject skipped for {host}{path}: body is not valid UTF-8");
            return Ok(rebuild_response(parts, bytes));
        }
    };
    let Some(injected) = inject_login_script(&text, creds) else {
        log::info!("oauth inject skipped for {host}{path}: no </head> marker found");
        return Ok(rebuild_response(parts, bytes));
    };
    log::info!("injected saved login into oauth page for {host}{path}");
    Ok(rebuild_response(parts, Bytes::from(injected)))
}

/// Rebuild a response from buffered bytes, fixing the length headers so a
/// rewritten body is still framed correctly.
fn rebuild_response(mut parts: http::response::Parts, bytes: Bytes) -> Response<BoxedBody> {
    parts.headers.remove(TRANSFER_ENCODING);
    parts.headers.insert(
        CONTENT_LENGTH,
        http::HeaderValue::from_str(&bytes.len().to_string())
            .unwrap_or_else(|_| http::HeaderValue::from_static("0")),
    );
    let body = Full::new(bytes)
        .map_err(|never: std::convert::Infallible| match never {})
        .boxed();
    Response::from_parts(parts, body)
}

/// Build the pre-fill script and insert it before `</head>` so it runs
/// while the page is still parsing, ahead of the page's own
/// `DOMContentLoaded` restore.
///
/// The script reuses the page's own restore logic: it writes the username
/// (and the password, only when the launcher was told to remember it) to
/// `localStorage`, then fills both inputs and dispatches `input`/`change`
/// events so the page's validation sees the values. The "remember" checkbox
/// is forced to the launcher's choice after the page's own handler runs, so
/// a memory-only password is never persisted by the page. The fill runs on
/// `DOMContentLoaded`, again 150 ms later, and once more on `load`, so the
/// launcher values are the last write even if the page's own restore runs
/// after the first fill.
fn inject_login_script(html: &str, creds: &LoginCreds) -> Option<String> {
    let user = safe_json_string(&creds.username)?;
    let pass = safe_json_string(&creds.password)?;
    let remember = if creds.remember { "true" } else { "false" };
    let script = [
        "<script>(function(){try{var u=",
        &user,
        ",p=",
        &pass,
        ",remember=",
        remember,
        ";try{localStorage.setItem('localUserName',u);if(remember){localStorage.setItem('localUserPassword',p);}else{localStorage.removeItem('localUserPassword');}}catch(e){}",
        "var fill=function(){",
        "var ue=document.getElementById('username'),pe=document.getElementById('password');",
        "if(ue){ue.value=u;ue.dispatchEvent(new Event('input',{bubbles:true}));ue.dispatchEvent(new Event('change',{bubbles:true}));}",
        "if(pe){pe.value=p;pe.dispatchEvent(new Event('input',{bubbles:true}));pe.dispatchEvent(new Event('change',{bubbles:true}));}",
        "setTimeout(function(){var rb=document.getElementById('remember');if(rb){rb.checked=remember;}},0);",
        "};",
        "var run=function(){fill();setTimeout(fill,150);};",
        "if(document.readyState==='loading'){document.addEventListener('DOMContentLoaded',run);}else{run();}",
        "window.addEventListener('load',fill);",
        "}catch(e){}})();</script>",
    ]
    .concat();
    let marker = "</head>";
    let idx = html.find(marker)?;
    let mut out = String::with_capacity(html.len() + script.len());
    out.push_str(&html[..idx]);
    out.push_str(&script);
    out.push_str(&html[idx..]);
    Some(out)
}

/// JSON-encode a credential for embedding in a `<script>` block. The `<`,
/// `>` and `&` escapes keep a value from ever breaking out of the script
/// element, even if it contains `</script>`.
fn safe_json_string(value: &str) -> Option<String> {
    let json = serde_json::to_string(value).ok()?;
    Some(
        json.replace('<', "\\u003c")
            .replace('>', "\\u003e")
            .replace('&', "\\u0026"),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hosts_snippet_redirects_sdk_hosts_only() {
        let snippet = hosts_snippet();
        for host in DNS_REDIRECT_HOSTS {
            assert!(snippet.contains(&format!("127.0.0.1 {host}")));
            assert!(is_inutan(host));
            assert!(!is_cdn(host));
        }
        assert!(!snippet.contains("cdn-of.inutan.com"));
        assert!(snippet.starts_with("# BEGIN ofps-launcher"));
    }

    #[test]
    fn sdk_cert_hosts_cover_every_redirect() {
        for host in DNS_REDIRECT_HOSTS {
            assert!(
                SDK_CERT_HOSTS.contains(host) || SDK_CERT_HOSTS.contains(&"*.inutan.com"),
                "{host} is not covered by the direct TLS certificate"
            );
        }
    }

    #[test]
    fn tls_chain_contains_leaf_and_ca() {
        let dir = std::env::temp_dir().join(format!("ofps-chain-test-{}", std::process::id()));
        let ca = LocalCa::load_or_create(&dir).unwrap();
        let (leaf, _) = ca
            .issue_leaf_for_hosts(&["sdkapi-of-global.inutan.com"])
            .unwrap();
        let chain = cert_chain(&ca, leaf);
        assert_eq!(chain.len(), 2);
        assert_eq!(chain[1].as_ref(), ca.cert_der().as_slice());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[tokio::test]
    async fn direct_http_forwards_to_private_server_with_original_host() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        // Stand-in for the Python server: echo the Host header and path back.
        let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_port = upstream.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (stream, _) = upstream.accept().await.unwrap();
            http1::Builder::new()
                .serve_connection(
                    TokioIo::new(stream),
                    service_fn(|req: Request<Incoming>| async move {
                        let host = req
                            .headers()
                            .get(HOST)
                            .and_then(|value| value.to_str().ok())
                            .unwrap_or("missing")
                            .to_string();
                        let path = req.uri().path().to_string();
                        let body = Full::new(Bytes::from(format!("{host} {path}")))
                            .map_err(|never: std::convert::Infallible| match never {})
                            .boxed();
                        Ok::<Response<BoxedBody>, BodyError>(
                            Response::builder().status(200).body(body).unwrap(),
                        )
                    }),
                )
                .await
                .unwrap();
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let target = RedirectTarget {
            ip: "127.0.0.1".to_string(),
            port: upstream_port,
        };
        tokio::spawn(async move {
            let (stream, _) = listener.accept().await.unwrap();
            serve_private_http(stream, target, "DIRECT TEST", None).await.unwrap();
        });

        let mut client = TcpStream::connect(addr).await.unwrap();
        client
            .write_all(
                b"GET /ping HTTP/1.1\r\nHost: sdkapi-of-global.inutan.com\r\nConnection: close\r\n\r\n",
            )
            .await
            .unwrap();
        let mut response = Vec::new();
        client.read_to_end(&mut response).await.unwrap();
        let response = String::from_utf8_lossy(&response);
        assert!(response.contains("200 OK"), "{response}");
        assert!(response.contains("sdkapi-of-global.inutan.com /ping"), "{response}");
    }
}
