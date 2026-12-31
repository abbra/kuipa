//! HTTP routes (§11).  The daemon sits behind httpd, which proxies
//! `/ipa/ku/` to a Unix socket.
//!
//! Refusals are empty `403` responses; peer persistence failures return `503`.
//! The reason goes to the log only. Requests over the rate limits are answered `429` before any work is done
//! (§5.1).  A request whose host name or principal is not even shaped like
//! one is refused before that: nothing of it reaches the limiter's tables,
//! the LDAP directory or the log.

use std::sync::Arc;

use axum::Router;
use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, Path, RawQuery, State};
use axum::http::{HeaderMap, StatusCode, header};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use kuipa_enroll::EnrollServer;
use kuipa_enroll::delegation::{HeadPin, MAX_WANTED};
use kuipa_enroll::escrow::EscrowRequest;
use kuipa_enroll::join::{AuthType, Operation, Request};
use kuipa_enroll::server::{Ledger, SharedDirectory};
use kuipa_enroll::trust::TrustRequest;
use serde_json::json;
use tang_pqc::{Thumbprint, b64};

use crate::limit::{self, Limiter};
use crate::peers::Peers;
use crate::tang::Tang;

/// Largest accepted request body.  Large enough for a sealed CA or KRA
/// subsystem PKCS#12 or a wrapped ML-DSA key (§18): an ML-DSA-87 key and
/// certificate, base64-encoded, stay well under a megabyte.
const BODY_LIMIT: usize = 1024 * 1024;

/// Most leaves in one page of `GET tlog/{id}/leaves`.
const MAX_LOG_PAGE: usize = 4096;

/// Longest host name or principal accepted in a request.  Well-formed
/// names are far shorter; longer ones serve only to bloat logs and the
/// limiter's keys.
const MAX_NAME: usize = 256;

/// Shared state.
pub struct App {
    /// The protocol server.
    pub server: Arc<EnrollServer>,
    /// The directory.
    pub directory: SharedDirectory,
    /// The anchor exchange, if this server takes part in one.
    pub peers: Option<Arc<Peers>>,
    /// Rate limits.
    pub limiter: Limiter,
    /// The post-quantum Tang server, if this server has Tang keys (§11.5).
    pub tang: Option<Arc<Tang>>,
    /// The `keys` operation's handlers and audit, if enabled (§18.5).
    pub keys: Option<Arc<crate::keys::KeysBackend>>,
    /// This server's transparency log, if it keeps one (`DESIGN-tlog.md`).
    pub ledger: Option<Arc<crate::ledger::FileLedger>>,
    // A standalone operation may read, authorize, then replace a complete
    // seal. Keep that sequence together, even if the HTTP caller disconnects.
    local_transaction: Option<std::sync::Mutex<()>>,
    local: bool,
}

impl App {
    /// The protocol server over `directory`, with default rate limits and
    /// no peers, Tang, keys or ledger.
    #[must_use]
    pub fn new(server: Arc<EnrollServer>, directory: SharedDirectory) -> Self {
        Self {
            server,
            directory,
            peers: None,
            limiter: Limiter::default(),
            tang: None,
            keys: None,
            ledger: None,
            local_transaction: None,
            local: false,
        }
    }

    /// Take part in the anchor exchange through `peers`.
    #[must_use]
    pub fn with_peers(mut self, peers: Arc<Peers>) -> Self {
        self.peers = Some(peers);
        self
    }

    /// Apply `limiter` to requests.
    #[must_use]
    pub fn with_limiter(mut self, limiter: Limiter) -> Self {
        self.limiter = limiter;
        self
    }

    /// Serve post-quantum Tang, if `tang` has keys.
    #[must_use]
    pub fn with_tang(mut self, tang: Option<Arc<Tang>>) -> Self {
        self.tang = tang;
        self
    }

    /// Serve the `keys` operation, if `keys` is enabled.
    #[must_use]
    pub fn with_keys(mut self, keys: Option<Arc<crate::keys::KeysBackend>>) -> Self {
        self.keys = keys;
        self
    }

    /// Keep and serve the transparency log `ledger`.
    #[must_use]
    pub fn with_ledger(mut self, ledger: Arc<crate::ledger::FileLedger>) -> Self {
        self.ledger = Some(ledger);
        self
    }
}

/// Admit a request for `host`, or the status (`429`) to answer.
fn admit(app: &App, what: &str, host: &str, headers: &HeaderMap) -> Result<(), StatusCode> {
    admit_for(app, what, Some(host), headers)
}

/// Whether `name` is shaped like a host name or Kerberos principal:
/// not empty, not absurdly long, no control characters or whitespace.
/// Only the shape: whether the name is real is the directory's question,
/// asked after authentication.
fn plausible_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_NAME
        && !name.chars().any(|c| c.is_control() || c.is_whitespace())
}

/// As [`admit`]; with no `host`, only the source's bucket is used: for
/// operations that are only ever Kerberos-authenticated (registration,
/// seal operations), where there is nothing to guess, and whose many
/// users on one host must not share that host's allowance.
fn admit_for(
    app: &App,
    what: &str,
    host: Option<&str>,
    headers: &HeaderMap,
) -> Result<(), StatusCode> {
    if host.is_some_and(|h| !plausible_name(h)) {
        return Err(StatusCode::FORBIDDEN);
    }
    // The local router charges every request once, before body extraction.
    if app.local {
        return Ok(());
    }
    let source = limit::forwarded_source(headers);
    match host {
        Some(host) => app.limiter.check(host, source.as_deref()),
        None => app.limiter.check_source(source.as_deref()),
    }
    .map_err(|limited| {
        tracing::warn!(
            "{what}: rate limited ({limited:?}, source {})",
            source.as_deref().unwrap_or("unknown")
        );
        StatusCode::TOO_MANY_REQUESTS
    })
}

/// The router.
pub fn router(app: Arc<App>) -> Router {
    routes(app, false)
}

/// Kernel credentials of a directly connected UNIX client.
#[derive(Clone, Copy)]
pub struct PeerUid(Option<u32>);

impl
    axum::extract::connect_info::Connected<
        axum::serve::IncomingStream<'_, tokio::net::UnixListener>,
    > for PeerUid
{
    fn connect_info(stream: axum::serve::IncomingStream<'_, tokio::net::UnixListener>) -> Self {
        Self(stream.io().peer_cred().ok().map(|cred| cred.uid()))
    }
}

/// Direct clients cannot assert their source via proxy headers.
pub fn local_router(mut app: App) -> Router {
    app.local_transaction = Some(std::sync::Mutex::new(()));
    app.local = true;
    let app = Arc::new(app);
    routes(app.clone(), true).layer(axum::middleware::from_fn_with_state(
        app,
        |State(app): State<Arc<App>>,
         axum::extract::ConnectInfo(PeerUid(uid)): axum::extract::ConnectInfo<PeerUid>,
         req: axum::extract::Request,
         next: axum::middleware::Next| async move {
            let Some(uid) = uid else {
                return StatusCode::FORBIDDEN.into_response();
            };
            if app.limiter.check_source(Some(&uid.to_string())).is_err() {
                return StatusCode::TOO_MANY_REQUESTS.into_response();
            }
            LOCAL_UID.scope(uid, next.run(req)).await
        },
    ))
}

tokio::task_local! { static LOCAL_UID: u32; }

/// Carry kernel credentials into the blocking pool, never via an HTTP header.
fn blocking<T: Send + 'static>(
    work: impl FnOnce() -> T + Send + 'static,
) -> tokio::task::JoinHandle<T> {
    let peer = LOCAL_UID.try_with(|uid| *uid).ok();
    tokio::task::spawn_blocking(move || match peer {
        Some(uid) => crate::local::with_peer(uid, work),
        None => work(),
    })
}

fn routes(app: Arc<App>, local: bool) -> Router {
    let mut router = Router::new()
        .route("/ipa/ku/adv", get(advertisement))
        .route("/ipa/ku/rec/{kid}", post(recover))
        .route("/ipa/ku/anchor-log", get(anchor_log))
        .route("/ipa/ku/claim-log/{anchor}", get(claim_log))
        .route("/ipa/ku/tlog/{id}/head", get(log_head))
        .route("/ipa/ku/tlog/{id}/cosign", post(log_cosign))
        .route("/ipa/ku/tlog/{id}/leaves", get(log_leaves))
        .route("/ipa/ku/tlog/{id}/proof", get(log_proof))
        .route("/ipa/ku/tlog/{id}/consistency", get(log_consistency))
        .route("/ipa/ku/tang/adv", get(tang_advertisement))
        .route("/ipa/ku/tang/adv/{thp}", get(tang_advertisement_for))
        .route("/ipa/ku/tang/key/{kid}", get(tang_exchange_key))
        .route("/ipa/ku/tang/rec/{kid}", post(tang_recover));
    if !local {
        router = router
            .route("/ipa/ku/peer/sync", post(peer_sync))
            .route("/ipa/ku/peer/spend", post(peer_spend))
            .route("/ipa/ku/trust/{kid}", post(establish_trust));
    }
    // Only a host-keyed OTP is limited per host (inside `exchange`);
    // Kerberos-only operations use the source's bucket alone.
    for op in Operation::ALL {
        if local && !matches!(op, Operation::Register | Operation::Seal | Operation::Tlog) {
            continue;
        }
        router = router.route(
            &format!("/ipa/ku/{}/{{id}}", op.path()),
            post(
                move |State(app): State<Arc<App>>,
                      Path(kid): Path<String>,
                      headers: HeaderMap,
                      body: Bytes| async move {
                    exchange(app, op, kid, &headers, body).await
                },
            ),
        );
    }
    router
        .layer(DefaultBodyLimit::max(BODY_LIMIT))
        .with_state(app)
}

fn refused(what: &str, reason: &dyn std::fmt::Display) -> Response {
    tracing::warn!("{what}: {reason}");
    StatusCode::FORBIDDEN.into_response()
}

fn binary(body: Vec<u8>, content_type: &'static str) -> Response {
    ([(header::CONTENT_TYPE, content_type)], body).into_response()
}

/// A `200` with `value` as JSON; a serialization failure is logged as `what`.
fn json<T: serde::Serialize>(what: &str, value: &T) -> Response {
    match serde_json::to_vec(value) {
        Ok(body) => binary(body, "application/json"),
        Err(e) => {
            tracing::warn!("{what}: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// The anchors a client asks for: `?anchor=<thumbprint>`, repeated, in
/// order of preference; unparsable ones are ignored.
fn wanted_anchors(query: Option<&str>) -> Vec<Thumbprint> {
    query
        .unwrap_or_default()
        .split('&')
        .filter_map(|p| p.strip_prefix("anchor=")?.parse().ok())
        .take(MAX_WANTED)
        .collect()
}

/// The vouch heads a client pins (§4.9): `?head=<thumbprint>.<size>.
/// <root>`, repeated; unparsable ones are ignored.  The root is a
/// base64url tree hash, the size a decimal leaf count; a size of zero
/// names no head and is ignored.
fn wanted_heads(query: Option<&str>) -> Vec<HeadPin> {
    query
        .unwrap_or_default()
        .split('&')
        .filter_map(|p| p.strip_prefix("head=")?.parse::<HeadPin>().ok())
        // A zero-size log has no head: no proof backs it (§4.9).
        .filter(|h| h.size > 0)
        .take(MAX_WANTED)
        .collect()
}

async fn advertisement(
    State(app): State<Arc<App>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = admit_for(&app, "advertisement", None, &headers) {
        return status.into_response();
    }
    match app.server.advertisement_with_heads(
        &wanted_anchors(query.as_deref()),
        &wanted_heads(query.as_deref()),
    ) {
        Ok(adv) => {
            // The advertisement stays the same until it is re-signed or the
            // exchange publishes, so a client that kept it is told so in
            // a few bytes (`If-None-Match`).  Its tag is a hash of the
            // bytes; what it kept still gets verified like fresh bytes.
            let json = adv.to_json();
            let Ok(digest) = tang_pqc::primitives::sha256(&[json.as_bytes()]) else {
                return StatusCode::SERVICE_UNAVAILABLE.into_response();
            };
            let tag = format!("\"{}\"", b64::encode(&digest));
            let unchanged = headers
                .get(header::IF_NONE_MATCH)
                .and_then(|v| v.to_str().ok())
                .is_some_and(|v| v.split(',').any(|t| t.trim() == tag));
            if unchanged {
                return (StatusCode::NOT_MODIFIED, [(header::ETAG, tag)]).into_response();
            }
            (
                [
                    (header::CONTENT_TYPE, "application/jose+json".to_owned()),
                    (header::ETAG, tag),
                ],
                json,
            )
                .into_response()
        }
        Err(e) => {
            tracing::warn!("advertisement: {e}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// A fetched piece of the anchor epoch log (§4.8): `?from=<seq>`, the
/// entries after that sequence number, oldest first.  Public, like the
/// advertisement.
async fn anchor_log(
    State(app): State<Arc<App>>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = admit_for(&app, "anchor log", None, &headers) {
        return status.into_response();
    }
    let [from] = numbers(query.as_deref(), ["from"]).unwrap_or([0]);
    let heads: Vec<_> = app
        .server
        .heads()
        .into_iter()
        .map(|h| h.to_json())
        .collect();
    json(
        "anchor log",
        &json!({ "entries": app.server.epoch_log(from), "heads": heads }),
    )
}

/// One anchor's claim log (§4.9): `?from=<index>`, the leaves after that
/// index, oldest first, with the head they lead to.  Public, like the
/// anchor log: leaves are content-addressed claims, verifiable against
/// any head that follows them.
async fn claim_log(
    State(app): State<Arc<App>>,
    Path(anchor): Path<String>,
    RawQuery(query): RawQuery,
    headers: HeaderMap,
) -> Response {
    if let Err(status) = admit_for(&app, "claim log", None, &headers) {
        return status.into_response();
    }
    let [from] = numbers(query.as_deref(), ["from"]).unwrap_or([0]);
    let Ok(anchor) = anchor.parse() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some(page) = app.server.claim_log(&anchor, from) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    json("claim log", &page)
}

/// The `u64` query parameters `names`, in order; `None` if one is missing
/// or not a number.
fn numbers<const N: usize>(query: Option<&str>, names: [&str; N]) -> Option<[u64; N]> {
    let query = query.unwrap_or_default();
    let mut out = [0; N];
    for (slot, name) in out.iter_mut().zip(names) {
        *slot = query
            .split('&')
            .find_map(|p| p.strip_prefix(name)?.strip_prefix('='))?
            .parse()
            .ok()?;
    }
    Some(out)
}

/// This server's log, if `id` names it.
fn ledger_for<'a>(app: &'a App, id: &str) -> Option<&'a crate::ledger::FileLedger> {
    let ledger = app.ledger.as_deref()?;
    (id.parse::<kuipa_enroll::tlog::LogId>().ok()? == ledger.id()).then_some(ledger)
}

fn hashes_json(what: &str, hashes: &[kuipa_enroll::merkle::Hash]) -> Response {
    let hashes: Vec<String> = hashes.iter().map(|h| b64::encode(h)).collect();
    json(&format!("log {what}"), &json!({ what: hashes }))
}

/// The log's current signed head (`IPLS`, DESIGN-tlog.md §3).  Public:
/// heads and leaves are what monitors and witnesses check.
async fn log_head(State(app): State<Arc<App>>, Path(id): Path<String>) -> Response {
    let Some(ledger) = ledger_for(&app, &id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let now = tang_pqc::now();
    match ledger.signed_head(&app.server.keys().signing, now) {
        Ok(Some(head)) => binary(head.to_bytes(), "application/octet-stream"),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!("log head: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// A witness's cosignature on the head being served (`IPLS` with its
/// cosignature, DESIGN-tlog.md §4): JSON `{cosignatures}` (the trusted
/// ones the served head now carries) when one was added, `409` for a head no longer served (fetch it again), `403` for
/// no trusted cosignature.  Rate limited by source like seal operations.
async fn log_cosign(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    if let Err(status) = admit_for(&app, "tlog cosign", None, &headers) {
        return status.into_response();
    }
    let Some(ledger) = ledger_for(&app, &id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Ok(submitted) = kuipa_enroll::tlog::SignedHead::from_bytes(&body) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    let policy = match tang_pqc::Policy::from_system() {
        Ok(p) => p,
        Err(e) => return refused("tlog cosign", &e),
    };
    match ledger.cosign(&submitted, &policy) {
        crate::ledger::Cosigned::Accepted(n) => {
            tracing::info!(
                "tlog cosign: head of {} leaves now has {n} trusted cosignatures",
                submitted.head.size
            );
            json("tlog cosign", &json!({ "cosignatures": n }))
        }
        crate::ledger::Cosigned::Stale => StatusCode::CONFLICT.into_response(),
        crate::ledger::Cosigned::Untrusted => {
            refused("tlog cosign", &"no cosignature by a trusted witness")
        }
    }
}

/// `?from=<index>`: up to [`MAX_LOG_PAGE`] leaves (`IPLF`, base64url),
/// oldest first.  Leaves name no subject, only its index.
async fn log_leaves(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(ledger) = ledger_for(&app, &id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let [from] = numbers(query.as_deref(), ["from"]).unwrap_or([0]);
    let leaves: Vec<String> = ledger
        .leaves(from, MAX_LOG_PAGE)
        .iter()
        .map(|l| b64::encode(&l.to_bytes()))
        .collect();
    json("log leaves", &json!({ "from": from, "leaves": leaves }))
}

/// `?index=<i>&size=<n>`: the inclusion path of leaf `i` in the tree of
/// `n` leaves — the size of a head the client holds.
async fn log_proof(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(ledger) = ledger_for(&app, &id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some([index, size]) = numbers(query.as_deref(), ["index", "size"]) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match ledger.inclusion(index, size) {
        Ok(path) => hashes_json("path", &path),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// `?from=<m>&size=<n>`: the proof that the tree of `m` leaves is a
/// prefix of the tree of `n`.
async fn log_consistency(
    State(app): State<Arc<App>>,
    Path(id): Path<String>,
    RawQuery(query): RawQuery,
) -> Response {
    let Some(ledger) = ledger_for(&app, &id) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let Some([from, size]) = numbers(query.as_deref(), ["from", "size"]) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    match ledger.consistency(from, size) {
        Ok(proof) => hashes_json("proof", &proof),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

fn jose(adv: &tang_pqc::SignedAdvertisement) -> Response {
    (
        [(header::CONTENT_TYPE, "application/jose+json")],
        adv.to_json(),
    )
        .into_response()
}

async fn tang_advertisement(State(app): State<Arc<App>>) -> Response {
    let Some(tang) = &app.tang else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tang.advertisement() {
        Ok(adv) => jose(&adv),
        Err(e) => {
            tracing::warn!("tang advertisement: {e}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

async fn tang_advertisement_for(State(app): State<Arc<App>>, Path(thp): Path<String>) -> Response {
    let (Some(tang), Ok(thp)) = (&app.tang, thp.parse::<Thumbprint>()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tang.advertisement_for(&thp) {
        Ok(Some(adv)) => jose(&adv),
        Ok(None) => StatusCode::NOT_FOUND.into_response(),
        Err(e) => {
            tracing::warn!("tang advertisement for {thp}: {e}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
    }
}

/// The public exchange key `kid`, advertised or retired, as a JWK; `404`
/// for a key this server does not have.
async fn tang_exchange_key(State(app): State<Arc<App>>, Path(kid): Path<String>) -> Response {
    let (Some(tang), Ok(kid)) = (&app.tang, kid.parse::<Thumbprint>()) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match tang.exchange_key(&kid) {
        Ok(key) => (
            [(header::CONTENT_TYPE, "application/jwk+json")],
            key.to_jwk_json(),
        )
            .into_response(),
        Err(_) => StatusCode::NOT_FOUND.into_response(),
    }
}

/// Tang's answers: `404` for a key this server does not have, `400` for a
/// request that does not parse, match or open under it, `429` when rate
/// limited.
async fn tang_recover(
    State(app): State<Arc<App>>,
    Path(kid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let Some(tang) = app.tang.clone() else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if let Err(status) = admit_for(&app, "tang recovery", None, &headers) {
        return status.into_response();
    }
    let request = match tang_pqc::RecoveryRequest::from_bytes(&body) {
        Ok(r) if r.kid().to_string() == kid => r,
        _ => return StatusCode::BAD_REQUEST.into_response(),
    };
    let result = tokio::task::spawn_blocking(move || tang.recover(&request)).await;
    match result {
        Ok(Ok(response)) => binary(response.to_bytes(), "application/vnd.tang-pqc.rec-rsp"),
        Ok(Err(tang_pqc::Error::UnknownKey(_))) => StatusCode::NOT_FOUND.into_response(),
        Ok(Err(e)) => {
            tracing::warn!("tang recovery: {e}");
            StatusCode::BAD_REQUEST.into_response()
        }
        Err(e) => {
            tracing::warn!("tang recovery: {e}");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        }
    }
}

/// Decode, check the path `kid`, and run the (blocking) handler.
async fn exchange(
    app: Arc<App>,
    op: Operation,
    kid: String,
    headers: &HeaderMap,
    body: Bytes,
) -> Response {
    let request = match Request::from_bytes(op, &body) {
        Ok(r) if r.kid().to_string() == kid => r,
        Ok(_) => return refused("request", &"kid does not match the path"),
        Err(e) => return refused("request", &e),
    };
    // Every operation, host-keyed or not: the name is logged below.
    if !plausible_name(request.fqdn()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let what = format!("{op:?} {}", request.fqdn());
    // Only a guessable credential (an OTP) is limited per host, and only
    // failures use that allowance: charging unauthenticated requests would
    // let anyone lock a named host out of rekey or unseal.
    let guessable = request.auth_type() == AuthType::Otp;
    if let Err(status) = admit_for(&app, &what, None, headers) {
        return status.into_response();
    }
    let fqdn = request.fqdn().to_owned();
    let gate = if guessable {
        let Ok(g) = app.limiter.gate_host(fqdn) else {
            tracing::warn!("{what}: rate limited (host)");
            return StatusCode::TOO_MANY_REQUESTS.into_response();
        };
        Some(g)
    } else {
        None
    };
    let result = blocking({
        let app = app.clone();
        move || {
            let _guard = app.local_transaction.as_ref().map(crate::lock);
            app.server
                .handle(&request, &*app.directory)
                .map(|r| r.to_bytes())
                .map_err(|e| (e.is_unavailable(), e.to_string()))
        }
    })
    .await;
    // A voucher's home server that could not be asked is not the client's
    // fault: no charge, and a `503` that tells it to retry.
    if matches!(result, Ok(Ok(_) | Err((true, _))))
        && let Some(gate) = gate
    {
        gate.disarm();
    }
    match result {
        Ok(Ok(body)) => {
            tracing::info!("{what}: ok");
            binary(body, "application/vnd.ipa-ku.join-rsp")
        }
        Ok(Err((true, reason))) => {
            tracing::warn!("{what}: {reason}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Ok(Err((false, reason))) => refused(&what, &reason),
        Err(e) => refused(&what, &e),
    }
}

async fn recover(
    State(app): State<Arc<App>>,
    Path(kid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request = match EscrowRequest::from_bytes(&body) {
        Ok(r) if r.recovery().kid().to_string() == kid => r,
        Ok(_) => return refused("recover", &"kid does not match the path"),
        Err(e) => return refused("recover", &e),
    };
    // Shape-check before the name reaches a log line or a limiter key.
    if !plausible_name(&request.principal().to_string()) {
        return StatusCode::FORBIDDEN.into_response();
    }
    let what = format!("recover {}", request.principal());
    // Source only, before anything is decapsulated: a per-principal bucket
    // charged here would let anyone drain a named machine's allowance.  The
    // opener's own limit applies below, once it is known (§7.6.12).
    if let Err(status) = admit_for(&app, &what, None, &headers) {
        return status.into_response();
    }
    let result = blocking(move || {
        let _guard = app.local_transaction.as_ref().map(crate::lock);
        let limited = std::cell::Cell::new(false);
        let admit = |opener: &kuipa_enroll::keytab::Principal| {
            let ok = app.limiter.check(&opener.to_string(), None).is_ok();
            limited.set(!ok);
            ok
        };
        app.server
            .recover_admitted(&request, &*app.directory, &admit)
            .map(|r| r.to_bytes())
            .map_err(|e| {
                let status = if limited.get() {
                    StatusCode::TOO_MANY_REQUESTS
                } else if e.is_unavailable() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::FORBIDDEN
                };
                (status, e.to_string())
            })
    })
    .await;
    match result {
        Ok(Ok(body)) => binary(body, "application/vnd.ipa-ku.rec-rsp"),
        Ok(Err((status, reason))) => {
            tracing::warn!("{what}: {status}: {reason}");
            status.into_response()
        }
        Err(e) => refused(&what, &e),
    }
}

async fn establish_trust(
    State(app): State<Arc<App>>,
    Path(kid): Path<String>,
    headers: HeaderMap,
    body: Bytes,
) -> Response {
    let request = match TrustRequest::from_bytes(&body) {
        Ok(r) if r.kid().to_string() == kid => r,
        Ok(_) => return refused("trust", &"kid does not match the path"),
        Err(e) => return refused("trust", &e),
    };
    let what = format!("trust with {}", request.initiator());
    if let Err(status) = admit(&app, &what, request.initiator(), &headers) {
        return status.into_response();
    }
    let result = tokio::task::spawn_blocking(move || {
        app.server
            .establish_trust(&request, &*app.directory)
            .map(|r| r.to_bytes())
            .map_err(|e| e.to_string())
    })
    .await;
    match result {
        Ok(Ok(body)) => {
            tracing::info!("{what}: established");
            binary(body, "application/vnd.ipa-ku.trust-rsp")
        }
        Ok(Err(reason)) => refused(&what, &reason),
        Err(e) => refused(&what, &e),
    }
}

/// `POST /ipa/ku/peer/spend`: another server asks this one, the home of a
/// voucher, to spend or release its salt (§9).
async fn peer_spend(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    if let Err(status) = admit_for(&app, "peer spend", None, &headers) {
        return status.into_response();
    }
    let Some(peers) = &app.peers else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match peers.handle_spend(&body).await {
        Ok(()) => {
            tracing::info!("peer spend: ok");
            StatusCode::OK.into_response()
        }
        // The home server's directory failed, or the salt may be recorded and the
        // answer lost: the redeemer may try again.
        Err(e)
            if e.downcast_ref::<kuipa_enroll::server::Refusal>()
                .is_some_and(kuipa_enroll::server::Refusal::is_unavailable) =>
        {
            tracing::warn!("peer spend: {e}");
            StatusCode::SERVICE_UNAVAILABLE.into_response()
        }
        Err(e) => refused("peer spend", &e),
    }
}

async fn peer_sync(State(app): State<Arc<App>>, headers: HeaderMap, body: Bytes) -> Response {
    // Syncs arrive from other servers, which the GSS-API token check in
    // `handle` authenticates; the cost of that check is still bounded by
    // the per-source rate limit, like every other route.
    if let Err(status) = admit_for(&app, "peer sync", None, &headers) {
        return status.into_response();
    }
    let Some(peers) = &app.peers else {
        return StatusCode::NOT_FOUND.into_response();
    };
    match peers.handle(&body).await {
        Ok(state) => binary(state, "application/vnd.ipa-ku.peer-sync"),
        Err(e) => match e.downcast_ref::<crate::peers::PeerError>() {
            Some(crate::peers::PeerError::Busy) => {
                tracing::warn!("peer sync: {e}");
                StatusCode::SERVICE_UNAVAILABLE.into_response()
            }
            Some(crate::peers::PeerError::NeedContext) => StatusCode::CONFLICT.into_response(),
            _ => refused("peer sync", &e),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn anchors_from_the_query() {
        let a = Thumbprint::from_bytes([1; 32]);
        let b = Thumbprint::from_bytes([2; 32]);
        assert_eq!(
            wanted_anchors(Some(&format!("anchor={a}&x=1&anchor=junk&anchor={b}"))),
            [a, b]
        );
        assert_eq!(wanted_anchors(None).len(), 0);
        let many = format!("anchor={a}&").repeat(40);
        assert_eq!(wanted_anchors(Some(&many)).len(), MAX_WANTED);
    }

    #[test]
    fn heads_from_the_query() {
        let a = Thumbprint::from_bytes([1; 32]);
        // A SHA-384 root: a head names either length.
        let root = kuipa_enroll::merkle::Hash::from_slice(&[7; 48]).unwrap();
        let head = format!("head={a}.12.{}", b64::encode(&root));
        assert_eq!(
            wanted_heads(Some(&format!("{head}&head=junk&head={a}."))),
            [HeadPin {
                anchor: a,
                size: 12,
                root,
            }]
        );
        assert_eq!(wanted_heads(None).len(), 0);
        // Unparsable heads are ignored, not fatal.
        assert_eq!(wanted_heads(Some("head=not-a-head&head=x.y.z")).len(), 0);
        // A size of zero names no head — no proof backs it — and is
        // ignored like junk.
        assert_eq!(
            wanted_heads(Some(&format!("head={a}.0.{}", b64::encode(&root)))).len(),
            0,
        );
    }

    #[test]
    fn numbers_from_the_query() {
        assert_eq!(
            numbers(Some("size=5&x=1&index=2"), ["index", "size"]),
            Some([2, 5])
        );
        assert_eq!(numbers(Some("index=2"), ["index", "size"]), None);
        assert_eq!(numbers(Some("index=-1&size=2"), ["index", "size"]), None);
        // A name must match whole: `sizes` is not `size`.
        assert_eq!(numbers(Some("sizes=3"), ["size"]), None);
        assert_eq!(numbers(None, ["from"]), None);
    }

    #[test]
    fn implausible_names_are_refused_outright() {
        assert!(plausible_name("web1.example.test"));
        assert!(plausible_name("host/web1.example.test@EXAMPLE.TEST"));
        assert!(!plausible_name(""), "empty");
        assert!(!plausible_name(&"h".repeat(MAX_NAME + 1)), "too long");
        assert!(!plausible_name("web1\n.example"), "control character");
        assert!(!plausible_name("web1 example"), "whitespace");
    }
}
