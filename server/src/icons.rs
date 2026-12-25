//! MT-RT-001f (DR-11) favicon privacy proxy: `GET /api/v1/icons/{domain}/icon.png`.
//!
//! Clients never contact the target site directly (that would leak their
//! browsing targets): the server fetches `https://{domain}/favicon.ico` once,
//! caches it, and serves it back with caching headers.
//!
//! ## SSRF protection (the critical invariant)
//!
//! A public icon proxy is the classic SSRF pivot — the attacker picks the
//! `domain` path segment. The guard chain, all fail-closed:
//!
//! 1. **Syntax**: the segment must be a plain RFC-1034 host — labels of
//!    alphanumerics and internal hyphens only; no userinfo (`@`), no port
//!    (`:`), no path/query/fragment (`/?#`), no `..`, no leading/trailing
//!    hyphen or empty label, total length capped. A literal IP is refused.
//! 2. **DNS resolution of every answer**: a single A record is not enough — a
//!    split-horizon resolver can answer 93.184.216.34 and the fetch then hit
//!    the real internal address. All resolved IPs are checked.
//! 3. **Internal ranges**: 10/8, 172.16/12, 192.168/16, 127/8, 169.254/16
//!    (link-local, incl. cloud metadata), 0/8, 100.64/10 (CGN), 192.0.2/24,
//!    198.18/15, 224/4, 240/4, 255.255.255.255, and the IPv6 counterparts
//!    (`::1`, `fc00::/7`, `fe80::/10`, `::/128`, `64:ff9b::/96`, `::ffff:x.x.x.x`
//!    mapped-v4, 6to4, ...).
//! 4. **DNS pinning**: the validated answer is the address actually connected
//!    to (`reqwest::ClientBuilder::resolve`), so a TTL-0 rebinding between the
//!    check and the connect cannot redirect the fetch at an internal host.
//! 5. **Redirects are followed by at most one hop**, and the redirect target's
//!    *host* is re-validated from scratch (syntax + DNS + pin + blocklist).
//!    `Location` is resolved against the original URL, userinfo/port are
//!    re-checked, and the scheme must be `http`/`https` only.
//!
//! Refusals never return the upstream's error body — a transparent 1x1 PNG or
//! a 404 is served instead, so a scanner cannot use this endpoint as an
//! internal-port oracle.
//!
//! ## Caching + rate limiting
//!
//! In-memory LRU keyed by domain with a TTL (negative refusals cached briefly,
//! so a scraping loop cannot probe). A bounded per-caller fetch budget (the
//! number-matching per-minute cap convention) so the proxy cannot be an
//! amplification/scanning vector.

use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Upstream call timeout: a slow target must not pin a request.
const FETCH_TIMEOUT: Duration = Duration::from_secs(8);
/// Body cap: favicons are tiny; a larger body is refused, not buffered.
const MAX_BODY_BYTES: usize = 256 * 1024;
/// Per-caller upstream fetch budget (the number-matching per-minute cap shape).
const FETCH_BUDGET_PER_WINDOW: u32 = 30;
/// Rate-limit window.
const FETCH_BUDGET_WINDOW: Duration = Duration::from_secs(60);
/// Positive cache TTL (icons change rarely).
const CACHE_TTL: Duration = Duration::from_secs(6 * 60 * 60);
/// Negative cache TTL: refusals are cached briefly so a probing loop cannot
/// hammer the validator (fail-closed stays fail-closed).
const NEGATIVE_CACHE_TTL: Duration = Duration::from_secs(60);
/// Max cache entries (eviction by age when full).
const CACHE_CAPACITY: usize = 512;

/// The icon proxy's per-caller fetch budget, shared by every request.
#[derive(Debug)]
pub struct FetchBudget {
    entries: HashMap<String, (u32, Instant)>,
}

impl FetchBudget {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    /// Returns false when the caller is over its budget for the window; a
    /// lazy sweep keeps the map bounded without a timer task.
    fn check_and_consume(&mut self, caller: &str) -> bool {
        let now = Instant::now();
        let window_start = now - FETCH_BUDGET_WINDOW;
        self.entries.retain(|_, (_, at)| *at > window_start);
        if self.entries.len() >= CACHE_CAPACITY && !self.entries.contains_key(caller) {
            // Bounded: never grow without bound; refuse unknown callers at the cap.
            return false;
        }
        let entry = self.entries.entry(caller.to_owned()).or_insert((0, now));
        if entry.1 <= window_start {
            *entry = (1, now);
            true
        } else {
            entry.0 += 1;
            entry.0 <= FETCH_BUDGET_PER_WINDOW
        }
    }
}

impl Default for FetchBudget {
    fn default() -> Self {
        Self::new()
    }
}

/// A cached icon (or refusal).
#[derive(Debug)]
struct CacheEntry {
    fetched_at: Instant,
    /// `None` = a cached refusal.
    body: Option<(Vec<u8>, String)>,
    negative: bool,
}

/// The proxy's in-memory cache.
#[derive(Debug)]
pub struct IconCache {
    entries: HashMap<String, CacheEntry>,
}

impl IconCache {
    pub fn new() -> Self {
        Self {
            entries: HashMap::new(),
        }
    }

    fn get(&self, domain: &str) -> Option<&CacheEntry> {
        let entry = self.entries.get(domain)?;
        let fresh = if entry.negative {
            entry.fetched_at.elapsed() < NEGATIVE_CACHE_TTL
        } else {
            entry.fetched_at.elapsed() < CACHE_TTL
        };
        if fresh {
            Some(entry)
        } else {
            None
        }
    }

    fn put(&mut self, domain: &str, body: Option<(Vec<u8>, String)>) {
        let negative = body.is_none();
        if self.entries.len() >= CACHE_CAPACITY && !self.entries.contains_key(domain) {
            // Evict the oldest quarter of entries.
            let mut victims: Vec<(String, Instant)> = self
                .entries
                .iter()
                .map(|(k, v)| (k.clone(), v.fetched_at))
                .collect();
            victims.sort_by_key(|(_, at)| *at);
            let evict = CACHE_CAPACITY / 4;
            for (k, _) in victims.into_iter().take(evict) {
                self.entries.remove(&k);
            }
        }
        self.entries.insert(
            domain.to_owned(),
            CacheEntry {
                fetched_at: Instant::now(),
                body,
                negative,
            },
        );
    }
}

impl Default for IconCache {
    fn default() -> Self {
        Self::new()
    }
}

/// A test seam: route every upstream fetch to `origin` while still resolving
/// `domain` through `resolver` and applying the full blocklist. Production
/// leaves this `None`, where the socket address comes from the real resolver
/// and the fetch is pinned to it.
/// The test seam's resolver: a name -> its (fake) DNS answers.
#[cfg(test)]
type Resolver = std::sync::Arc<dyn Fn(&str) -> Vec<IpAddr> + Send + Sync>;

#[cfg(test)]
#[derive(Clone)]
struct TestSeam {
    origin: SocketAddr,
    resolver: Resolver,
}

#[cfg(test)]
impl std::fmt::Debug for TestSeam {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TestSeam")
            .field("origin", &self.origin)
            .finish()
    }
}

/// The shared, process-wide proxy state.
#[derive(Debug)]
pub struct IconProxy {
    cache: Mutex<IconCache>,
    budget: Mutex<FetchBudget>,
    #[cfg(test)]
    seam: Option<TestSeam>,
}

impl IconProxy {
    pub fn new() -> Self {
        Self {
            cache: Mutex::new(IconCache::new()),
            budget: Mutex::new(FetchBudget::new()),
            #[cfg(test)]
            seam: None,
        }
    }

    /// Test-only: route fetches to a loopback mock origin while resolving
    /// `domain` through `resolver` (the blocklist still applies, so a domain
    /// resolving to an internal IP is refused even with the seam installed).
    #[cfg(test)]
    pub fn with_test_origin(
        origin: SocketAddr,
        resolver: impl Fn(&str) -> Vec<IpAddr> + Send + Sync + 'static,
    ) -> Self {
        Self {
            cache: Mutex::new(IconCache::new()),
            budget: Mutex::new(FetchBudget::new()),
            seam: Some(TestSeam {
                origin,
                resolver: std::sync::Arc::new(resolver),
            }),
        }
    }

    /// Test-only: read whether a domain has a live cache entry (how the "the
    /// second request does not hit the origin" assertions work — the origin
    /// mock counts its own requests, but the cache decision is observed here).
    #[cfg(test)]
    pub fn has_cached(&self, domain: &str) -> bool {
        self.cache.lock().unwrap().get(domain).is_some()
    }

    /// Test-only: drop a cache entry (forces a refetch).
    #[cfg(test)]
    pub fn forget(&self, domain: &str) {
        self.cache.lock().unwrap().entries.remove(domain);
    }
}

impl Default for IconProxy {
    fn default() -> Self {
        Self::new()
    }
}

/// A single transparent 1x1 PNG placeholder for refusals (never the upstream's
/// error body — a scanner must not get an oracle from the response).
pub const TRANSPARENT_PNG: &[u8] = &[
    0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x48, 0x44, 0x52,
    0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06, 0x00, 0x00, 0x00, 0x1f, 0x15, 0xc4,
    0x89, 0x00, 0x00, 0x00, 0x0d, 0x49, 0x44, 0x41, 0x54, 0x78, 0x9c, 0x62, 0x00, 0x01, 0x00, 0x00,
    0xff, 0xff, 0x00, 0x00, 0x00, 0x02, 0x00, 0x01, 0xe2, 0x21, 0xbc, 0x33, 0x00, 0x00, 0x00, 0x00,
    0x49, 0x45, 0x4e, 0x44, 0xae, 0x42, 0x60, 0x82,
];

// ---------- SSRF protection ----------

/// The blocklist of internal / reserved / special-purpose ranges. A public
/// DNS answer in any of these is refused, so an attacker cannot reach
/// 10.0.0.0/8, 127.0.0.0/8, 169.254.0.0/16 (cloud metadata), fc00::/7, etc.
/// through this proxy — including via redirects.
fn ip_is_internal(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_is_internal(v4),
        IpAddr::V6(v6) => ipv6_is_internal(v6),
    }
}

fn ipv4_is_internal(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    // 0.0.0.0/8 "this network"
    if o[0] == 0 {
        return true;
    }
    // 10.0.0.0/8
    if o[0] == 10 {
        return true;
    }
    // 100.64.0.0/10 CGN
    if o[0] == 100 && (64..128).contains(&o[1]) {
        return true;
    }
    // 127.0.0.0/8 loopback
    if o[0] == 127 {
        return true;
    }
    // 169.254.0.0/16 link-local (incl. cloud metadata 169.254.169.254)
    if o[0] == 169 && o[1] == 254 {
        return true;
    }
    // 172.16.0.0/12
    if o[0] == 172 && (16..32).contains(&o[1]) {
        return true;
    }
    // 192.0.0.0/24 IETF protocol assignments
    if o[0] == 192 && o[1] == 0 && o[2] == 0 {
        return true;
    }
    // 192.0.2.0/24 TEST-NET-1
    if o[0] == 192 && o[1] == 0 && o[2] == 2 {
        return true;
    }
    // 192.88.99.0/24 6to4 anycast
    if o[0] == 192 && o[1] == 88 && o[2] == 99 {
        return true;
    }
    // 192.168.0.0/16
    if o[0] == 192 && o[1] == 168 {
        return true;
    }
    // 198.18.0.0/15 benchmarking
    if o[0] == 198 && (18..20).contains(&o[1]) {
        return true;
    }
    // 198.51.100.0/24 TEST-NET-2
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return true;
    }
    // 203.0.113.0/24 TEST-NET-3
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return true;
    }
    // 224.0.0.0/4 multicast
    if o[0] >= 224 && o[0] < 240 {
        return true;
    }
    // 240.0.0.0/4 reserved (incl. 255.255.255.255)
    if o[0] >= 240 {
        return true;
    }
    false
}

fn ipv6_is_internal(v6: Ipv6Addr) -> bool {
    // ::1 loopback / :: unspecified
    if v6.is_loopback() || v6.is_unspecified() {
        return true;
    }
    let segments = v6.segments();
    // fc00::/7 unique local
    if (segments[0] & 0xfe00) == 0xfc00 {
        return true;
    }
    // fe80::/10 link-local
    if (segments[0] & 0xffc0) == 0xfe80 {
        return true;
    }
    // ff00::/8 multicast
    if (segments[0] & 0xff00) == 0xff00 {
        return true;
    }
    // 64:ff9b::/96 NAT64
    if segments[..5] == [0x0064, 0xff9b, 0, 0, 0] {
        return true;
    }
    // ::ffff:0:0/96 mapped — re-check the embedded v4 (this is the classic
    // SSRF-via-IPv4-mapped-IPv6 bypass).
    if let Some(v4) = v6.to_ipv4_mapped() {
        return ipv4_is_internal(v4);
    }
    // 2002::/16 6to4 — embeds a v4
    if segments[0] == 0x2002 {
        let v4 = Ipv4Addr::new(
            (segments[1] >> 8) as u8,
            (segments[1] & 0xff) as u8,
            (segments[2] >> 8) as u8,
            (segments[2] & 0xff) as u8,
        );
        return ipv4_is_internal(v4);
    }
    false
}

/// Validate the `{domain}` path segment: an RFC-1034 host with no
/// userinfo/port/path/query, no `..`, no empty/leading-hyphen labels, length
/// capped. Returns the lowercased host on success.
///
/// The path segment is already URL-decoded by axum, so `%2F` etc. cannot
/// smuggle a `/`, but a raw `:` (port) or `@` (userinfo) or `..` must be
/// rejected explicitly.
fn validate_domain(raw: &str) -> Result<String, ()> {
    let domain = raw.trim().to_lowercase();
    if domain.is_empty() || domain.len() > 253 {
        return Err(());
    }
    // No port / userinfo / path / query / fragment.
    if domain.contains(':')
        || domain.contains('@')
        || domain.contains('/')
        || domain.contains('?')
        || domain.contains('#')
    {
        return Err(());
    }
    // Reject IPv6 literals (`[...]`) outright: an IP is never a favicon host
    // here, and the syntax check below would miss the brackets.
    if domain.starts_with('[') || domain.ends_with(']') {
        return Err(());
    }
    // A literal IPv4 is technically a "host"; refuse it — the proxy only
    // resolves public names (an IP literal would skip the blocklist's DNS
    // resolution intent and could target an internal address directly).
    if domain.parse::<IpAddr>().is_ok() {
        return Err(());
    }
    // RFC-1034 labels.
    for label in domain.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(());
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(());
        }
        if !label
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return Err(());
        }
    }
    // Must have at least two labels (a bare "localhost" is refused too).
    if domain.split('.').count() < 2 {
        return Err(());
    }
    Ok(domain)
}

/// Resolve `domain` and return only when every answer is a public IP.
/// A single internal answer refuses the whole fetch (split-horizon defense).
///
/// `Ok(None)` means the name does not resolve to anything; `Err(())` means at
/// least one answer was internal/reserved — the caller refuses either way.
async fn resolve_public_ips(domain: &str) -> Result<Option<Vec<IpAddr>>, ()> {
    let addrs = tokio::net::lookup_host((domain, 443))
        .await
        .map_err(|_| ())?;
    let mut ips = Vec::new();
    for addr in addrs {
        let ip = addr.ip();
        if ip_is_internal(ip) {
            return Err(());
        }
        ips.push(ip);
    }
    Ok(Option::from(ips))
}

/// Validate the host carried by a parsed URL (shared by the initial fetch and
/// the redirect path, so a redirect target can never be looser): http(s)
/// scheme, no userinfo or non-default port, a name (never a literal IP) that
/// passes the RFC-1034 syntax check.
fn validated_url_host(parsed: &reqwest::Url) -> Option<String> {
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return None;
    }
    let host = parsed.host_str()?;
    if host.is_empty() {
        return None;
    }
    if parsed.username() != "" || parsed.password().is_some() {
        return None;
    }
    if let Some(port) = parsed.port() {
        let default = if parsed.scheme() == "https" { 443 } else { 80 };
        if port != default {
            return None;
        }
    }
    // A literal IP is never a favicon host here.
    if host.parse::<IpAddr>().is_ok() {
        return None;
    }
    validate_domain(host).ok()
}

/// Validate a redirect `Location` (resolved against `base`) with the identical
/// chain, and return the host to fetch. Any path or query the redirect carried
/// is dropped.
fn redirect_target_host(base: &str, location: &str) -> Option<String> {
    let parsed_base = reqwest::Url::parse(base).ok()?;
    let parsed_location = parsed_base.join(location).ok()?;
    validated_url_host(&parsed_location)
}

/// Call the resolver for `domain`, applying the blocklist to every answer.
/// Returns the validated public IPs (non-empty), or `None` on a refusal.
async fn checked_resolution(proxy: &IconProxy, domain: &str) -> Option<Vec<IpAddr>> {
    #[cfg(test)]
    if let Some(seam) = &proxy.seam {
        let ips = (seam.resolver)(domain);
        if ips.is_empty() || ips.iter().any(|ip| ip_is_internal(*ip)) {
            return None;
        }
        return Some(ips);
    }
    #[cfg(not(test))]
    let _ = proxy;
    match resolve_public_ips(domain).await {
        Ok(Some(ips)) if !ips.is_empty() => Some(ips),
        _ => None,
    }
}

/// The upstream fetch result.
enum Upstream {
    Icon(Vec<u8>, String),
    Redirect(String),
    Refused,
}

/// One upstream hop. The host is re-validated from scratch on every hop
/// (defense in depth against a redirect smuggling a private host back in):
/// syntax + DNS resolution + the internal-range blocklist, and the fetch is
/// pinned to the validated address. Redirects return one validated target,
/// which the caller re-enters (the hop count caps them at one).
async fn fetch_hop(proxy: &IconProxy, domain: &str, redirects_used: u32) -> Upstream {
    let domain = match validate_domain(domain) {
        Ok(d) => d,
        Err(_) => return Upstream::Refused,
    };
    let Some(ips) = checked_resolution(proxy, &domain).await else {
        return Upstream::Refused;
    };
    // Build the client: redirects are handled manually (so every hop is
    // validated), the timeout bounds the call, and the validated DNS answer is
    // pinned — a rebinding between check and connect cannot retarget it.
    let mut builder = reqwest::Client::builder()
        .timeout(FETCH_TIMEOUT)
        .redirect(reqwest::redirect::Policy::none());
    #[cfg(test)]
    let is_seam = proxy.seam.is_some();
    #[cfg(not(test))]
    let is_seam = false;
    let url;
    if is_seam {
        #[cfg(test)]
        {
            let origin = proxy.seam.as_ref().expect("seam checked").origin;
            url = format!("http://{origin}/favicon.ico");
        }
        #[cfg(not(test))]
        unreachable!();
    } else {
        let ip = ips[0];
        builder = builder.resolve(&domain, SocketAddr::new(ip, 443));
        url = format!("https://{domain}/favicon.ico");
    }
    let client = match builder.build() {
        Ok(c) => c,
        Err(_) => return Upstream::Refused,
    };
    #[allow(unused_mut)]
    let mut request = client
        .get(&url)
        .header(header::USER_AGENT, "PersonaIconProxy/1.0");
    // The seam's mock origin routes by Host, so the logical domain travels in
    // the header exactly like a real fetch would send it.
    #[cfg(test)]
    if is_seam {
        request = request.header(header::HOST, domain.clone());
    }
    let response = match request.send().await {
        Ok(r) => r,
        Err(_) => return Upstream::Refused,
    };
    // At most one redirect: re-validate the Location host the same way.
    if response.status().is_redirection() {
        if redirects_used >= 1 {
            return Upstream::Refused;
        }
        let Some(location) = response
            .headers()
            .get(header::LOCATION)
            .and_then(|v| v.to_str().ok())
        else {
            return Upstream::Refused;
        };
        let base = if is_seam {
            #[cfg(test)]
            {
                format!("https://{domain}/favicon.ico")
            }
            #[cfg(not(test))]
            unreachable!()
        } else {
            url.clone()
        };
        return match redirect_target_host(&base, location) {
            Some(host) => Upstream::Redirect(host),
            None => Upstream::Refused,
        };
    }
    // Require an image content type (no HTML / JSON error bodies).
    let content_type = response
        .headers()
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("")
        .to_owned();
    if !content_type.starts_with("image/") {
        return Upstream::Refused;
    }
    // Read the body with a hard cap: the upstream is untrusted and a large body
    // is a refusal (never buffered further).
    let bytes = match response.bytes().await {
        Ok(b) => b,
        Err(_) => return Upstream::Refused,
    };
    if bytes.is_empty() || bytes.len() > MAX_BODY_BYTES {
        return Upstream::Refused;
    }
    Upstream::Icon(bytes.to_vec(), content_type)
}

/// The fetch entry point: the named domain first, then its one redirect.
async fn fetch_icon(proxy: &IconProxy, domain: &str) -> Upstream {
    match fetch_hop(proxy, domain, 0).await {
        Upstream::Redirect(host) => fetch_hop(proxy, &host, 1).await,
        other => other,
    }
}

/// `GET /api/v1/icons/{domain}/icon.png` — the cached, SSRF-guarded proxy.
///
/// A refusal is a 404 with a transparent placeholder (never the upstream's
/// error body); a successful fetch is the icon bytes with caching headers.
/// Both the bytes and the refusals are cached, and each uncached fetch draws
/// on the caller's per-minute budget.
#[cfg(feature = "full")]
pub async fn proxy_icon(
    State(state): State<crate::state::AppState>,
    axum::Extension(peer): axum::Extension<crate::api::PeerIp>,
    Path(domain): Path<String>,
) -> Response {
    let proxy = &state.icons;
    let domain = match validate_domain(&domain) {
        Ok(d) => d,
        Err(_) => return refusal_response(),
    };
    // Cache hit (positive or negative) — never consumes the fetch budget.
    {
        let cache = proxy.cache.lock().unwrap();
        if let Some(entry) = cache.get(&domain) {
            return match &entry.body {
                Some((bytes, content_type)) => icon_response(bytes.clone(), content_type, true),
                None => refusal_response(),
            };
        }
    }
    // Per-caller fetch budget (the authenticated caller's peer IP).
    if !proxy.budget.lock().unwrap().check_and_consume(&peer.0) {
        return rate_limited_response();
    }
    let body = match fetch_icon(proxy, &domain).await {
        Upstream::Icon(bytes, content_type) => Some((bytes, content_type)),
        Upstream::Redirect(_) | Upstream::Refused => None,
    };
    {
        let mut cache = proxy.cache.lock().unwrap();
        cache.put(&domain, body.clone());
    }
    match body {
        Some((bytes, content_type)) => icon_response(bytes, &content_type, false),
        None => refusal_response(),
    }
}

/// 200 with the icon bytes + caching headers. `cached` distinguishes a fresh
/// upstream fetch from a cache hit for the `Age` header (the server-side cache
/// is authoritative either way, so the CDN/edge TTL is the same).
fn icon_response(bytes: Vec<u8>, content_type: &str, cached: bool) -> Response {
    let mut response = (
        StatusCode::OK,
        [
            (header::CONTENT_TYPE, content_type.to_owned()),
            (header::CACHE_CONTROL, "public, max-age=21600".to_owned()),
            (header::AGE, if cached { "1" } else { "0" }.to_owned()),
        ],
        bytes,
    )
        .into_response();
    // A proxied content type is attacker-influenced (image/svg+xml included):
    // nosniff keeps a client from re-interpreting it as markup.
    response.headers_mut().insert(
        header::HeaderName::from_static("x-content-type-options"),
        header::HeaderValue::from_static("nosniff"),
    );
    response
}

/// 404 with a transparent 1x1 PNG placeholder (never the upstream error).
fn refusal_response() -> Response {
    (
        StatusCode::NOT_FOUND,
        [
            (header::CONTENT_TYPE, "image/png".to_owned()),
            (header::CACHE_CONTROL, "public, max-age=60".to_owned()),
        ],
        TRANSPARENT_PNG.to_vec(),
    )
        .into_response()
}

/// 429 for an exhausted fetch budget (the same shape as the rest of the API
/// surface; the icons route sits outside the org nest, so the constructor is
/// local rather than reaching into the api module).
fn rate_limited_response() -> Response {
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::CONTENT_TYPE, "application/json".to_owned())],
        br#"{"error":{"code":"rate_limited","message":"icon fetch budget exceeded"}}"#.to_vec(),
    )
        .into_response()
}

// ---------- tests ----------

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validate_domain_accepts_plain_hosts() {
        assert_eq!(validate_domain("example.com").unwrap(), "example.com");
        assert_eq!(validate_domain("  Example.COM  ").unwrap(), "example.com");
        assert_eq!(
            validate_domain("a.b.c-d.example.com").unwrap(),
            "a.b.c-d.example.com"
        );
        // A trailing dot (an FQDN root) is a strict refusal: it introduces an
        // empty label, and the proxy only accepts the bare host form.
        assert!(validate_domain("example.com.").is_err());
    }

    #[test]
    fn validate_domain_rejects_tricks() {
        // userinfo / port / path / query / fragment / bad labels / bare names
        for bad in [
            "user:pass@example.com",
            "example.com:8080",
            "example.com/path",
            "example.com?q=1",
            "example.com#frag",
            "example.com..evil",
            ".example.com",
            "-example.com",
            "example-.com",
            "localhost",
            "127.0.0.1",
            "::1",
            "[::1]",
            "",
            "exa mple.com",
            "example.com:443",
        ] {
            assert!(validate_domain(bad).is_err(), "must reject {bad:?}");
        }
    }

    #[test]
    fn internal_ipv4_ranges_blocked() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "10.255.255.255",
            "100.64.0.1",
            "100.127.255.254",
            "127.0.0.1",
            "127.255.255.254",
            "169.254.169.254",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ip_is_internal(ip), "{ip} must be internal");
        }
        for ip in [
            "8.8.8.8",
            "1.1.1.1",
            "93.184.216.34",
            "172.15.255.254",
            "172.32.0.1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!ip_is_internal(ip), "{ip} must be public");
        }
    }

    #[test]
    fn internal_ipv6_ranges_blocked() {
        for ip in [
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::7f00:1",
            "2002:7f00:1::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(ip_is_internal(ip), "{ip} must be internal");
        }
        for ip in ["2606:4700:4700::1111", "2001:4860:4860::8888"] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!ip_is_internal(ip), "{ip} must be public");
        }
    }

    #[test]
    fn redirect_target_rejects_private_targets() {
        // A redirect to a literal private IP is refused by the shared host
        // validation (an IP literal is never a favicon host).
        for location in [
            "http://127.0.0.1/favicon.ico",
            "http://10.0.0.1/x.png",
            "http://169.254.169.254/latest/meta-data",
            "http://[::1]/favicon.ico",
            "http://user:pw@example.com/favicon.ico",
            "http://example.com:8080/favicon.ico",
            "gopher://example.com/favicon.ico",
        ] {
            assert!(
                redirect_target_host("https://example.com/favicon.ico", location).is_none(),
                "must refuse redirect to {location:?}"
            );
        }
        // A redirect to another plain public host is allowed (one hop).
        assert_eq!(
            redirect_target_host(
                "https://example.com/favicon.ico",
                "https://cdn.example.org/a.png"
            )
            .as_deref(),
            Some("cdn.example.org")
        );
        assert_eq!(
            redirect_target_host("https://example.com/favicon.ico", "/other.png").as_deref(),
            Some("example.com")
        );
    }

    #[test]
    fn fetch_budget_caps_a_caller() {
        let mut budget = FetchBudget::new();
        for _ in 0..FETCH_BUDGET_PER_WINDOW {
            assert!(budget.check_and_consume("203.0.113.7"));
        }
        assert!(!budget.check_and_consume("203.0.113.7"));
        // Another caller has its own budget.
        assert!(budget.check_and_consume("203.0.113.8"));
    }

    #[test]
    fn cache_serves_repeated_domains() {
        let proxy = IconProxy::new();
        {
            let mut cache = proxy.cache.lock().unwrap();
            cache.put(
                "example.com",
                Some((vec![1, 2, 3], "image/png".to_string())),
            );
        }
        let cache = proxy.cache.lock().unwrap();
        let entry = cache.get("example.com").unwrap();
        assert_eq!(
            entry.body.as_ref().map(|(b, _)| b.as_slice()),
            Some(&[1u8, 2, 3][..])
        );
    }

    #[test]
    fn negative_cache_remembers_refusals() {
        let proxy = IconProxy::new();
        {
            let mut cache = proxy.cache.lock().unwrap();
            cache.put("evil.com", None);
        }
        let cache = proxy.cache.lock().unwrap();
        assert!(cache.get("evil.com").unwrap().body.is_none());
    }

    #[tokio::test]
    async fn checked_resolution_refuses_internal_answers() {
        // The test seam's resolver stands in for DNS: a domain answering an
        // internal address is refused before any fetch is attempted.
        let proxy = IconProxy::with_test_origin("127.0.0.1:9".parse().unwrap(), |domain| {
            if domain == "internal.example" {
                vec!["10.0.0.1".parse().unwrap()]
            } else {
                vec!["93.184.216.34".parse().unwrap()]
            }
        });
        assert!(checked_resolution(&proxy, "internal.example")
            .await
            .is_none());
        assert!(checked_resolution(&proxy, "public.example").await.is_some());
    }
}

/// End-to-end tests through the real router against a loopback mock origin.
/// The seam's resolver stands in for DNS while the origin behaves like a web
/// server; the internal-IP blocklist still applies to every answer.
#[cfg(all(test, feature = "full"))]
mod router_tests {
    use super::*;
    use crate::test_support::setup;
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex as StdMutex};

    /// A tiny "public IP" every test domain resolves to (the seam routes the
    /// actual socket to the loopback origin).
    const PUBLIC_IP: &str = "93.184.216.34";
    const ICON_BYTES: &[u8] = &[0x89, b'P', b'N', b'G', 1, 2, 3, 4, 5];

    type Counters = Arc<StdMutex<HashMap<String, usize>>>;

    /// One loopback origin whose behaviour switches on the Host header.
    async fn spawn_origin() -> (SocketAddr, Counters) {
        use axum::http::HeaderMap;
        let counters: Counters = Arc::new(StdMutex::new(HashMap::new()));
        let counters_clone = Arc::clone(&counters);
        let app = axum::Router::new().route(
            "/favicon.ico",
            axum::routing::get(move |headers: HeaderMap| {
                let counters = Arc::clone(&counters_clone);
                async move {
                    let host = headers
                        .get(axum::http::header::HOST)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_owned();
                    *counters.lock().unwrap().entry(host.clone()).or_insert(0) += 1;
                    match host.as_str() {
                        // A private IP literal in a redirect: must be refused.
                        "redir.example" => (
                            StatusCode::FOUND,
                            [(header::LOCATION, "http://169.254.169.254/latest/meta-data")],
                            Vec::new(),
                        )
                            .into_response(),
                        // A redirect to another plain host: one hop is allowed.
                        "redirgood.example" => (
                            StatusCode::FOUND,
                            [(header::LOCATION, "https://other.example/favicon.ico")],
                            Vec::new(),
                        )
                            .into_response(),
                        // A redirect that would need a second hop.
                        "chain.example" => (
                            StatusCode::FOUND,
                            [(header::LOCATION, "https://redirgood.example/favicon.ico")],
                            Vec::new(),
                        )
                            .into_response(),
                        "text.example" => (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "text/plain")],
                            b"not an icon".to_vec(),
                        )
                            .into_response(),
                        "big.example" => (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "image/png")],
                            vec![0u8; MAX_BODY_BYTES + 1],
                        )
                            .into_response(),
                        _ => (
                            StatusCode::OK,
                            [(header::CONTENT_TYPE, "image/png")],
                            ICON_BYTES.to_vec(),
                        )
                            .into_response(),
                    }
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            axum::serve(listener, app).await.ok();
        });
        (addr, counters)
    }

    /// The test resolver: internal-looking names answer an internal IP; every
    /// other name answers [`PUBLIC_IP`].
    fn resolver(domain: &str) -> Vec<IpAddr> {
        match domain {
            "loop.example" => vec!["127.0.0.1".parse().unwrap()],
            "private.example" => vec!["10.1.2.3".parse().unwrap()],
            "linklocal.example" => vec!["169.254.169.254".parse().unwrap()],
            _ => vec![PUBLIC_IP.parse().unwrap()],
        }
    }

    async fn fixture() -> (axum::Router, crate::AppState, Counters) {
        let (origin, counters) = spawn_origin().await;
        let (_router, state) = setup(Some("icons-static")).await;
        let state = state.with_icons(origin, resolver);
        let router = crate::build_router(state.clone());
        (router, state, counters)
    }

    fn hits(counters: &Counters, host: &str) -> usize {
        *counters.lock().unwrap().get(host).unwrap_or(&0)
    }

    fn get_icon(uri: &str) -> axum::http::Request<axum::body::Body> {
        axum::http::Request::builder()
            .method("GET")
            .uri(uri)
            .header("x-forwarded-for", "203.0.113.9")
            .body(axum::body::Body::empty())
            .unwrap()
    }

    async fn get_icon_response(
        router: &axum::Router,
        uri: &str,
    ) -> (StatusCode, axum::http::HeaderMap, Vec<u8>) {
        use tower::ServiceExt as _;
        let response = router.clone().oneshot(get_icon(uri)).await.unwrap();
        let status = response.status();
        let headers = response.headers().clone();
        let body = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap()
            .to_vec();
        (status, headers, body)
    }

    #[tokio::test]
    async fn proxies_icon_and_caches_it() {
        let (router, state, counters) = fixture().await;
        let uri = "/api/v1/icons/icon.example/icon.png";

        let (status, headers, body) = get_icon_response(&router, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, ICON_BYTES);
        assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "image/png");
        assert!(headers
            .get(header::CACHE_CONTROL)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|v| v.contains("max-age")));
        assert_eq!(hits(&counters, "icon.example"), 1);
        assert!(state.icons.has_cached("icon.example"));

        // The second request is served from cache: the origin is not hit again.
        let (status, headers, body) = get_icon_response(&router, uri).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, ICON_BYTES);
        assert_eq!(
            headers.get(header::AGE).and_then(|v| v.to_str().ok()),
            Some("1")
        );
        assert_eq!(hits(&counters, "icon.example"), 1);
    }

    #[tokio::test]
    async fn internal_targets_are_refused_without_a_fetch() {
        let (router, state, counters) = fixture().await;
        for domain in ["loop.example", "private.example", "linklocal.example"] {
            let (status, headers, body) =
                get_icon_response(&router, &format!("/api/v1/icons/{domain}/icon.png")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{domain} must be refused");
            assert_eq!(body, TRANSPARENT_PNG, "{domain} gets the placeholder");
            assert_eq!(
                headers.get(header::CONTENT_TYPE).unwrap(),
                "image/png",
                "a refusal is never the upstream's error body"
            );
            // No fetch was attempted: the origin never saw the host.
            assert_eq!(hits(&counters, domain), 0, "{domain} must not be fetched");
            // The refusal is negatively cached (a probing loop cannot retry
            // it into the resolver repeatedly).
            assert!(state.icons.has_cached(domain));
        }
    }

    #[tokio::test]
    async fn redirect_to_a_private_ip_is_refused() {
        let (router, _state, counters) = fixture().await;
        let (status, _headers, body) =
            get_icon_response(&router, "/api/v1/icons/redir.example/icon.png").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, TRANSPARENT_PNG);
        // The origin was asked once for redir.example, but the private target
        // was never contacted.
        assert_eq!(hits(&counters, "redir.example"), 1);
        assert_eq!(hits(&counters, "169.254.169.254"), 0);
    }

    #[tokio::test]
    async fn one_redirect_is_followed_and_a_second_is_refused() {
        let (router, _state, counters) = fixture().await;
        // One hop to another plain host succeeds.
        let (status, _headers, body) =
            get_icon_response(&router, "/api/v1/icons/redirgood.example/icon.png").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, ICON_BYTES);
        assert_eq!(hits(&counters, "redirgood.example"), 1);
        assert_eq!(hits(&counters, "other.example"), 1);

        // A second consecutive redirect is refused (the hop budget is one).
        let (status, _headers, body) =
            get_icon_response(&router, "/api/v1/icons/chain.example/icon.png").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(body, TRANSPARENT_PNG);
        assert_eq!(hits(&counters, "chain.example"), 1);
        assert_eq!(hits(&counters, "redirgood.example"), 2);
        assert_eq!(hits(&counters, "other.example"), 1);
    }

    #[tokio::test]
    async fn non_image_and_oversized_bodies_are_refused() {
        let (router, _state, _counters) = fixture().await;
        for domain in ["text.example", "big.example"] {
            let (status, _headers, body) =
                get_icon_response(&router, &format!("/api/v1/icons/{domain}/icon.png")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{domain} must be refused");
            assert_eq!(body, TRANSPARENT_PNG);
        }
    }

    #[tokio::test]
    async fn bad_domains_get_a_placeholder_without_leaking_upstream_errors() {
        let (router, _state, counters) = fixture().await;
        for domain in [
            "127.0.0.1",
            "a..b",
            "-bad.example",
            "exa%20mple.com",
            "user@example.com",
        ] {
            let (status, headers, body) =
                get_icon_response(&router, &format!("/api/v1/icons/{domain}/icon.png")).await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{domain} must be refused");
            assert_eq!(body, TRANSPARENT_PNG, "{domain} placeholder");
            assert_eq!(headers.get(header::CONTENT_TYPE).unwrap(), "image/png");
        }
        // Nothing invalid ever reached the origin.
        assert!(counters.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn the_fetch_budget_rate_limits_a_caller() {
        let (router, _state, _counters) = fixture().await;
        // Each distinct domain is a cache miss and consumes one budget slot;
        // the 31st request from the same peer is throttled.
        for i in 0..FETCH_BUDGET_PER_WINDOW {
            let (status, _headers, _body) =
                get_icon_response(&router, &format!("/api/v1/icons/d{i}.example/icon.png")).await;
            assert_eq!(status, StatusCode::OK, "request {i} inside the budget");
        }
        let (status, _headers, _body) =
            get_icon_response(&router, "/api/v1/icons/over-budget.example/icon.png").await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);

        // A cache hit is still served (it does not consume the budget).
        let (status, _headers, _body) =
            get_icon_response(&router, "/api/v1/icons/d0.example/icon.png").await;
        assert_eq!(status, StatusCode::OK);
    }

    #[tokio::test]
    async fn an_unauthenticated_request_is_served() {
        // The icon route is public metadata (bearer-free like discovery docs).
        let (router, _state, _counters) = fixture().await;
        let (status, _headers, body) =
            get_icon_response(&router, "/api/v1/icons/icon.example/icon.png").await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, ICON_BYTES);
    }
}
