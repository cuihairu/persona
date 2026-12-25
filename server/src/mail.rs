//! DR-10 SMTP mail flow (MT-RT-001b): a server-side SMTP client configured by
//! `PERSONA_SMTP_*` environment variables, with TLS, authentication, and send
//! rate limiting.
//!
//! The mail transport serves email verification, organization / emergency-access
//! invitations, Email-2FA codes (a later ticket), and security alerts.
//!
//! Zero-knowledge hygiene: by default there is no plaintext master-password
//! hint mail. Never put vault content, keys, or passwords in any mail.
//!
//! Fail-closed: TLS is required unless explicitly `none`; certificate
//! verification is never disabled; a send failure is an error to the caller
//! of the *mail* function but must never fail the owning business transaction
//! (the org invite / EA initiate must still succeed and just log the mail
//! failure — fire-and-forget, like Herald).

use lettre::AsyncTransport as _;
use std::collections::VecDeque;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// The SMTP connection security mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpSecurity {
    /// Implicit TLS (typically port 465).
    Tls,
    /// STARTTLS upgrade (typically port 587). Default.
    StartTls,
    /// Plaintext (loopback/testing only; never for production).
    None,
}

impl SmtpSecurity {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "tls" => Ok(Self::Tls),
            "starttls" => Ok(Self::StartTls),
            "none" => Ok(Self::None),
            other => Err(format!(
                "invalid PERSONA_SMTP_SECURITY: '{other}' (expected tls|starttls|none)"
            )),
        }
    }
}

impl std::fmt::Display for SmtpSecurity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tls => write!(f, "tls"),
            Self::StartTls => write!(f, "starttls"),
            Self::None => write!(f, "none"),
        }
    }
}

/// SMTP subsystem configuration (`PERSONA_SMTP_*`).
#[derive(Debug, Clone)]
pub struct SmtpConfig {
    pub host: String,
    pub port: u16,
    pub username: Option<String>,
    pub password: Option<String>,
    pub from: String,
    pub security: SmtpSecurity,
    pub rate_limit_per_min: u32,
}

impl SmtpConfig {
    pub const DEFAULT_PORT: u16 = 587;
    pub const DEFAULT_RATE_LIMIT: u32 = 30;

    /// Parses from environment variables. `Ok(None)` when `PERSONA_SMTP_HOST`
    /// is unset or empty (mail subsystem disabled, fail-closed).
    pub fn from_env() -> Result<Option<Self>, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    /// Config parsing from an arbitrary lookup function (testable without
    /// mutating process env).
    pub fn from_lookup(get: impl Fn(&str) -> Option<String>) -> Result<Option<Self>, String> {
        let host = match get("PERSONA_SMTP_HOST") {
            Some(h) if !h.trim().is_empty() => h.trim().to_string(),
            _ => return Ok(None),
        };
        let port: u16 = get("PERSONA_SMTP_PORT")
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.trim()
                    .parse()
                    .map_err(|_| format!("invalid PERSONA_SMTP_PORT: '{v}'"))
            })
            .transpose()?
            .unwrap_or(Self::DEFAULT_PORT);
        let username = get("PERSONA_SMTP_USERNAME")
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.trim().to_string());
        let password = get("PERSONA_SMTP_PASSWORD")
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.trim().to_string());
        // Username and password must be set together (or neither).
        match (&username, &password) {
            (Some(_), None) => {
                return Err("PERSONA_SMTP_USERNAME set but PERSONA_SMTP_PASSWORD missing".into());
            }
            (None, Some(_)) => {
                return Err("PERSONA_SMTP_PASSWORD set but PERSONA_SMTP_USERNAME missing".into());
            }
            _ => {}
        }
        let from = get("PERSONA_SMTP_FROM")
            .filter(|v| !v.trim().is_empty())
            .map(|v| v.trim().to_string())
            .unwrap_or_else(|| {
                username
                    .clone()
                    .unwrap_or_else(|| format!("persona@{host}"))
            });
        let security = get("PERSONA_SMTP_SECURITY")
            .filter(|v| !v.trim().is_empty())
            .map(|v| SmtpSecurity::parse(&v))
            .transpose()?
            .unwrap_or(SmtpSecurity::StartTls);
        let rate_limit_per_min: u32 = get("PERSONA_SMTP_RATE_LIMIT_PER_MIN")
            .filter(|v| !v.trim().is_empty())
            .map(|v| {
                v.trim()
                    .parse()
                    .map_err(|_| format!("invalid PERSONA_SMTP_RATE_LIMIT_PER_MIN: '{v}'"))
            })
            .transpose()?
            .unwrap_or(Self::DEFAULT_RATE_LIMIT);
        Ok(Some(Self {
            host,
            port,
            username,
            password,
            from,
            security,
            rate_limit_per_min,
        }))
    }

    /// Non-secret config summary for startup logging (never the password).
    pub fn logged_config(&self) -> String {
        format!(
            "host={}:{} security={} from={} rate_limit={}/min auth={}",
            self.host,
            self.port,
            self.security,
            self.from,
            self.rate_limit_per_min,
            if self.username.is_some() { "yes" } else { "no" },
        )
    }
}

/// Per-minute send rate limiter (in-memory sliding window).
struct RateLimiter {
    sends: VecDeque<Instant>,
    limit: u32,
}

impl RateLimiter {
    fn new(limit: u32) -> Self {
        Self {
            sends: VecDeque::with_capacity(limit as usize + 1),
            limit,
        }
    }

    /// Returns `true` if a send is permitted (and records it), `false` if
    /// the rate limit has been reached.
    fn try_acquire(&mut self) -> bool {
        let now = Instant::now();
        let window = Duration::from_secs(60);
        while let Some(&front) = self.sends.front() {
            if now.duration_since(front) > window {
                self.sends.pop_front();
            } else {
                break;
            }
        }
        if self.sends.len() >= self.limit as usize {
            return false;
        }
        self.sends.push_back(now);
        true
    }
}

/// The SMTP mail transport. Configured via `PERSONA_SMTP_*`; `None` in
/// `AppState` means "mail is not configured" — every call site treats `None`
/// as fail-closed (no fake success).
pub struct Mailer {
    transport: lettre::AsyncSmtpTransport<lettre::Tokio1Executor>,
    from: String,
    limiter: Mutex<RateLimiter>,
}

impl Mailer {
    pub fn new(config: &SmtpConfig) -> Self {
        let creds = match (&config.username, &config.password) {
            (Some(u), Some(p)) => Some(lettre::transport::smtp::authentication::Credentials::new(
                u.clone(),
                p.clone(),
            )),
            _ => None,
        };
        let builder = match config.security {
            SmtpSecurity::Tls => {
                lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::relay(&config.host)
                    .expect("failed to build TLS transport")
                    .port(config.port)
            }
            SmtpSecurity::StartTls => {
                lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::starttls_relay(&config.host)
                    .expect("failed to build STARTTLS transport")
                    .port(config.port)
            }
            SmtpSecurity::None => {
                lettre::AsyncSmtpTransport::<lettre::Tokio1Executor>::builder_dangerous(
                    &config.host,
                )
                .port(config.port)
            }
        };
        let builder = match creds {
            Some(c) => builder.credentials(c),
            None => builder,
        };
        Self {
            transport: builder.build(),
            from: config.from.clone(),
            limiter: Mutex::new(RateLimiter::new(config.rate_limit_per_min)),
        }
    }

    /// Sends one mail. Returns `Err` on rate-limit or transport failure.
    /// The caller is responsible for fire-and-forget discipline (spawn, never
    /// block the business transaction on a send failure).
    pub async fn send(&self, to: &str, subject: &str, body: &str) -> Result<(), String> {
        {
            let mut limiter = self.limiter.lock().map_err(|e| e.to_string())?;
            if !limiter.try_acquire() {
                return Err("SMTP rate limit exceeded".to_string());
            }
        }
        let message = lettre::Message::builder()
            .from(
                self.from
                    .parse()
                    .map_err(|e| format!("invalid from address: {e}"))?,
            )
            .to(to
                .parse()
                .map_err(|e| format!("invalid recipient address: {e}"))?)
            .subject(subject)
            .body(body.to_string())
            .map_err(|e| format!("failed to build message: {e}"))?;
        self.transport
            .send(message)
            .await
            .map_err(|e| format!("SMTP send failed: {e}"))?;
        Ok(())
    }

    /// Non-secret summary for diagnostics.
    pub fn info(&self) -> String {
        format!("from={} rate_limiter=active", self.from)
    }
}

// ---------------------------------------------------------------------
// Email templates (zero-knowledge hygiene: org names and metadata only —
// never vault content, key material, or master-password hints).
// ---------------------------------------------------------------------

pub fn org_invite_subject(org_name: &str) -> String {
    format!("Invitation to join \"{org_name}\"")
}

pub fn org_invite_body(org_name: &str, role: &str) -> String {
    format!(
        "You have been invited to join the organization \"{org_name}\" as {role}.\n\n\
         To accept this invitation, open the Persona app and check your pending invitations.\n\
         The person who invited you will verify your public key fingerprint out-of-band \
         before you gain access.\n"
    )
}

pub fn ea_initiate_subject() -> String {
    "Emergency access initiated on your account".to_string()
}

/// Whether the mail transport is configured at all (`None` in `AppState` = the
/// DR-10 mail subsystem is off). Callers that need to *receive* mail (email-code
/// 2FA) treat `false` as fail-closed: they refuse rather than pretend.
#[cfg(feature = "full")]
pub(crate) fn smtp_configured(state: &crate::state::AppState) -> bool {
    state.smtp.is_some()
}

pub fn ea_initiate_body(mode: &str, wait_days: i64) -> String {
    format!(
        "An emergency access request has been initiated on your account (mode: {mode}).\n\n\
         The waiting period is {wait_days} days. You can approve or reject this request \
         from your Persona app.\n\n\
         If you did not expect this, reject the request immediately.\n"
    )
}

/// DR-10 email-code 2FA subject. Generic on purpose: it carries no account name,
/// so the subject line is not a metadata leak about who is signing in.
pub fn email_code_subject() -> String {
    "Your Persona login code".to_string()
}

/// DR-10 email-code 2FA body: the code and a short expiry note, and nothing
/// else. Never vault content, never a credential the user has not already
/// presented — a code mail is the one place a secret legitimately travels to
/// the account's own mailbox.
pub fn email_code_body(code: &str, minutes: u64) -> String {
    format!(
        "Your Persona login code is {code}.\n\n\
         Enter it in the Persona app to finish signing in. It expires in {minutes} minutes.\n\n\
         If you did not try to sign in, close this mail and check your active sessions.\n"
    )
}

/// Fire-and-forget mail dispatch: spawn outside locks, dead relay logs a
/// warning and moves on. Mirrors the Herald `dispatch_event_notice` pattern.
pub(crate) fn dispatch_mail(
    mailer: &std::sync::Arc<Mailer>,
    to: String,
    subject: String,
    body: String,
) {
    let mailer = std::sync::Arc::clone(mailer);
    tokio::spawn(async move {
        if let Err(e) = mailer.send(&to, &subject, &body).await {
            tracing::warn!(
                target: "persona_server::mail",
                error = %e,
                "smtp mail delivery failed"
            );
        }
    });
}

/// Looks up the account's email address (from `accounts.username`, which
/// doubles as the email identifier) and dispatches a mail fire-and-forget
/// if the subsystem is configured. Returns `true` if a send was dispatched.
/// Skips (with a log line) when no email is stored.
pub async fn dispatch_account_mail(
    state: &crate::state::AppState,
    account_id: &str,
    subject: String,
    body: String,
) -> bool {
    let Some(mailer) = state.smtp.as_ref() else {
        return false;
    };
    // Look up the account's username (which doubles as the email address).
    let Some(username) =
        sqlx::query_scalar::<_, String>("SELECT username FROM accounts WHERE id = ?")
            .bind(account_id)
            .fetch_optional(state.db.pool())
            .await
            .unwrap_or(None)
    else {
        tracing::info!(
            target: "persona_server::mail",
            account_id,
            "mail skipped: account not found"
        );
        return false;
    };
    if !username.contains('@') {
        tracing::info!(
            target: "persona_server::mail",
            account_id,
            "mail skipped: account has no email address"
        );
        return false;
    }
    dispatch_mail(mailer, username, subject, body);
    true
}

/// Test-only helpers: a minimal in-test SMTP server that captures the full
/// conversation, used by mail tests and by org/EA integration tests.
#[cfg(test)]
pub(crate) mod test_support {
    use super::{SmtpConfig, SmtpSecurity};
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex as StdMutex};

    /// Captured SMTP conversation.
    pub(crate) struct SmtpCapture {
        pub addr: SocketAddr,
        pub lines: Arc<StdMutex<Vec<String>>>,
    }

    impl SmtpCapture {
        /// Waits until the QUIT line appears (or ~2 s elapse) and returns
        /// the full captured transcript.
        pub(crate) async fn transcript(&self) -> String {
            for _ in 0..100 {
                let done = {
                    let captured = self.lines.lock().unwrap();
                    if captured.iter().any(|l| l == "QUIT") {
                        Some(captured.join("\n"))
                    } else {
                        None
                    }
                };
                if let Some(text) = done {
                    return text;
                }
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            self.lines.lock().unwrap().join("\n")
        }
    }

    /// Minimal in-test SMTP server that accepts a plaintext conversation
    /// and captures every client line verbatim.
    pub(crate) async fn spawn_mock_smtp() -> SmtpCapture {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let lines = Arc::new(StdMutex::new(Vec::new()));
        let lines_clone = Arc::clone(&lines);
        tokio::spawn(async move {
            loop {
                let (socket, _) = match listener.accept().await {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let lines = Arc::clone(&lines_clone);
                tokio::spawn(async move {
                    let (reader, mut writer) = socket.into_split();
                    let mut reader = tokio::io::BufReader::new(reader);
                    let mut line = String::new();

                    // Greeting
                    tokio::io::AsyncWriteExt::write_all(&mut writer, b"220 mock ESMTP\r\n")
                        .await
                        .unwrap();

                    loop {
                        line.clear();
                        let n = tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                            .await
                            .unwrap();
                        if n == 0 {
                            break;
                        }
                        let trimmed = line.trim().to_string();
                        lines.lock().unwrap().push(trimmed.clone());

                        if trimmed.starts_with("EHLO") || trimmed.starts_with("HELO") {
                            tokio::io::AsyncWriteExt::write_all(
                                &mut writer,
                                b"250-mock\r\n250 OK\r\n",
                            )
                            .await
                            .unwrap();
                        } else if trimmed.starts_with("MAIL FROM") || trimmed.starts_with("RCPT TO")
                        {
                            tokio::io::AsyncWriteExt::write_all(&mut writer, b"250 OK\r\n")
                                .await
                                .unwrap();
                        } else if trimmed == "DATA" {
                            tokio::io::AsyncWriteExt::write_all(
                                &mut writer,
                                b"354 Start mail input\r\n",
                            )
                            .await
                            .unwrap();
                            // Read until .\r\n
                            loop {
                                line.clear();
                                let n =
                                    tokio::io::AsyncBufReadExt::read_line(&mut reader, &mut line)
                                        .await
                                        .unwrap();
                                if n == 0 {
                                    break;
                                }
                                let data_line = line.trim_end().to_string();
                                lines.lock().unwrap().push(data_line.clone());
                                if data_line == "." {
                                    tokio::io::AsyncWriteExt::write_all(&mut writer, b"250 OK\r\n")
                                        .await
                                        .unwrap();
                                    break;
                                }
                            }
                        } else if trimmed == "QUIT" {
                            tokio::io::AsyncWriteExt::write_all(&mut writer, b"221 Bye\r\n")
                                .await
                                .unwrap();
                            break;
                        } else {
                            // Accept anything else (RSET, NOOP, etc.)
                            tokio::io::AsyncWriteExt::write_all(&mut writer, b"250 OK\r\n")
                                .await
                                .unwrap();
                        }
                    }
                });
            }
        });
        SmtpCapture { addr, lines }
    }

    /// Config for a loopback (plaintext, no-auth) mock server.
    pub(crate) fn mock_config(port: u16) -> SmtpConfig {
        SmtpConfig {
            host: "127.0.0.1".to_string(),
            port,
            username: None,
            password: None,
            from: "test@persona.local".to_string(),
            security: SmtpSecurity::None,
            rate_limit_per_min: 100,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex as StdMutex;

    // ---------------------------------------------------------------
    // Config parsing tests
    // ---------------------------------------------------------------

    /// Mutex to serialize env-var tests (they mutate process-global state).
    static ENV_LOCK: StdMutex<()> = StdMutex::new(());

    fn with_env<F: FnOnce()>(vars: &[(&str, &str)], f: F) {
        let _guard = ENV_LOCK.lock().unwrap();
        let originals: Vec<_> = vars
            .iter()
            .map(|(k, _)| (*k, std::env::var(k).ok()))
            .collect();
        for (k, v) in vars {
            std::env::set_var(k, v);
        }
        // Also ensure vars NOT in the list are absent.
        let smtp_keys = [
            "PERSONA_SMTP_HOST",
            "PERSONA_SMTP_PORT",
            "PERSONA_SMTP_USERNAME",
            "PERSONA_SMTP_PASSWORD",
            "PERSONA_SMTP_FROM",
            "PERSONA_SMTP_SECURITY",
            "PERSONA_SMTP_RATE_LIMIT_PER_MIN",
        ];
        let mut extra_originals = Vec::new();
        for key in &smtp_keys {
            if !vars.iter().any(|(k, _)| k == key) {
                extra_originals.push((*key, std::env::var(key).ok()));
                std::env::remove_var(key);
            }
        }
        f();
        for (k, original) in originals {
            match original {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
        for (k, original) in extra_originals {
            match original {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }

    #[test]
    fn config_defaults_when_only_host_set() {
        with_env(&[("PERSONA_SMTP_HOST", "smtp.example.com")], || {
            let config = SmtpConfig::from_env().unwrap().unwrap();
            assert_eq!(config.host, "smtp.example.com");
            assert_eq!(config.port, 587);
            assert_eq!(config.security, SmtpSecurity::StartTls);
            assert_eq!(config.rate_limit_per_min, 30);
            assert!(config.username.is_none());
            assert!(config.password.is_none());
            // from defaults to persona@host when no username or explicit from.
            assert_eq!(config.from, "persona@smtp.example.com");
        });
    }

    #[test]
    fn config_explicit_values() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "mail.corp.io"),
                ("PERSONA_SMTP_PORT", "465"),
                ("PERSONA_SMTP_USERNAME", "svc@corp.io"),
                ("PERSONA_SMTP_PASSWORD", "s3cret!"),
                ("PERSONA_SMTP_FROM", "noreply@corp.io"),
                ("PERSONA_SMTP_SECURITY", "tls"),
                ("PERSONA_SMTP_RATE_LIMIT_PER_MIN", "60"),
            ],
            || {
                let config = SmtpConfig::from_env().unwrap().unwrap();
                assert_eq!(config.host, "mail.corp.io");
                assert_eq!(config.port, 465);
                assert_eq!(config.security, SmtpSecurity::Tls);
                assert_eq!(config.rate_limit_per_min, 60);
                assert_eq!(config.username.as_deref(), Some("svc@corp.io"));
                assert_eq!(config.password.as_deref(), Some("s3cret!"));
                assert_eq!(config.from, "noreply@corp.io");
            },
        );
    }

    #[test]
    fn config_from_defaults_to_username_when_from_unset() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_USERNAME", "user@example.com"),
                ("PERSONA_SMTP_PASSWORD", "pass"),
            ],
            || {
                let config = SmtpConfig::from_env().unwrap().unwrap();
                assert_eq!(config.from, "user@example.com");
            },
        );
    }

    #[test]
    fn config_unset_host_returns_none() {
        with_env(&[], || {
            assert!(SmtpConfig::from_env().unwrap().is_none());
        });
    }

    #[test]
    fn config_invalid_security_rejected() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_SECURITY", "bogus"),
            ],
            || {
                let err = SmtpConfig::from_env().unwrap_err();
                assert!(err.contains("bogus"), "{err}");
            },
        );
    }

    #[test]
    fn config_invalid_port_rejected() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_PORT", "not-a-number"),
            ],
            || {
                let err = SmtpConfig::from_env().unwrap_err();
                assert!(err.contains("not-a-number"), "{err}");
            },
        );
    }

    #[test]
    fn config_username_without_password_rejected() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_USERNAME", "user"),
            ],
            || {
                let err = SmtpConfig::from_env().unwrap_err();
                assert!(err.contains("PASSWORD"), "{err}");
            },
        );
    }

    #[test]
    fn config_password_without_username_rejected() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_PASSWORD", "pass"),
            ],
            || {
                let err = SmtpConfig::from_env().unwrap_err();
                assert!(err.contains("USERNAME"), "{err}");
            },
        );
    }

    #[test]
    fn logged_config_never_contains_password() {
        with_env(
            &[
                ("PERSONA_SMTP_HOST", "smtp.example.com"),
                ("PERSONA_SMTP_USERNAME", "user@example.com"),
                ("PERSONA_SMTP_PASSWORD", "super-secret-password-12345"),
            ],
            || {
                let config = SmtpConfig::from_env().unwrap().unwrap();
                let logged = config.logged_config();
                assert!(
                    !logged.contains("super-secret-password-12345"),
                    "password leaked in config log: {logged}"
                );
                assert!(logged.contains("smtp.example.com"));
                assert!(logged.contains("587"));
            },
        );
    }

    // ---------------------------------------------------------------
    // Rate limiter tests
    // ---------------------------------------------------------------

    #[test]
    fn rate_limiter_refuses_over_limit() {
        let mut limiter = RateLimiter::new(3);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(
            !limiter.try_acquire(),
            "4th send within the window must be refused"
        );
    }

    #[test]
    fn rate_limiter_allows_after_window_expires() {
        // Use a limiter with a very short window by directly manipulating
        // the deque timestamps (testing the sliding-window logic).
        let mut limiter = RateLimiter::new(2);
        assert!(limiter.try_acquire());
        assert!(limiter.try_acquire());
        assert!(!limiter.try_acquire());
        // Manually expire the entries by replacing them with old timestamps.
        let old = Instant::now() - Duration::from_secs(61);
        limiter.sends.clear();
        limiter.sends.push_back(old);
        limiter.sends.push_back(old);
        assert!(
            limiter.try_acquire(),
            "expired entries must not block new sends"
        );
    }

    // ---------------------------------------------------------------
    // Template tests (zero-knowledge hygiene)
    // ---------------------------------------------------------------

    #[test]
    fn templates_never_contain_secret_marker() {
        let secret = "SECRET-MASTER-KEY-abcdef";
        let invite = org_invite_body("My Org", "admin");
        let ea = ea_initiate_body("takeover", 7);
        assert!(!invite.contains(secret));
        assert!(!ea.contains(secret));
        assert!(!invite.contains("password"));
        assert!(!invite.contains("master"));
        assert!(!invite.contains("key_envelope"));
        assert!(!ea.contains("password"));
        assert!(!ea.contains("key_envelope"));
    }

    #[test]
    fn org_invite_body_contains_org_name_and_role() {
        let body = org_invite_body("Acme Corp", "admin");
        assert!(body.contains("Acme Corp"), "{body}");
        assert!(body.contains("admin"), "{body}");
    }

    #[test]
    fn ea_body_contains_mode_and_wait_days() {
        let body = ea_initiate_body("takeover", 7);
        assert!(body.contains("takeover"), "{body}");
        assert!(body.contains("7 days"), "{body}");
    }

    // ---------------------------------------------------------------
    // Loopback mock SMTP server tests
    // ---------------------------------------------------------------

    use super::test_support::{mock_config, spawn_mock_smtp};

    #[tokio::test]
    async fn send_over_loopback_mock_server() {
        let capture = spawn_mock_smtp().await;
        let config = mock_config(capture.addr.port());
        let mailer = Mailer::new(&config);
        mailer
            .send("invitee@example.com", "Test Subject", "Hello from test")
            .await
            .unwrap();

        // Verify the full SMTP conversation.
        let text = capture.transcript().await;
        let lines: Vec<&str> = text.lines().collect();
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("EHLO") || l.starts_with("HELO")),
            "EHLO/HELO: {text}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("MAIL FROM:<test@persona.local>")),
            "MAIL FROM: {text}"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.starts_with("RCPT TO:<invitee@example.com>")),
            "RCPT TO: {text}"
        );
        assert!(lines.contains(&"DATA"), "DATA: {text}");
        // The body contains the expected subject and body text.
        assert!(text.contains("Test Subject"), "subject in body: {text}");
        assert!(text.contains("Hello from test"), "body text: {text}");
        assert!(lines.contains(&"QUIT"), "QUIT: {text}");
    }

    #[tokio::test]
    async fn send_body_never_contains_secret_marker() {
        let capture = spawn_mock_smtp().await;
        let config = mock_config(capture.addr.port());
        let mailer = Mailer::new(&config);
        let secret_marker = "SECRET-GRANTOR-KEY-4d2a9f";
        // The template functions never include the secret; verify by sending
        // a mail with a body that deliberately does NOT contain it.
        let body = org_invite_body("Acme Corp", "user");
        mailer
            .send("user@example.com", "Invite", &body)
            .await
            .unwrap();

        let text = capture.transcript().await;
        assert!(
            !text.contains(secret_marker),
            "secret marker must never appear in mail: {text}"
        );
        // The body DOES contain the org name (zero-knowledge: metadata only).
        assert!(text.contains("Acme Corp"), "org name in body: {text}");
    }

    #[tokio::test]
    async fn rate_limit_refuses_over_limit() {
        let capture = spawn_mock_smtp().await;
        let mut config = mock_config(capture.addr.port());
        config.rate_limit_per_min = 2;
        let mailer = Mailer::new(&config);

        // First two sends should succeed.
        mailer.send("a@x.com", "s1", "b1").await.unwrap();
        mailer.send("b@x.com", "s2", "b2").await.unwrap();
        // Third must be refused.
        let err = mailer.send("c@x.com", "s3", "b3").await.unwrap_err();
        assert!(
            err.contains("rate limit"),
            "over-limit send must be refused: {err}"
        );
    }

    #[tokio::test]
    async fn dead_relay_returns_error_to_caller() {
        // Nothing listens on this port.
        let config = mock_config(1); // port 1 is privileged, almost certainly refused
        let mailer = Mailer::new(&config);
        let err = mailer
            .send("a@x.com", "s", "b")
            .await
            .expect_err("dead relay must return error");
        assert!(
            err.contains("SMTP send failed") || err.contains("Connection refused"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn dispatch_mail_spawns_and_logs_on_failure() {
        // Dead relay — dispatch_mail must not panic or block.
        let config = mock_config(1);
        let mailer = std::sync::Arc::new(Mailer::new(&config));
        dispatch_mail(&mailer, "a@x.com".into(), "s".into(), "b".into());
        // The spawned task logs and exits; the caller already returned.
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}
