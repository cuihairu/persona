//! Desktop approval registry: one primitive for both approval surfaces.
//!
//! The embedded SSH agent (`DesktopApprovalHandler`, prompts arriving as
//! `persona://ssh-approval`, answered by `ssh_approval_respond`) and the
//! bridge passkey/credential consent server (`passkey_bridge`, prompts as
//! `persona://passkey-approval`, answered by `passkey_approval_respond`)
//! share the same register → emit → wait contract through
//! [`ApprovalRegistry`]. Each request is minted a kind-namespaced id
//! (`ssh-N` / `passkey-N`), so the two request kinds stay distinguishable:
//! an id minted for one surface can never be answered through the other
//! surface's respond command. [`ApprovalRegistry::resolve`] removes the
//! entry before delivering — unknown, stale, duplicate, and cross-kind
//! ids are all misses that approve nothing. Unanswered requests deny
//! uniformly: an expired deadline and a dropped responder (cancel / app
//! teardown / stop-path discard) are both refusals.

use crate::types::SshApprovalRequest;
use async_trait::async_trait;
use persona_ssh_agent::ApprovalHandler;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::{Emitter, Runtime};

/// Which desktop approval surface a request belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalKind {
    /// Embedded SSH agent signing confirmations.
    Ssh,
    /// Bridge passkey / credential consent ceremonies.
    Passkey,
}

impl ApprovalKind {
    /// Id namespace of this kind: request ids are minted as `{prefix}{n}`
    /// and [`ApprovalRegistry::resolve`] only accepts ids carrying the
    /// resolving kind's prefix.
    fn id_prefix(self) -> &'static str {
        match self {
            Self::Ssh => "ssh-",
            Self::Passkey => "passkey-",
        }
    }
}

/// How a registered request settled. [`ApprovalOutcome::Denied`] covers an
/// explicit `false` answer, a dropped responder (cancel / teardown), and the
/// deny-shaped paths a caller maps emit failures to; [`ApprovalOutcome::
/// TimedOut`] is the deadline. Both are refusals — the split only exists for
/// callers that report a distinct reason on the wire (the bridge answers
/// `"timeout"`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ApprovalOutcome {
    Allowed,
    Denied,
    TimedOut,
}

/// Unified pending-approval registry (written by the two approval surfaces,
/// drained by the respond commands). Cloned handles share one map.
#[derive(Clone)]
pub struct ApprovalRegistry {
    pending: Arc<Mutex<HashMap<String, tokio::sync::oneshot::Sender<bool>>>>,
    next_ssh_id: Arc<AtomicU64>,
    next_passkey_id: Arc<AtomicU64>,
}

impl Default for ApprovalRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl ApprovalRegistry {
    pub fn new() -> Self {
        Self {
            pending: Arc::new(Mutex::new(HashMap::new())),
            next_ssh_id: Arc::new(AtomicU64::new(1)),
            next_passkey_id: Arc::new(AtomicU64::new(1)),
        }
    }

    /// Mint the next kind-namespaced id (per-kind counters: ids never
    /// repeat in-process, so a stale id can never collide with a live one).
    fn mint_id(&self, kind: ApprovalKind) -> String {
        let n = match kind {
            ApprovalKind::Ssh => self.next_ssh_id.fetch_add(1, Ordering::SeqCst),
            ApprovalKind::Passkey => self.next_passkey_id.fetch_add(1, Ordering::SeqCst),
        };
        format!("{}{}", kind.id_prefix(), n)
    }

    /// Register a request for `kind`, hand the minted id to `emit` (which
    /// must deliver the request to the frontend), and await the single
    /// answer under `timeout`.
    ///
    /// Refusals are uniform: an expired deadline and a dropped responder
    /// (frontend teardown / stop-path discard) both resolve to a refusal
    /// outcome, and the dead entry is removed from the map. An emit failure
    /// removes the entry too and surfaces as `Err`.
    pub async fn request(
        &self,
        kind: ApprovalKind,
        timeout: Duration,
        emit: impl FnOnce(&str) -> anyhow::Result<()>,
    ) -> anyhow::Result<ApprovalOutcome> {
        let request_id = self.mint_id(kind);
        let (tx, rx) = tokio::sync::oneshot::channel();

        {
            let mut map = self
                .pending
                .lock()
                .map_err(|_| anyhow::anyhow!("approval map poisoned"))?;
            map.insert(request_id.clone(), tx);
        }
        if let Err(e) = emit(&request_id) {
            if let Ok(mut map) = self.pending.lock() {
                map.remove(&request_id);
            }
            return Err(e);
        }

        // Abandoned UI / app exit must resolve instead of hanging the
        // requester.
        match tokio::time::timeout(timeout, rx).await {
            Ok(Ok(true)) => Ok(ApprovalOutcome::Allowed),
            // explicit deny, dropped responder — both refuse
            Ok(Ok(false)) | Ok(Err(_)) => Ok(ApprovalOutcome::Denied),
            Err(_elapsed) => {
                if let Ok(mut map) = self.pending.lock() {
                    map.remove(&request_id);
                }
                tracing::warn!("{kind:?} approval {request_id} timed out; denying");
                Ok(ApprovalOutcome::TimedOut)
            }
        }
    }

    /// Answer a pending request from the frontend. Exactly-once: the entry
    /// is removed before delivering, so unknown, stale, duplicate, and
    /// cross-kind ids all report `false` and approve nothing.
    pub fn resolve(&self, kind: ApprovalKind, request_id: &str, allow: bool) -> bool {
        if !request_id.starts_with(kind.id_prefix()) {
            return false;
        }
        let sender = self
            .pending
            .lock()
            .ok()
            .and_then(|mut map| map.remove(request_id));
        match sender {
            Some(tx) => tx.send(allow).is_ok(),
            None => false,
        }
    }

    /// Drop every pending request of one kind without answering (stop
    /// paths); the waiters see the dropped channel and refuse.
    pub fn discard_kind(&self, kind: ApprovalKind) {
        if let Ok(mut map) = self.pending.lock() {
            map.retain(|id, _| !id.starts_with(kind.id_prefix()));
        }
    }

    /// Live ids of one kind (tests assert registry state through this).
    #[cfg(test)]
    pub(crate) fn pending_ids(&self) -> Vec<String> {
        let mut ids = self
            .pending
            .lock()
            .map(|map| map.keys().cloned().collect::<Vec<_>>())
            .unwrap_or_default();
        ids.sort();
        ids
    }

    /// Plant a pre-minted id (tests drive the respond commands without a
    /// live approval surface).
    #[cfg(test)]
    pub(crate) fn insert_for_test(
        &self,
        kind: ApprovalKind,
        request_id: &str,
    ) -> tokio::sync::oneshot::Receiver<bool> {
        debug_assert!(
            request_id.starts_with(kind.id_prefix()),
            "planted ids must carry their kind's namespace"
        );
        let (tx, rx) = tokio::sync::oneshot::channel();
        if let Ok(mut map) = self.pending.lock() {
            map.insert(request_id.to_string(), tx);
        }
        rx
    }
}

/// Default how-long-a pending approval may sit unanswered before auto-denial.
pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(120);

/// Emit-and-wait approval handler for the embedded SSH agent, on the shared
/// [`ApprovalRegistry`].
pub struct DesktopApprovalHandler<R: Runtime> {
    app: tauri::AppHandle<R>,
    registry: ApprovalRegistry,
    timeout: Duration,
}

impl<R: Runtime> DesktopApprovalHandler<R> {
    pub fn new(app: tauri::AppHandle<R>, registry: ApprovalRegistry) -> Self {
        Self {
            app,
            registry,
            timeout: APPROVAL_TIMEOUT,
        }
    }

    /// Override the answer deadline (unit tests use a short one).
    #[cfg(test)]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn emit_request(
        &self,
        request_id: &str,
        request: &persona_ssh_agent::ApprovalRequest,
    ) -> anyhow::Result<()> {
        let payload = SshApprovalRequest {
            request_id: request_id.to_string(),
            key_id: request.key_id.clone(),
            fingerprint: request.fingerprint.clone(),
            operation: request.operation.clone(),
            peer: request.peer.clone(),
            reason: request.reason.clone(),
        };
        self.app
            .emit("persona://ssh-approval", &payload)
            .map_err(|e| anyhow::anyhow!("failed to emit approval event: {e}"))
    }
}

#[async_trait]
impl<R: Runtime> ApprovalHandler for DesktopApprovalHandler<R> {
    async fn confirm(&self, request: &persona_ssh_agent::ApprovalRequest) -> anyhow::Result<bool> {
        let outcome = self
            .registry
            .request(ApprovalKind::Ssh, self.timeout, |id| {
                self.emit_request(id, request)
            })
            .await?;
        Ok(matches!(outcome, ApprovalOutcome::Allowed))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use persona_ssh_agent::ApprovalRequest;

    fn sample_request() -> ApprovalRequest {
        ApprovalRequest {
            key_id: "key-1".to_string(),
            fingerprint: "SHA256:abcd".to_string(),
            operation: "sign".to_string(),
            peer: Some("example.com".to_string()),
            reason: "policy".to_string(),
            prompt: "allow?".to_string(),
        }
    }

    fn mock_handler(
        registry: ApprovalRegistry,
        timeout: Duration,
    ) -> DesktopApprovalHandler<tauri::test::MockRuntime> {
        let app = tauri::test::mock_app();
        DesktopApprovalHandler::new(app.handle().clone(), registry).with_timeout(timeout)
    }

    /// Wait until the registry holds exactly one pending id and return it.
    async fn wait_single_pending(registry: &ApprovalRegistry) -> String {
        for _ in 0..200 {
            let ids = registry.pending_ids();
            if ids.len() == 1 {
                return ids.into_iter().next().unwrap();
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("request never registered a single pending id");
    }

    // The two request kinds are distinguishable: an id minted for one
    // surface cannot be answered through the other surface, and the refused
    // answer leaves the request pending for its own surface.
    #[tokio::test]
    async fn cross_kind_answers_are_refused_and_the_request_survives() {
        let registry = ApprovalRegistry::new();
        let waiter = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .request(ApprovalKind::Ssh, Duration::from_secs(5), |_| Ok(()))
                    .await
            })
        };
        let id = wait_single_pending(&registry).await;
        assert!(id.starts_with("ssh-"), "ssh ids carry the ssh namespace");

        assert!(
            !registry.resolve(ApprovalKind::Passkey, &id, true),
            "passkey surface must refuse an ssh id"
        );
        assert_eq!(
            registry.pending_ids(),
            vec![id.clone()],
            "refused answer must leave the request pending"
        );

        assert!(
            !registry.resolve(ApprovalKind::Ssh, &format!("passkey-{}", &id[4..]), true),
            "an id claiming the other namespace must miss"
        );

        assert!(registry.resolve(ApprovalKind::Ssh, &id, true));
        assert!(matches!(
            waiter.await.unwrap().unwrap(),
            ApprovalOutcome::Allowed
        ));
    }

    #[tokio::test]
    async fn passkey_requests_are_equally_kind_gated() {
        let registry = ApprovalRegistry::new();
        let waiter = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .request(ApprovalKind::Passkey, Duration::from_secs(5), |_| Ok(()))
                    .await
            })
        };
        let id = wait_single_pending(&registry).await;
        assert!(id.starts_with("passkey-"));

        assert!(!registry.resolve(ApprovalKind::Ssh, &id, true));
        assert_eq!(registry.pending_ids(), vec![id.clone()]);

        assert!(registry.resolve(ApprovalKind::Passkey, &id, false));
        assert!(matches!(
            waiter.await.unwrap().unwrap(),
            ApprovalOutcome::Denied
        ));
    }

    // Every request is consumed exactly once: the answering remove wins,
    // any later resolve is a miss.
    #[tokio::test]
    async fn each_request_is_consumed_exactly_once() {
        let registry = ApprovalRegistry::new();
        let waiter = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .request(ApprovalKind::Ssh, Duration::from_secs(5), |_| Ok(()))
                    .await
            })
        };
        let id = wait_single_pending(&registry).await;

        assert!(registry.resolve(ApprovalKind::Ssh, &id, true));
        assert!(matches!(
            waiter.await.unwrap().unwrap(),
            ApprovalOutcome::Allowed
        ));
        assert!(registry.pending_ids().is_empty());
        assert!(
            !registry.resolve(ApprovalKind::Ssh, &id, true),
            "double answer must not re-deliver"
        );
    }

    // Timeout and cancel (stop-path discard = dropped responder) deny
    // uniformly, and both leave no dead entry behind.
    #[tokio::test]
    async fn timeout_and_cancel_both_deny_and_clean() {
        let registry = ApprovalRegistry::new();

        let waiter = {
            let registry = registry.clone();
            tokio::spawn(async move {
                registry
                    .request(ApprovalKind::Ssh, Duration::from_secs(5), |_| Ok(()))
                    .await
            })
        };
        wait_single_pending(&registry).await;
        registry.discard_kind(ApprovalKind::Ssh);
        assert!(matches!(
            waiter.await.unwrap().unwrap(),
            ApprovalOutcome::Denied
        ));
        assert!(registry.pending_ids().is_empty());

        let outcome = registry
            .request(ApprovalKind::Ssh, Duration::from_millis(50), |_| Ok(()))
            .await
            .unwrap();
        assert!(matches!(outcome, ApprovalOutcome::TimedOut));
        assert!(
            registry.pending_ids().is_empty(),
            "timed-out request must be removed from the map"
        );
    }

    #[tokio::test]
    async fn ids_are_namespaced_per_kind_with_independent_counters() {
        let registry = ApprovalRegistry::new();
        let seen: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));

        let mut captures = Vec::new();
        for kind in [ApprovalKind::Ssh, ApprovalKind::Passkey, ApprovalKind::Ssh] {
            let seen = seen.clone();
            let outcome = registry
                .request(kind, Duration::from_millis(30), move |id| {
                    seen.lock().unwrap().push(id.to_string());
                    Ok(())
                })
                .await
                .unwrap();
            assert!(matches!(outcome, ApprovalOutcome::TimedOut));
            captures.push(kind);
        }

        let ids = seen.lock().unwrap().clone();
        assert_eq!(ids, vec!["ssh-1", "passkey-1", "ssh-2"]);
        assert_eq!(captures.len(), 3);
    }

    #[test]
    fn resolve_rejects_foreign_and_unknown_ids() {
        let registry = ApprovalRegistry::new();
        assert!(
            !registry.resolve(ApprovalKind::Ssh, "passkey-1", true),
            "passkey id refused on the ssh surface"
        );
        assert!(
            !registry.resolve(ApprovalKind::Passkey, "ssh-1", true),
            "ssh id refused on the passkey surface"
        );
        assert!(!registry.resolve(ApprovalKind::Ssh, "ghost", true));
    }

    // The SSH handler rides the shared registry end to end.
    #[tokio::test]
    async fn confirm_denies_after_timeout_and_cleans_registry() {
        let registry = ApprovalRegistry::new();
        let handler = mock_handler(registry.clone(), Duration::from_millis(50));

        let allowed = handler.confirm(&sample_request()).await.unwrap();

        assert!(!allowed, "timeout must deny");
        assert!(
            registry.pending_ids().is_empty(),
            "timed-out request must be removed from the map"
        );
    }

    #[tokio::test]
    async fn confirm_returns_frontend_answer() {
        let registry = ApprovalRegistry::new();
        let handler = mock_handler(registry.clone(), Duration::from_secs(5));

        // Answer the request from "the frontend" once it appears in the map.
        let waiter = {
            let registry = registry.clone();
            tokio::spawn(async move {
                loop {
                    let ids = registry.pending_ids();
                    if let Some(id) = ids.into_iter().next() {
                        assert!(registry.resolve(ApprovalKind::Ssh, &id, true));
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
        };

        let allowed = handler.confirm(&sample_request()).await.unwrap();
        waiter.await.unwrap();
        assert!(allowed, "frontend allow must reach the agent");
    }
}
