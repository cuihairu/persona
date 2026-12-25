//! Server repositories: centralized SQL access with engine-aware dialects (MT-DB-001).

mod auth;
mod backups;
mod email_2fa;
mod emergency_access;
mod events;
mod nm;
mod notification_tickets;
mod oidc;
mod oplog;
mod org_api_keys;
mod org_scim_tokens;
mod pairing;
mod second_factor;
mod sends;
mod sync;
mod totp_2fa;

pub use auth::AuthRepository;
pub use backups::{BackupInsert, BackupRow, BackupsRepository};
pub use email_2fa::{EmailOtpRepository, EmailTwoFactorRow, MAX_EMAIL_OTP_ATTEMPTS};
pub use emergency_access::{EmergencyAccessRepository, EmergencyAccessRow, EmergencyAccessWrite};
pub use events::{EventFilters, EventsRepository, NewAuditEvent};
pub use nm::{NmAlertRow, NmRepository};
pub use notification_tickets::NotificationTicketsRepository;
pub use oidc::OidcRepository;
pub use oplog::{NewOp, OplogRepository};
pub use org_api_keys::{OrgApiKeyRow, OrgApiKeyWrite, OrgApiKeysRepository};
pub use org_scim_tokens::{OrgScimTokenRow, OrgScimTokensRepository};
pub use pairing::{PairingMessageRow, PairingRepository};
pub use second_factor::{SecondFactorRepository, SecondFactorRow, KIND_DUO, KIND_YUBIKEY};
pub use sends::{SendRow, SendWrite, SendsRepository};
pub use sync::{PutSnapshotOutcome, SyncRepository};
pub use totp_2fa::{MfaTicketsRepository, TotpRepository, TotpRow};
