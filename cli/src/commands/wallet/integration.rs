use super::commands::{handle_wallet_with, init_wallet_repository, resolve_default_identity_id};

use super::*;

use crate::config::CliConfig;

use crate::utils::prompt::scripted::{FailOn, PromptKind, ScriptedUi};

use persona_core::models::wallet::BlockchainNetwork;

use std::sync::Mutex;

use tempfile::TempDir;

/// Serializes env mutations against the bridge, service and switch tests.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn lock_process_env() -> (
    std::sync::MutexGuard<'static, ()>,
    std::sync::MutexGuard<'static, ()>,
) {
    (
        crate::commands::bridge::tests::ENV_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner()),
        ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner()),
    )
}

fn config_for(dir: &TempDir) -> CliConfig {
    let mut config = CliConfig::default();
    config.workspace.path = dir.path().to_path_buf();
    config
}

/// Wallet rows reference `identities(id)` via foreign key, so seed one.
async fn seed_identity(dir: &TempDir, name: &str) {
    seed_identity_get_id(dir, name).await;
}

/// Same as [`seed_identity`] but returns the new identity's id.
async fn seed_identity_get_id(dir: &TempDir, name: &str) -> uuid::Uuid {
    use persona_core::models::{Identity, IdentityType};
    use persona_core::storage::IdentityRepository;
    use persona_core::Repository;
    let db = Database::from_file(dir.path().join("identities.db"))
        .await
        .unwrap();
    db.migrate().await.unwrap();
    let identity = Identity::new(name.to_string(), IdentityType::Personal);
    let id = identity.id;
    IdentityRepository::new(db).create(&identity).await.unwrap();
    id
}

/// Insert a wallet directly, bypassing the command layer.
async fn insert_wallet(config: &CliConfig, wallet: &CryptoWallet) {
    let repo = init_wallet_repository(config).await.unwrap();
    repo.create(wallet).await.unwrap();
}

fn generate_args(name: &str, network: &str, hd: bool, address_count: usize) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Generate {
            name: name.to_string(),
            description: None,
            network: network.to_string(),
            hd,
            bip_version: 44,
            account: 1,
            address_count,
        },
    }
}

fn import_args(format: &str, data: &str, name: Option<&str>) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Import {
            format: format.to_string(),
            data: data.to_string(),
            name: name.map(String::from),
        },
    }
}

fn export_args(
    identifier: &str,
    format: &str,
    include_private: bool,
    output: Option<&str>,
) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Export {
            wallet_identifier: identifier.to_string(),
            format: format.to_string(),
            include_private,
            output: output.map(String::from),
        },
    }
}

fn show_args(identifier: &str) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Show {
            wallet_identifier: identifier.to_string(),
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn tx_args(
    identifier: &str,
    to: &str,
    amount: &str,
    fee: &str,
    gas_price: Option<&str>,
    gas_limit: Option<u64>,
    nonce: Option<u64>,
    memo: Option<&str>,
    sign: bool,
) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::CreateTransaction {
            wallet_identifier: identifier.to_string(),
            to: to.to_string(),
            amount: amount.to_string(),
            fee: fee.to_string(),
            gas_price: gas_price.map(String::from),
            gas_limit,
            nonce,
            memo: memo.map(String::from),
            sign,
            confirm_poisoning_check: false,
            broadcast: false,
            expires_in: None,
        },
    }
}

fn list_tx_args(identifier: &str) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::ListTransactions {
            wallet_identifier: identifier.to_string(),
            pending: false,
            signed: false,
            broadcast: false,
        },
    }
}

#[allow(clippy::too_many_arguments)]
fn create_args(
    name: &str,
    network: &str,
    wallet_type: &str,
    watch_only: bool,
    xpub: Option<&str>,
    security_level: Option<&str>,
    description: Option<&str>,
) -> WalletArgs {
    WalletArgs {
        command: WalletCommand::Create {
            name: name.to_string(),
            description: description.map(String::from),
            network: network.to_string(),
            wallet_type: wallet_type.to_string(),
            bip_version: None,
            address_count: None,
            watch_only,
            xpub: xpub.map(String::from),
            security_level: security_level.map(String::from),
            mnemonic: None,
            private_key: None,
            derivation_path: None,
        },
    }
}

const PSBT_INPUTS_JSON: &str = r#"[
        {"txid":"1111111111111111111111111111111111111111111111111111111111111111","vout":0,"amount":"100000"},
        {"txid":"2222222222222222222222222222222222222222222222222222222222222222","vout":1,"amount":"200000"}
    ]"#;

mod lifecycle;
mod password;
mod psbt;
mod signing;
mod sparse;
mod transactions;
mod transfer;
mod validation;
