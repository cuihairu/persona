//! Composition root. Only the selected operation receives its required credentials.
use super::secrets::access;
use crate::config::CliConfig;
use anyhow::Result;
pub use persona_automation::AiArgs;
use persona_automation::{chatgpt, prepare, Action};

impl From<chatgpt::Grant> for access::Grant {
    fn from(g: chatgpt::Grant) -> Self {
        Self {
            account: access::Registration {
                client_id: g.account.client_id,
                subject: g.account.subject,
            },
            access_token: g.access_token,
            refresh_token: g.refresh_token,
            permissions: g.permissions,
            expires_at: g.expires_at,
        }
    }
}

pub async fn execute(args: AiArgs, config: &CliConfig) -> Result<()> {
    match prepare(args)? {
        Action::Listed => Ok(()),
        Action::Keys { specs, client } => {
            let keys = access::api_keys(config, &specs).await?;
            client.launch(keys).await
        }
        Action::Plan {
            identity,
            credential,
            client,
        } => {
            let token = access::access_token(
                config,
                identity,
                credential,
                chatgpt::REQUIRED_SCOPES,
                |account, refresh, permissions| async move {
                    let account = chatgpt::Registration {
                        client_id: account.client_id,
                        subject: account.subject,
                    };
                    chatgpt::refresh(credential, account, &refresh, permissions)
                        .await
                        .map(Into::into)
                },
            )
            .await?;
            client.launch(vec![("ACCESS_TOKEN".into(), token)]).await
        }
        Action::Login {
            identity,
            credential,
        } => {
            let target = access::login_target(config, &identity, credential).await?;
            let account = target.registration().map(|r| chatgpt::Registration {
                client_id: r.client_id.clone(),
                subject: r.subject.clone(),
            });
            let grant = chatgpt::login(account.as_ref()).await?;
            let (identity_id, id) = target.save(config, grant.into(), "ChatGPT plan").await?;
            println!(
                "Saved ChatGPT plan authorization. Profile reference: {identity_id}/{id}/api_key"
            );
            Ok(())
        }
    }
}
