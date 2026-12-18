use std::{collections::BTreeMap, path::PathBuf};

use anyhow::{bail, Context, Result};
use clap::{Args, Subcommand};
use serde::Deserialize;

pub mod chatgpt;
pub mod ssh_config;
use std::ffi::OsString;
use uuid::Uuid;

pub enum Action {
    Login {
        identity: String,
        credential: Option<Uuid>,
    },
    Plan {
        identity: Uuid,
        credential: Uuid,
        client: Client,
    },
    Keys {
        specs: Vec<String>,
        client: Client,
    },
    Listed,
}

pub struct Client {
    command: Vec<OsString>,
    settings: Vec<(String, String)>,
}

impl Client {
    pub async fn launch(self, secrets: Vec<(String, String)>) -> Result<()> {
        const AI_KEY_ENV_VARS: &[&str] = &[
            "OPENAI_API_KEY",
            "CODEX_API_KEY",
            "CODEX_ACCESS_TOKEN",
            "OPENAI_IDENTITY_TOKEN_FILE",
            "OPENAI_FEDERATION_RULE_ID",
            "OPENAI_WORKLOAD_IDENTITY_CONTEXT",
            "ANTHROPIC_API_KEY",
            "GEMINI_API_KEY",
            "GOOGLE_API_KEY",
            "AZURE_OPENAI_API_KEY",
            "MISTRAL_API_KEY",
            "COHERE_API_KEY",
            "ACCESS_TOKEN",
        ];
        let (program, args) = self
            .command
            .split_first()
            .context("missing client command")?;
        let mut child = tokio::process::Command::new(program);
        child.args(args).env_remove("PERSONA_MASTER_PASSWORD");
        for key in AI_KEY_ENV_VARS {
            child.env_remove(key);
        }
        let mut names = std::collections::HashSet::new();
        for (name, value) in self.settings.into_iter().chain(secrets) {
            validate_env_name(&name)?;
            if !names.insert(name.to_ascii_uppercase()) {
                bail!("duplicate client environment variable {name}");
            }
            child.env(name, value);
        }
        let status = child.status().await.context("failed to launch AI client")?;
        if !status.success() {
            std::process::exit(status.code().unwrap_or(1));
        }
        Ok(())
    }
}

#[derive(Args)]
pub struct AiArgs {
    #[command(subcommand)]
    command: AiCommand,
}

#[derive(Subcommand)]
enum AiCommand {
    /// Manage AI provider authentication stored in Persona identities.
    Auth {
        #[command(subcommand)]
        command: AiAuthCommand,
    },
    /// Run a client with an API key resolved from the Persona vault.
    Run {
        /// Named local profile from ~/.persona/ai-profiles.toml.
        #[arg(long, conflicts_with = "env")]
        profile: Option<String>,
        /// TOML profile file override.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
        /// NAME=IDENTITY/ITEM/FIELD bindings; identity and item may be names or UUIDs.
        #[arg(long = "env")]
        env: Vec<String>,
        /// The client and arguments after `--`.
        #[arg(last = true, required = true)]
        command: Vec<std::ffi::OsString>,
    },
    /// List configured client profiles and subscription notes.
    Profiles {
        /// TOML profile file override.
        #[arg(long, value_name = "PATH")]
        config: Option<PathBuf>,
    },
}

#[derive(Subcommand)]
enum AiAuthCommand {
    /// ChatGPT plan authorization for eligible open-source client usage.
    Chatgpt {
        #[command(subcommand)]
        command: ChatGptAuthCommand,
    },
}

#[derive(Subcommand)]
enum ChatGptAuthCommand {
    /// Sign in with ChatGPT and store the authorized plan credential in a Persona identity.
    Login {
        /// Persona identity name or UUID that will own the credential.
        #[arg(long, required = true)]
        identity: String,
        /// Reauthorize an existing ChatGPT credential instead of registering a new client.
        #[arg(long)]
        credential: Option<uuid::Uuid>,
    },
}

#[derive(Debug, Deserialize)]
struct ProfileFile {
    profiles: BTreeMap<String, AiProfile>,
}

#[derive(Debug, Deserialize)]
struct AiProfile {
    provider: String,
    credential: String,
    api_key_env: String,
    #[serde(default)]
    base_url: Option<String>,
    #[serde(default)]
    base_url_env: Option<String>,
    #[serde(default)]
    model: Option<String>,
    #[serde(default)]
    model_env: Option<String>,
    #[serde(default)]
    plan: Option<String>,
    #[serde(default)]
    renewal_date: Option<String>,
}

impl AiProfile {
    fn validate(&self, name: &str) -> Result<()> {
        validate_env_name(&self.api_key_env)?;
        if self.provider == "openai-chatgpt-plan" {
            if self.api_key_env != "ACCESS_TOKEN" {
                bail!("profile {name:?} with provider openai-chatgpt-plan must use api_key_env = \"ACCESS_TOKEN\"");
            }
            if self.base_url.is_some() || self.base_url_env.is_some() || self.model_env.is_some() {
                bail!("profile {name:?} with provider openai-chatgpt-plan uses Codex app-server settings and cannot override base_url or model_env");
            }
        } else if !self.api_key_env.ends_with("_API_KEY")
            && !self.api_key_env.ends_with("_API_TOKEN")
        {
            bail!("profile {name:?} api_key_env must end with _API_KEY or _API_TOKEN");
        }
        if let Some(env) = &self.base_url_env {
            validate_env_name(env)?;
            if !env.ends_with("_BASE_URL") {
                bail!("profile {name:?} base_url_env must end with _BASE_URL");
            }
        }
        if let Some(env) = &self.model_env {
            validate_env_name(env)?;
            if !env.ends_with("_MODEL") {
                bail!("profile {name:?} model_env must end with _MODEL");
            }
        }
        if let Some(url) = &self.base_url {
            let parsed = url::Url::parse(url)
                .with_context(|| format!("profile {name:?} has an invalid base_url"))?;
            let local_http = parsed.scheme() == "http"
                && matches!(
                    parsed.host_str(),
                    Some("localhost" | "127.0.0.1" | "::1" | "[::1]")
                );
            if parsed.scheme() != "https" && !local_http {
                bail!("profile {name:?} base_url must use HTTPS (HTTP is allowed for localhost)");
            }
            if !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.fragment().is_some()
                || parsed.query().is_some()
            {
                bail!("profile {name:?} base_url must not contain credentials, a query, or a fragment");
            }
        }
        Ok(())
    }

    fn run_env(&self) -> Result<(Vec<String>, Vec<(String, String)>)> {
        let secret_env = format!("{}={}", self.api_key_env, self.credential);
        let mut plain = Vec::new();
        if let (Some(env), Some(value)) = (&self.base_url_env, &self.base_url) {
            plain.push((env.clone(), value.clone()));
        }
        if let (Some(env), Some(value)) = (&self.model_env, &self.model) {
            plain.push((env.clone(), value.clone()));
        }
        Ok((vec![secret_env], plain))
    }
}

fn validate_env_name(name: &str) -> Result<()> {
    if name.is_empty()
        || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        || name.starts_with(|c: char| c.is_ascii_digit())
    {
        bail!("invalid environment variable name {name:?}");
    }
    Ok(())
}

fn load_profiles(path: Option<PathBuf>) -> Result<(PathBuf, ProfileFile)> {
    let path = match path {
        Some(path) => path,
        None => dirs::home_dir()
            .ok_or_else(|| anyhow::anyhow!("could not determine home directory"))?
            .join(".persona")
            .join("ai-profiles.toml"),
    };
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("failed to read AI profiles from {}", path.display()))?;
    let file = toml::from_str(&text)
        .with_context(|| format!("invalid AI profile file {}", path.display()))?;
    Ok((path, file))
}

pub fn prepare(args: AiArgs) -> Result<Action> {
    match args.command {
        AiCommand::Auth {
            command:
                AiAuthCommand::Chatgpt {
                    command:
                        ChatGptAuthCommand::Login {
                            identity,
                            credential,
                        },
                },
        } => Ok(Action::Login {
            identity,
            credential,
        }),
        AiCommand::Run {
            profile,
            config: profile_path,
            env,
            command,
        } => {
            if let Some(name) = profile {
                if !env.is_empty() {
                    bail!("--profile cannot be combined with --env");
                }
                let (_, profiles) = load_profiles(profile_path)?;
                let profile = profiles
                    .profiles
                    .get(&name)
                    .with_context(|| format!("AI profile {name:?} was not found"))?;
                profile.validate(&name)?;
                if profile.provider == "openai-chatgpt-plan" {
                    let (identity, credential) =
                        chatgpt::parse_stable_api_key_ref(&profile.credential)?;
                    let command =
                        chatgpt::codex_app_server_command(&command, profile.model.as_deref())?;
                    return Ok(Action::Plan {
                        identity,
                        credential,
                        client: Client {
                            command,
                            settings: vec![],
                        },
                    });
                }
                let (specs, settings) = profile.run_env()?;
                Ok(Action::Keys {
                    specs,
                    client: Client { command, settings },
                })
            } else {
                if env.is_empty() {
                    bail!("provide --profile NAME or at least one --env NAME=IDENTITY/ITEM/FIELD (names or UUIDs)");
                }
                for spec in &env {
                    let (key, _) = spec.split_once('=').context("expected NAME=REF")?;
                    validate_env_name(key)?;
                    if !key.ends_with("_API_KEY") && !key.ends_with("_API_TOKEN") {
                        bail!("AI environment names must end in _API_KEY or _API_TOKEN");
                    }
                }
                Ok(Action::Keys {
                    specs: env,
                    client: Client {
                        command,
                        settings: vec![],
                    },
                })
            }
        }
        AiCommand::Profiles {
            config: profile_path,
        } => {
            let (path, file) = load_profiles(profile_path)?;
            println!("Profiles from {}", path.display());
            for (name, profile) in file.profiles {
                profile.validate(&name)?;
                println!(
                    "{} [{}] {}",
                    name,
                    profile.provider,
                    profile.model.as_deref().unwrap_or("default model")
                );
                if let Some(plan) = profile.plan.as_deref() {
                    println!("  plan: {plan}");
                }
                if let Some(date) = profile.renewal_date.as_deref() {
                    println!("  renewal: {date}");
                }
                println!("  credential: {}", profile.credential);
            }
            Ok(Action::Listed)
        }
    }
}
