use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use clap::{Parser, Subcommand};
use vexil::botauth;
use vexil::{Config, Vexil, VexilError};

#[derive(Parser)]
#[command(
    name = "vexil",
    version,
    about = "Self-hosted reverse proxy that verifies AI agents and stops scrapers"
)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write a starter vexil.toml with fresh secrets.
    Init {
        #[arg(long, default_value = "vexil.toml")]
        path: PathBuf,
        #[arg(long)]
        force: bool,
    },
    /// Run the proxy.
    Start {
        #[arg(short, long, default_value = "vexil.toml")]
        config: PathBuf,
    },
    /// Validate a config file.
    Check {
        #[arg(short, long, default_value = "vexil.toml")]
        config: PathBuf,
    },
    /// Generate an Ed25519 key pair for a bot (prints the JWKS to publish).
    Keygen {
        /// Where to write the private key (base64).
        #[arg(long, default_value = "bot.key")]
        out: PathBuf,
    },
    /// Print Web Bot Auth headers for a request (for testing with curl).
    SignRequest {
        #[arg(long, default_value = "bot.key")]
        key: PathBuf,
        /// Host (authority) the request is sent to, e.g. example.com
        #[arg(long)]
        authority: String,
        /// Optional Signature-Agent URL (your key directory).
        #[arg(long)]
        agent: Option<String>,
        #[arg(long, default_value_t = 60)]
        validity_secs: u64,
    },
}

fn random_string(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    rand::Rng::fill(&mut rand::rng(), b.as_mut_slice());
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b)
}

async fn run(cli: Cli) -> Result<(), VexilError> {
    match cli.cmd {
        Cmd::Init { path, force } => {
            if path.exists() && !force {
                return Err(VexilError::Config(format!(
                    "{} exists (use --force)",
                    path.display()
                )));
            }
            std::fs::write(
                &path,
                Config::starter_toml(&random_string(32), &random_string(24)),
            )?;
            println!("wrote {}", path.display());
            println!(
                "next: edit upstream_url, then `vexil start -c {}`",
                path.display()
            );
        }
        Cmd::Check { config } => {
            let cfg = Config::load(&config)?;
            let v = Vexil::new(cfg)?;
            println!(
                "ok — {} bot key(s) loaded from inline/file sources",
                v.botauth.key_count()
            );
        }
        Cmd::Start { config } => {
            let cfg = Config::load(&config)?;
            let v = Arc::new(Vexil::new(cfg)?);
            let n = v.botauth.refresh_directories(&v.cfg.bots).await;
            if n > 0 {
                tracing::info!(keys = n, "bot directories loaded");
            }
            vexil::server::run(v).await?;
        }
        Cmd::Keygen { out } => {
            if out.exists() {
                return Err(VexilError::Config(format!(
                    "{} exists, refusing to overwrite",
                    out.display()
                )));
            }
            let kp = botauth::generate_keypair();
            std::fs::write(&out, format!("{}\n", kp.secret_b64))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o600))?;
            }
            let jwks = serde_json::json!({ "keys": [kp.jwk] });
            println!("private key written to {} (keep it secret)", out.display());
            println!("keyid (JWK thumbprint): {}", kp.jwk.b64_thumbprint());
            println!(
                "publish this at https://<your-domain>/.well-known/http-message-signatures-directory :"
            );
            println!(
                "{}",
                serde_json::to_string_pretty(&jwks).unwrap_or_default()
            );
        }
        Cmd::SignRequest {
            key,
            authority,
            agent,
            validity_secs,
        } => {
            let secret = botauth::decode_secret(&std::fs::read_to_string(&key)?)?;
            let h = botauth::sign(
                &secret,
                &authority,
                agent.as_deref(),
                Duration::from_secs(validity_secs),
            )?;
            println!("Signature-Input: {}", h.signature_input);
            println!("Signature: {}", h.signature);
            if let Some(a) = h.signature_agent {
                println!("Signature-Agent: {a}");
            }
        }
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .init();
    match run(Cli::parse()).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}
