#![forbid(unsafe_code)]

use std::fs;
use std::path::PathBuf;

use agent_collectors::{DefaultInventoryCollector, all_collectors};
use agent_core::client::AuditorClient;
use agent_core::collector::InventoryCollector;
use agent_core::crypto::{generate_agent_identity, sign_report, signing_key_from_pem};
use agent_core::protocol::{EnrolRequest, REPORT_SCHEMA_VERSION, ReportPayload};
use jiff::Timestamp;
use clap::{Parser, Subcommand};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Parser)]
#[command(
    name = "sec-audit-agent",
    version,
    about = "Read-only Security Auditor endpoint agent"
)]
struct Cli {
    #[arg(long, default_value_os_t = default_state_dir())]
    state_dir: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Enrol this endpoint with a single-use expiring token.
    Enrol {
        #[arg(long)]
        server_url: String,
        #[arg(long)]
        token: String,
        #[arg(long)]
        ca_cert: PathBuf,
    },
    /// Show current agent identity and queue status.
    Status,
    /// Run a read-only scan and submit (or queue) the signed report.
    Scan,
    /// Print the exact JSON payload that would be sent to the server.
    ShowData,
    /// Remove local agent state and keys cleanly.
    Uninstall,
}

#[derive(Serialize, Deserialize)]
struct AgentState {
    agent_id: Uuid,
    server_url: String,
    sequence: u64,
    ca_cert_pem: String,
    client_cert_pem: String,
    client_key_pem: String,
    signing_key_pem: String,
    config_pubkey_b64: String,
}

fn default_state_dir() -> PathBuf {
    #[cfg(target_os = "macos")]
    {
        PathBuf::from("/Library/Application Support/SecurityAuditor")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/var/lib/sec-audit-agent")
    }
    #[cfg(target_os = "windows")]
    {
        PathBuf::from(r"C:\ProgramData\SecurityAuditor")
    }
}

fn build_report(agent_id: Uuid, sequence: u64) -> ReportPayload {
    let inv = DefaultInventoryCollector;
    let host = inv.collect_host();
    let inventory = inv.collect_packages();
    let checks = all_collectors().into_iter().map(|c| c.collect()).collect();

    ReportPayload {
        schema_version: REPORT_SCHEMA_VERSION.to_string(),
        report_id: Uuid::now_v7(),
        agent_id,
        agent_version: env!("CARGO_PKG_VERSION").to_string(),
        sequence,
        generated_at: Timestamp::now(),
        host,
        inventory,
        checks,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();
    let state_file = cli.state_dir.join("state.json");

    match cli.command {
        Commands::ShowData => {
            let agent_id = if state_file.exists() {
                let raw = fs::read_to_string(&state_file)?;
                let st: AgentState = serde_json::from_str(&raw)?;
                st.agent_id
            } else {
                Uuid::nil()
            };
            let payload = build_report(agent_id, 0);
            println!("{}", serde_json::to_string_pretty(&payload)?);
        }
        Commands::Status => {
            if !state_file.exists() {
                println!("status: unenrolled");
                return Ok(());
            }
            let raw = fs::read_to_string(&state_file)?;
            let st: AgentState = serde_json::from_str(&raw)?;
            println!("status: enrolled");
            println!("agent_id: {}", st.agent_id);
            println!("server_url: {}", st.server_url);
            println!("sequence: {}", st.sequence);
        }
        Commands::Enrol {
            server_url,
            token,
            ca_cert,
        } => {
            fs::create_dir_all(&cli.state_dir)?;
            let ca_cert_pem = fs::read_to_string(&ca_cert)?;
            let inv = DefaultInventoryCollector;
            let host = inv.collect_host();
            let keys = generate_agent_identity(&host.hostname)?;

            let client = AuditorClient::new_enrolment(&server_url, &ca_cert_pem)?;
            let resp = client
                .enrol(&EnrolRequest {
                    token,
                    hostname: host.hostname,
                    os_family: host.os_family,
                    arch: host.arch,
                    csr_pem: keys.csr_pem,
                    agent_pubkey_b64: keys.verifying_key_b64,
                })
                .await?;

            let st = AgentState {
                agent_id: resp.agent_id,
                server_url,
                sequence: 0,
                ca_cert_pem: resp.ca_cert_pem,
                client_cert_pem: resp.client_cert_pem,
                client_key_pem: keys.tls_key_pem,
                signing_key_pem: keys.signing_key_pkcs8_pem,
                config_pubkey_b64: resp.config_pubkey_b64,
            };
            write_restricted_file(&state_file, &serde_json::to_string_pretty(&st)?)?;
            println!("enrolled agent_id={}", st.agent_id);
        }
        Commands::Scan => {
            let raw = fs::read_to_string(&state_file)?;
            let mut st: AgentState = serde_json::from_str(&raw)?;
            st.sequence += 1;
            let payload = build_report(st.agent_id, st.sequence);
            let sk = signing_key_from_pem(&st.signing_key_pem)?;
            let signed = sign_report(payload, &sk)?;
            let client = AuditorClient::new_mtls(
                &st.server_url,
                &st.ca_cert_pem,
                &st.client_cert_pem,
                &st.client_key_pem,
            )?;
            client.submit_report(&signed).await?;
            write_restricted_file(&state_file, &serde_json::to_string_pretty(&st)?)?;
            println!("submitted report sequence={}", st.sequence);
        }
        Commands::Uninstall => {
            if cli.state_dir.exists() {
                fs::remove_dir_all(&cli.state_dir)?;
            }
            println!("removed local agent state");
        }
    }

    Ok(())
}

fn write_restricted_file(path: &PathBuf, content: &str) -> std::io::Result<()> {
    fs::write(path, content)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    }
    Ok(())
}
