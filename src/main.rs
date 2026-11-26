mod api;
mod config;
mod crypto;
mod model;
mod store;

use std::{fs, path::PathBuf};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::api::RelicApi;
use crate::config::ClientConfig;
use crate::crypto::{FunctionLink, KeySigner, object_sha256, sign_bsim};
use crate::model::{PublicationQuery, PublicationRecord, PublicationState};

#[derive(Debug, Parser)]
#[command(
    name = "relic-client",
    version,
    about = "RELIC submission and publication client"
)]
struct Cli {
    #[arg(long, env = "RELIC_CLIENT_CONFIG", default_value = "relic-client.toml")]
    config: PathBuf,
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse the configuration and show the resolved, non-secret values.
    Config,
    /// Create or validate the selected publication ledger.
    Init,
    /// Query the selected local publication ledger.
    #[command(alias = "check")]
    Status(QueryArguments),
    /// Add or update one local publication receipt.
    Record(RecordArguments),
    /// Reconcile staged local receipts against RELIC's submission API.
    Sync(SyncArguments),
    /// Authenticate with the configured Ed25519 key and show the account.
    Login,
    /// Show the authenticated account.
    Me,
    /// Sign and stage one BSim object, then record the receipt locally.
    SubmitBsim(SubmitBsimArguments),
    /// Fetch the MMR inclusion proof for an admitted integrity entry.
    Proof(ProofArguments),
}

#[derive(Debug, Default, Args)]
struct QueryArguments {
    #[arg(long)]
    local_publication_id: Option<Uuid>,
    #[arg(long)]
    object_type: Option<String>,
    #[arg(long)]
    sha256: Option<String>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    submission_id: Option<String>,
    #[arg(long)]
    state: Option<PublicationState>,
}

impl From<QueryArguments> for PublicationQuery {
    fn from(value: QueryArguments) -> Self {
        Self {
            local_publication_id: value.local_publication_id,
            object_type: value
                .object_type
                .map(|item| item.trim().to_ascii_lowercase()),
            object_sha256: value.sha256.map(|item| item.trim().to_ascii_lowercase()),
            server_url: value
                .server
                .map(|item| item.trim().trim_end_matches('/').to_string()),
            submission_id: value.submission_id,
            state: value.state,
        }
    }
}

#[derive(Debug, Args)]
struct RecordArguments {
    #[arg(long)]
    local_publication_id: Option<Uuid>,
    #[arg(long)]
    object_type: String,
    #[arg(long)]
    sha256: String,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    state: PublicationState,
    #[arg(long)]
    submission_id: Option<String>,
    #[arg(long)]
    remote_object_id: Option<String>,
    #[arg(long)]
    integrity_id: Option<i64>,
    #[arg(long)]
    error: Option<String>,
    #[arg(long)]
    checked_at: Option<String>,
}

#[derive(Debug, Args)]
struct SyncArguments {
    /// Recheck every receipt with a submission ID, rather than only staged ones.
    #[arg(long)]
    all: bool,
}

#[derive(Debug, Args)]
struct SubmitBsimArguments {
    #[arg(long)]
    analyst_id: Uuid,
    #[arg(long)]
    source_id: Uuid,
    #[arg(long)]
    object: PathBuf,
    #[arg(long)]
    functions: PathBuf,
    #[arg(long)]
    bsim_id: Option<Uuid>,
}

#[derive(Debug, Args)]
struct ProofArguments {
    #[arg(long, value_parser = clap::value_parser!(i64).range(1..))]
    integrity_id: i64,
}

#[derive(Serialize)]
struct SyncReport {
    checked: usize,
    admitted: usize,
    staged: usize,
    rejected: usize,
    skipped_without_submission_id: usize,
    records: Vec<PublicationRecord>,
}

fn now() -> Result<String> {
    Ok(OffsetDateTime::now_utc().format(&Rfc3339)?)
}

fn print_json(value: &impl Serialize) -> Result<()> {
    println!("{}", serde_json::to_string_pretty(value)?);
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = ClientConfig::load(&cli.config)?;

    match cli.command {
        Command::Config => print_json(&config),
        Command::Init => {
            let mut store = store::open(&config.publication_store)?;
            store.initialise()?;
            print_json(&serde_json::json!({"status": "ok"}))
        }
        Command::Status(arguments) => {
            let mut store = store::open(&config.publication_store)?;
            let records = store.lookup(&arguments.into())?;
            print_json(&records)
        }
        Command::Record(arguments) => {
            let mut store = store::open(&config.publication_store)?;
            let identifier = arguments.local_publication_id.unwrap_or_else(Uuid::new_v4);
            let previous = store
                .lookup(&PublicationQuery {
                    local_publication_id: Some(identifier),
                    ..PublicationQuery::default()
                })?
                .into_iter()
                .next();
            let checked_at = arguments.checked_at.unwrap_or(now()?);
            let server_url = arguments
                .server
                .unwrap_or_else(|| config.server.url.clone());
            let record = PublicationRecord {
                local_publication_id: identifier,
                object_type: arguments.object_type,
                object_sha256: arguments.sha256,
                server_url,
                submission_id: arguments.submission_id.or_else(|| {
                    previous
                        .as_ref()
                        .and_then(|item| item.submission_id.clone())
                }),
                remote_object_id: arguments.remote_object_id.or_else(|| {
                    previous
                        .as_ref()
                        .and_then(|item| item.remote_object_id.clone())
                }),
                state: arguments.state,
                posted_at: previous
                    .as_ref()
                    .map_or_else(|| checked_at.clone(), |item| item.posted_at.clone()),
                confirmed_at: if arguments.state.posted() {
                    previous
                        .as_ref()
                        .and_then(|item| item.confirmed_at.clone())
                        .or_else(|| Some(checked_at.clone()))
                } else {
                    previous.as_ref().and_then(|item| item.confirmed_at.clone())
                },
                last_checked_at: checked_at,
                integrity_id: arguments
                    .integrity_id
                    .or_else(|| previous.as_ref().and_then(|item| item.integrity_id)),
                error: arguments.error,
            };
            let record = store.record(&record)?;
            print_json(&record)
        }
        Command::Sync(arguments) => {
            let mut store = store::open(&config.publication_store)?;
            let query = PublicationQuery {
                state: (!arguments.all).then_some(PublicationState::Staged),
                server_url: Some(config.server.url.clone()),
                ..PublicationQuery::default()
            };
            let candidates = store.lookup(&query)?;
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            let mut report = SyncReport {
                checked: 0,
                admitted: 0,
                staged: 0,
                rejected: 0,
                skipped_without_submission_id: 0,
                records: Vec::new(),
            };
            for candidate in candidates {
                let Some(submission_id) = candidate.submission_id.as_deref() else {
                    report.skipped_without_submission_id += 1;
                    continue;
                };
                let receipt = api
                    .submission(submission_id)
                    .with_context(|| format!("failed to reconcile {submission_id}"))?;
                let updated = receipt.apply(&candidate, now()?)?;
                let updated = store.record(&updated)?;
                report.checked += 1;
                match updated.state {
                    PublicationState::Admitted => report.admitted += 1,
                    PublicationState::Staged => report.staged += 1,
                    PublicationState::Rejected => report.rejected += 1,
                    PublicationState::Revoked => {}
                }
                report.records.push(updated);
            }
            print_json(&report)
        }
        Command::Login | Command::Me => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.me()?)
        }
        Command::SubmitBsim(arguments) => {
            let identity = config
                .identity
                .as_ref()
                .context("submit-bsim requires [identity] with an OpenSSH Ed25519 key")?;
            let signer = KeySigner::from_openssh_file(
                &identity.key,
                identity.key_passphrase_file.as_deref(),
            )?;
            let object_json = String::from_utf8(fs::read(&arguments.object)?)?;
            let functions: Vec<FunctionLink> =
                serde_json::from_slice(&fs::read(&arguments.functions)?)?;
            let submission = sign_bsim(
                &signer,
                arguments.bsim_id.unwrap_or_else(Uuid::new_v4),
                arguments.analyst_id,
                arguments.source_id,
                object_json,
                functions,
            )?;
            let api = RelicApi::authenticated(&config.server, Some(identity))?;
            let receipt = api.submit_bsim(&submission)?;
            let checked_at = now()?;
            let object_sha256 = object_sha256(&submission.object_json);
            let mut store = store::open(&config.publication_store)?;
            store.initialise()?;
            let previous = store
                .lookup(&PublicationQuery {
                    object_type: Some("bsim".to_string()),
                    object_sha256: Some(object_sha256.clone()),
                    server_url: Some(config.server.url.clone()),
                    submission_id: Some(receipt.submission_id.clone()),
                    ..PublicationQuery::default()
                })?
                .into_iter()
                .next();
            let state = match receipt.status.as_str() {
                "pending" => PublicationState::Staged,
                "admitted" => PublicationState::Admitted,
                "rejected" => PublicationState::Rejected,
                other => anyhow::bail!("RELIC returned unknown submission status {other:?}"),
            };
            let integrity_id = receipt
                .result
                .as_ref()
                .and_then(|result| result.get("integrity_id"))
                .and_then(serde_json::Value::as_i64);
            let record = PublicationRecord {
                local_publication_id: previous
                    .as_ref()
                    .map_or_else(Uuid::new_v4, |record| record.local_publication_id),
                object_type: "bsim".to_string(),
                object_sha256,
                server_url: config.server.url.clone(),
                submission_id: Some(receipt.submission_id.clone()),
                remote_object_id: (state == PublicationState::Admitted)
                    .then(|| receipt.submission_id.clone()),
                state,
                posted_at: previous
                    .as_ref()
                    .map_or_else(|| checked_at.clone(), |record| record.posted_at.clone()),
                confirmed_at: if state.posted() {
                    previous
                        .as_ref()
                        .and_then(|record| record.confirmed_at.clone())
                        .or_else(|| Some(checked_at.clone()))
                } else {
                    None
                },
                last_checked_at: checked_at,
                integrity_id,
                error: receipt.error.clone(),
            };
            let record = store.record(&record)?;
            print_json(&serde_json::json!({"submission": receipt, "publication": record}))
        }
        Command::Proof(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.inclusion_proof(arguments.integrity_id)?)
        }
    }
}
