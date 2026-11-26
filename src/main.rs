mod api;
mod config;
mod model;
mod store;

use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::api::RelicApi;
use crate::config::ClientConfig;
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
            let api = RelicApi::from_config(&config.server)?;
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
    }
}
