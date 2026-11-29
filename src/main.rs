mod api;
mod config;
mod crypto;
mod model;
mod store;
mod tui;

use std::{
    env,
    fs::{self, File},
    io::Read,
    path::{Path, PathBuf},
};

use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};
use serde::Serialize;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use uuid::Uuid;

use crate::api::RelicApi;
use crate::config::ClientConfig;
use crate::crypto::{FunctionLink, KeySigner, object_sha256, sign_bsim};
use crate::model::{BatchQuery, BatchState, PublicationQuery, PublicationRecord, PublicationState};

#[derive(Debug, Parser)]
#[command(
    name = "relic-client",
    version,
    about = "RELIC submission and publication client",
    after_help = "Run without a command to open the interactive operator console."
)]
struct Cli {
    #[arg(long, env = "RELIC_CLIENT_CONFIG", default_value_os_t = default_config_path())]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

fn default_config_path() -> PathBuf {
    let local = PathBuf::from("relic-client.toml");
    if local.is_file() {
        return local;
    }
    env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".config/relic/clients/segmond_fault.toml"))
        .unwrap_or(local)
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Parse the configuration and show the resolved, non-secret values.
    Config,
    /// Create or validate the selected publication ledger.
    Init,
    /// Query the selected local publication ledger; this does not contact RELIC.
    #[command(alias = "check")]
    Status(QueryArguments),
    /// List complete local publication batches and their aggregate state.
    Batches(BatchQueryArguments),
    /// Show every declared member and receipt in one local publication batch.
    BatchMembers(BatchMembersArguments),
    /// Verify live API health, authentication and the configured account.
    ApiStatus,
    /// Add or update one local publication receipt.
    Record(RecordArguments),
    /// Reconcile staged local receipts against RELIC's submission API.
    Sync(SyncArguments),
    /// Authenticate with the configured Ed25519 key and show the account.
    Login,
    /// Show the authenticated account.
    Me,
    /// List account registration requests (moderator only).
    Registrations(RegistrationArguments),
    /// Prove the admission boundary with a deliberately unsigned, empty BSim request.
    AdmissionProbe,
    /// Exercise read, moderation and admission boundaries under one authenticated session.
    RoleBoundaries(RoleBoundaryArguments),
    /// Sign and stage one BSim object, then record the receipt locally.
    SubmitBsim(SubmitBsimArguments),
    /// Upload one FIDBF object and its signed atomic admission manifest.
    SubmitFidbf(SubmitFidbfArguments),
    /// List catalogue records through the authenticated read API.
    Catalogue(CatalogueArguments),
    /// Fetch one catalogue record through the authenticated read API.
    Get(GetArguments),
    /// Download and verify the exact bytes of one FIDBF object.
    DownloadFidbf(DownloadFidbfArguments),
    /// List every binary declared as a member of one aggregate FIDBF.
    FidbfMemberships(FidbfMembershipsArguments),
    /// Inspect and compare indexed function signatures from BSim bundles.
    Bsim {
        #[command(subcommand)]
        command: BsimCommand,
    },
    /// Fetch the MMR inclusion proof for an admitted integrity entry.
    Proof(ProofArguments),
}

#[derive(Debug, Subcommand)]
enum BsimCommand {
    /// List the indexed function signatures contained in one BSim bundle.
    Signatures(BsimSignaturesArguments),
    /// Find signatures similar to one indexed function signature.
    Similar(BsimSimilarArguments),
    /// Compute exact cosine similarity between two indexed function signatures.
    #[command(alias = "cosine")]
    Compare(BsimCompareArguments),
}

#[derive(Debug, Args)]
struct BsimSignaturesArguments {
    bsim_id: Uuid,
}

#[derive(Debug, Args)]
struct BsimSimilarArguments {
    signature_id: Uuid,
    #[arg(long, default_value_t = 20, value_parser = clap::value_parser!(u16).range(1..=500))]
    limit: u16,
    #[arg(long, default_value_t = 0.0, value_parser = parse_similarity)]
    min_similarity: f64,
    /// Number of highest-weight query features used to discover candidates.
    #[arg(long, default_value_t = 64, value_parser = clap::value_parser!(u16).range(1..=4096))]
    probe_features: u16,
    /// Discover candidates using every query feature; slower but exhaustive.
    #[arg(long)]
    exact: bool,
}

#[derive(Debug, Args)]
struct BsimCompareArguments {
    left_signature_id: Uuid,
    right_signature_id: Uuid,
}

#[derive(Debug, Default, Args)]
struct QueryArguments {
    #[arg(long)]
    local_publication_id: Option<Uuid>,
    #[arg(long)]
    local_batch_id: Option<Uuid>,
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
            local_batch_id: value.local_batch_id,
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

#[derive(Debug, Default, Args)]
struct BatchQueryArguments {
    #[arg(long)]
    local_batch_id: Option<Uuid>,
    #[arg(long)]
    server: Option<String>,
    #[arg(long)]
    state: Option<BatchState>,
}

impl From<BatchQueryArguments> for BatchQuery {
    fn from(value: BatchQueryArguments) -> Self {
        Self {
            local_batch_id: value.local_batch_id,
            server_url: value
                .server
                .map(|item| item.trim().trim_end_matches('/').to_string()),
            state: value.state,
        }
    }
}

#[derive(Debug, Args)]
struct BatchMembersArguments {
    local_batch_id: Uuid,
}

#[derive(Debug, Args)]
struct RecordArguments {
    #[arg(long)]
    local_publication_id: Option<Uuid>,
    #[arg(long)]
    local_batch_id: Option<Uuid>,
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
struct RegistrationArguments {
    /// Registration state to list.
    #[arg(long, default_value = "pending", value_parser = ["pending", "approved", "rejected"])]
    status: String,
}

#[derive(Debug, Args)]
struct RoleBoundaryArguments {
    left_signature_id: Uuid,
    right_signature_id: Uuid,
}

#[derive(Debug, Args)]
struct SubmitBsimArguments {
    /// Complete local publication batch previously registered by the producer.
    #[arg(long)]
    local_batch_id: Option<Uuid>,
    #[arg(long)]
    analyst_id: Uuid,
    #[arg(long)]
    source_id: Uuid,
    #[arg(long)]
    object: PathBuf,
    /// Raw .tar.zst bundle declared by object_json.bundle.
    #[arg(long)]
    bundle: Option<PathBuf>,
    #[arg(long)]
    functions: PathBuf,
    #[arg(long)]
    bsim_id: Option<Uuid>,
}

#[derive(Debug, Args)]
struct SubmitFidbfArguments {
    /// Complete local publication batch previously registered by the producer.
    #[arg(long)]
    local_batch_id: Option<Uuid>,
    /// JSON produced by relic-sign-fidbf, including analyst_signatures.
    #[arg(long)]
    signed_manifest: PathBuf,
    /// The exact FIDBF bytes named by fidbf.sha256 in the manifest.
    #[arg(long)]
    object: PathBuf,
}

#[derive(Clone, Copy, Debug, ValueEnum)]
enum CatalogueResource {
    Users,
    Sources,
    Batches,
    Binaries,
    Functions,
    Fidbf,
    Bsim,
    FunctionBsim,
    Provenance,
    LicenseAssertions,
    Classifications,
    SoftwareComponents,
    SoftwareReleases,
    BinaryComponentAssertions,
    BehaviouralCompositions,
    Flags,
    FlagResponses,
    Integrity,
    MmrCheckpoints,
}

impl CatalogueResource {
    fn path(self) -> &'static str {
        match self {
            Self::Users => "users",
            Self::Sources => "sources",
            Self::Batches => "batches",
            Self::Binaries => "binaries",
            Self::Functions => "functions",
            Self::Fidbf => "fidbf",
            Self::Bsim => "bsim",
            Self::FunctionBsim => "function-bsim",
            Self::Provenance => "provenance",
            Self::LicenseAssertions => "license-assertions",
            Self::Classifications => "classifications",
            Self::SoftwareComponents => "software-components",
            Self::SoftwareReleases => "software-releases",
            Self::BinaryComponentAssertions => "binary-component-assertions",
            Self::BehaviouralCompositions => "behavioural-compositions",
            Self::Flags => "flags",
            Self::FlagResponses => "flag-responses",
            Self::Integrity => "integrity",
            Self::MmrCheckpoints => "mmr-checkpoints",
        }
    }
}

#[derive(Debug, Args)]
struct CatalogueArguments {
    #[arg(value_enum)]
    resource: CatalogueResource,
    #[arg(long)]
    after: Option<String>,
    #[arg(long, default_value_t = 100, value_parser = clap::value_parser!(u16).range(1..=500))]
    limit: u16,
    /// API filter in key=value form; may be repeated.
    #[arg(long = "filter", value_parser = parse_filter)]
    filters: Vec<(String, String)>,
}

#[derive(Debug, Args)]
struct GetArguments {
    #[arg(value_enum)]
    resource: CatalogueResource,
    identifier: String,
}

#[derive(Debug, Args)]
struct DownloadFidbfArguments {
    fidbf_id: Uuid,
    #[arg(long)]
    output: PathBuf,
}

#[derive(Debug, Args)]
struct FidbfMembershipsArguments {
    fidbf_id: Uuid,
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

fn parse_filter(value: &str) -> Result<(String, String), String> {
    let (key, value) = value
        .split_once('=')
        .ok_or_else(|| "filter must be key=value".to_string())?;
    let mut bytes = key.bytes();
    if !bytes.next().is_some_and(|byte| byte.is_ascii_lowercase())
        || !bytes.all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
    {
        return Err(
            "filter key must begin with a lowercase ASCII letter and contain only lowercase letters, digits and underscores"
                .to_string(),
        );
    }
    if value.is_empty() {
        return Err("filter value must not be empty".to_string());
    }
    Ok((key.to_string(), value.to_string()))
}

fn parse_similarity(value: &str) -> Result<f64, String> {
    let similarity = value
        .parse::<f64>()
        .map_err(|_| "similarity must be a number between 0 and 1".to_string())?;
    if !similarity.is_finite() || !(0.0..=1.0).contains(&similarity) {
        return Err("similarity must be a number between 0 and 1".to_string());
    }
    Ok(similarity)
}

fn receipt_state(receipt: &api::SubmissionStatus) -> Result<PublicationState> {
    match receipt.status.as_str() {
        "pending" => Ok(PublicationState::Staged),
        "admitted" => Ok(PublicationState::Admitted),
        "rejected" => Ok(PublicationState::Rejected),
        other => anyhow::bail!("RELIC returned unknown submission status {other:?}"),
    }
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file =
        File::open(path).with_context(|| format!("could not open {}", path.display()))?;
    let mut hasher = <sha2::Sha256 as sha2::Digest>::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        sha2::Digest::update(&mut hasher, &buffer[..count]);
    }
    Ok(hex::encode(sha2::Digest::finalize(hasher)))
}

fn require_declared_batch_member(
    store: &mut dyn store::PublicationStore,
    local_batch_id: Option<Uuid>,
    object_type: &str,
    object_sha256: &str,
) -> Result<()> {
    let Some(local_batch_id) = local_batch_id else {
        return Ok(());
    };
    let members = store.batch_members(local_batch_id)?;
    if members
        .iter()
        .any(|member| member.object_type == object_type && member.object_sha256 == object_sha256)
    {
        return Ok(());
    }
    anyhow::bail!(
        "{object_type} {object_sha256} is not a declared member of complete local batch {local_batch_id}"
    )
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let config = ClientConfig::load(&cli.config)?;

    let Some(command) = cli.command else {
        return tui::run(config, cli.config);
    };

    match command {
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
        Command::Batches(arguments) => {
            let mut store = store::open(&config.publication_store)?;
            print_json(&store.lookup_batches(&arguments.into())?)
        }
        Command::BatchMembers(arguments) => {
            let mut store = store::open(&config.publication_store)?;
            print_json(&store.batch_members(arguments.local_batch_id)?)
        }
        Command::ApiStatus => {
            let health = RelicApi::health(&config.server)?;
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            let identity = api.me()?;
            print_json(&serde_json::json!({
                "server_url": config.server.url,
                "health": health,
                "authenticated": true,
                "identity": identity,
            }))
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
                local_batch_id: arguments
                    .local_batch_id
                    .or_else(|| previous.as_ref().and_then(|item| item.local_batch_id)),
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
        Command::Registrations(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.registrations(&arguments.status)?)
        }
        Command::AdmissionProbe => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.assert_unsigned_bsim_rejected()?)
        }
        Command::RoleBoundaries(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&serde_json::json!({
                "identity": api.me()?,
                "read_bsim_cosine": api.compare_bsim_signatures(
                    &arguments.left_signature_id.to_string(),
                    &arguments.right_signature_id.to_string(),
                )?,
                "moderator_registration_queue": api.registrations_boundary("pending")?,
                "bsim_admission": api.assert_unsigned_bsim_rejected()?,
            }))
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
            let object_sha256 = object_sha256(&submission.object_json);
            let mut store = store::open(&config.publication_store)?;
            store.initialise()?;
            require_declared_batch_member(
                store.as_mut(),
                arguments.local_batch_id,
                "bsim",
                &object_sha256,
            )?;
            let api = RelicApi::authenticated(&config.server, Some(identity))?;
            let (upload, receipt) =
                api.submit_bsim_with_bundle(&submission, arguments.bundle.as_deref())?;
            let checked_at = now()?;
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
            let state = receipt_state(&receipt)?;
            let integrity_id = receipt
                .result
                .as_ref()
                .and_then(|result| result.get("integrity_id"))
                .and_then(serde_json::Value::as_i64);
            let record = PublicationRecord {
                local_publication_id: previous
                    .as_ref()
                    .map_or_else(Uuid::new_v4, |record| record.local_publication_id),
                local_batch_id: arguments
                    .local_batch_id
                    .or_else(|| previous.as_ref().and_then(|record| record.local_batch_id)),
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
            print_json(&serde_json::json!({
                "bundle_upload": upload,
                "submission": receipt,
                "publication": record,
            }))
        }
        Command::SubmitFidbf(arguments) => {
            let identity = config
                .identity
                .as_ref()
                .context("submit-fidbf requires [identity] with an OpenSSH Ed25519 key")?;
            let signed_manifest =
                fs::read_to_string(&arguments.signed_manifest).with_context(|| {
                    format!(
                        "could not read signed manifest {}",
                        arguments.signed_manifest.display()
                    )
                })?;
            let manifest: serde_json::Value = serde_json::from_str(&signed_manifest)
                .context("signed FIDBF manifest is not valid JSON")?;
            let signatures = manifest
                .get("analyst_signatures")
                .and_then(serde_json::Value::as_object)
                .context("manifest has no analyst_signatures; run relic-sign-fidbf first")?;
            for part in ["source", "batch", "fidbf"] {
                let signature = signatures
                    .get(part)
                    .and_then(serde_json::Value::as_str)
                    .with_context(|| format!("manifest has no {part} analyst signature"))?;
                if signature.len() != 128 || !signature.bytes().all(|byte| byte.is_ascii_hexdigit())
                {
                    anyhow::bail!("{part} analyst signature is not 128 hexadecimal characters");
                }
            }
            let fidbf = manifest
                .get("fidbf")
                .and_then(serde_json::Value::as_object)
                .context("manifest has no fidbf object")?;
            let object_sha256 = fidbf
                .get("sha256")
                .and_then(serde_json::Value::as_str)
                .context("manifest has no fidbf.sha256")?
                .to_ascii_lowercase();
            let fidbf_id = fidbf
                .get("fidbf_id")
                .and_then(serde_json::Value::as_str)
                .context("manifest has no fidbf.fidbf_id")?;
            Uuid::parse_str(fidbf_id).context("fidbf.fidbf_id is not a UUID")?;
            let actual_sha256 = sha256_file(&arguments.object)?;
            if actual_sha256 != object_sha256 {
                anyhow::bail!(
                    "FIDBF object SHA-256 mismatch: manifest={object_sha256}, object={actual_sha256}"
                );
            }
            let mut store = store::open(&config.publication_store)?;
            store.initialise()?;
            require_declared_batch_member(
                store.as_mut(),
                arguments.local_batch_id,
                "fidbf",
                &object_sha256,
            )?;
            let api = RelicApi::authenticated(&config.server, Some(identity))?;
            let (upload, receipt) =
                api.submit_fidbf(&signed_manifest, &arguments.object, &object_sha256)?;
            let state = receipt_state(&receipt)?;
            let checked_at = now()?;
            let integrity_id = receipt
                .result
                .as_ref()
                .and_then(|result| result.get("integrity_id"))
                .and_then(serde_json::Value::as_i64);
            let previous = store
                .lookup(&PublicationQuery {
                    object_type: Some("fidbf".to_string()),
                    object_sha256: Some(object_sha256.clone()),
                    server_url: Some(config.server.url.clone()),
                    submission_id: Some(receipt.submission_id.clone()),
                    ..PublicationQuery::default()
                })?
                .into_iter()
                .next();
            let record = PublicationRecord {
                local_publication_id: previous
                    .as_ref()
                    .map_or_else(Uuid::new_v4, |record| record.local_publication_id),
                local_batch_id: arguments
                    .local_batch_id
                    .or_else(|| previous.as_ref().and_then(|record| record.local_batch_id)),
                object_type: "fidbf".to_string(),
                object_sha256,
                server_url: config.server.url.clone(),
                submission_id: Some(receipt.submission_id.clone()),
                remote_object_id: (state == PublicationState::Admitted)
                    .then(|| receipt.submission_id.clone()),
                state,
                posted_at: previous
                    .as_ref()
                    .map_or_else(|| checked_at.clone(), |record| record.posted_at.clone()),
                confirmed_at: state.posted().then(|| checked_at.clone()),
                last_checked_at: checked_at,
                integrity_id,
                error: receipt.error.clone(),
            };
            let publication = store.record(&record)?;
            print_json(&serde_json::json!({
                "object_upload": upload,
                "submission": receipt,
                "publication": publication,
            }))
        }
        Command::Catalogue(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.catalogue_list(
                arguments.resource.path(),
                arguments.after.as_deref(),
                arguments.limit,
                &arguments.filters,
            )?)
        }
        Command::Get(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.catalogue_get(arguments.resource.path(), &arguments.identifier)?)
        }
        Command::DownloadFidbf(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.download_fidbf(&arguments.fidbf_id.to_string(), &arguments.output)?)
        }
        Command::FidbfMemberships(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.fidbf_memberships(&arguments.fidbf_id.to_string())?)
        }
        Command::Bsim { command } => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            match command {
                BsimCommand::Signatures(arguments) => {
                    print_json(&api.bsim_signatures(&arguments.bsim_id.to_string())?)
                }
                BsimCommand::Similar(arguments) => print_json(&api.similar_bsim_signatures(
                    &arguments.signature_id.to_string(),
                    arguments.limit,
                    arguments.min_similarity,
                    arguments.probe_features,
                    arguments.exact,
                )?),
                BsimCommand::Compare(arguments) => print_json(&api.compare_bsim_signatures(
                    &arguments.left_signature_id.to_string(),
                    &arguments.right_signature_id.to_string(),
                )?),
            }
        }
        Command::Proof(arguments) => {
            let api = RelicApi::authenticated(&config.server, config.identity.as_ref())?;
            print_json(&api.inclusion_proof(arguments.integrity_id)?)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{parse_filter, parse_similarity};

    #[test]
    fn filter_keys_may_contain_digits_after_the_first_letter() {
        assert_eq!(
            parse_filter("sha256=abcd"),
            Ok(("sha256".to_string(), "abcd".to_string()))
        );
        assert!(parse_filter("256sha=abcd").is_err());
    }

    #[test]
    fn similarity_is_bounded_and_finite() {
        assert_eq!(parse_similarity("0.75"), Ok(0.75));
        assert!(parse_similarity("-0.1").is_err());
        assert!(parse_similarity("1.1").is_err());
        assert!(parse_similarity("NaN").is_err());
    }
}
