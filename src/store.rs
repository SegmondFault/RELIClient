use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, params};
use serde::{Serialize, de::DeserializeOwned};
use uuid::Uuid;

use crate::config::PublicationStoreConfig;
use crate::model::{
    BatchMemberRecord, BatchQuery, LocalArtifactRecord, ProviderRequest, ProviderResponse,
    PublicationBatchRecord, PublicationQuery, PublicationRecord, PublicationState, STORE_PROTOCOL,
};

pub trait PublicationStore {
    fn initialise(&mut self) -> Result<()>;
    fn lookup(&mut self, query: &PublicationQuery) -> Result<Vec<PublicationRecord>>;
    fn record(&mut self, record: &PublicationRecord) -> Result<PublicationRecord>;
    fn lookup_batches(&mut self, _query: &BatchQuery) -> Result<Vec<PublicationBatchRecord>> {
        bail!("batch status requires a batch-aware command provider")
    }
    fn batch_members(&mut self, _local_batch_id: Uuid) -> Result<Vec<BatchMemberRecord>> {
        bail!("batch membership requires a batch-aware command provider")
    }
    fn local_inventory(&mut self) -> Result<Vec<LocalArtifactRecord>> {
        bail!("local corpus inventory requires an inventory-aware command provider")
    }
}

pub fn open(config: &PublicationStoreConfig) -> Result<Box<dyn PublicationStore>> {
    match config {
        PublicationStoreConfig::Sqlite { path } => Ok(Box::new(SqliteStore { path: path.clone() })),
        PublicationStoreConfig::Jsonl { path } => Ok(Box::new(JsonlStore { path: path.clone() })),
        PublicationStoreConfig::Command {
            program,
            arguments,
            working_directory,
        } => Ok(Box::new(CommandStore {
            program: program.clone(),
            arguments: arguments.clone(),
            working_directory: working_directory.clone(),
        })),
        PublicationStoreConfig::None => Ok(Box::new(NullStore)),
    }
}

fn matches_query(record: &PublicationRecord, query: &PublicationQuery) -> bool {
    query
        .local_publication_id
        .is_none_or(|value| value == record.local_publication_id)
        && query
            .local_batch_id
            .is_none_or(|value| record.local_batch_id == Some(value))
        && query
            .object_type
            .as_ref()
            .is_none_or(|value| value == &record.object_type)
        && query
            .object_sha256
            .as_ref()
            .is_none_or(|value| value == &record.object_sha256)
        && query
            .server_url
            .as_ref()
            .is_none_or(|value| value.trim_end_matches('/') == record.server_url)
        && query
            .submission_id
            .as_ref()
            .is_none_or(|value| record.submission_id.as_ref() == Some(value))
        && query.state.is_none_or(|value| value == record.state)
}

fn validate_transition(previous: PublicationState, next: PublicationState) -> Result<()> {
    let valid = match previous {
        PublicationState::Staged => matches!(
            next,
            PublicationState::Staged | PublicationState::Admitted | PublicationState::Rejected
        ),
        PublicationState::Admitted => {
            matches!(next, PublicationState::Admitted | PublicationState::Revoked)
        }
        PublicationState::Rejected => next == PublicationState::Rejected,
        PublicationState::Revoked => next == PublicationState::Revoked,
    };
    if !valid {
        bail!("invalid publication transition {previous} -> {next}");
    }
    Ok(())
}

struct SqliteStore {
    path: PathBuf,
}

impl SqliteStore {
    fn connection(&self) -> Result<Connection> {
        ensure_parent(&self.path)?;
        let connection = Connection::open(&self.path)
            .with_context(|| format!("could not open {}", self.path.display()))?;
        connection.execute_batch(
            "PRAGMA foreign_keys = ON; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;",
        )?;
        Ok(connection)
    }
}

impl PublicationStore for SqliteStore {
    fn initialise(&mut self) -> Result<()> {
        let connection = self.connection()?;
        let version: i64 = connection.query_row("PRAGMA user_version", [], |row| row.get(0))?;
        if !matches!(version, 0..=2) {
            bail!("unsupported publication-store schema version {version}");
        }
        if version == 1 {
            connection.execute(
                "ALTER TABLE relic_publication ADD COLUMN local_batch_id TEXT",
                [],
            )?;
        }
        connection.execute_batch(
            "
            CREATE TABLE IF NOT EXISTS relic_publication (
                local_publication_id TEXT PRIMARY KEY,
                local_batch_id TEXT,
                object_type TEXT NOT NULL,
                object_sha256 TEXT NOT NULL,
                server_url TEXT NOT NULL,
                submission_id TEXT,
                remote_object_id TEXT,
                state TEXT NOT NULL CHECK (state IN ('staged','admitted','rejected','revoked')),
                posted_at TEXT NOT NULL,
                confirmed_at TEXT,
                last_checked_at TEXT NOT NULL,
                integrity_id INTEGER CHECK (integrity_id IS NULL OR integrity_id > 0),
                error TEXT
            );
            CREATE UNIQUE INDEX IF NOT EXISTS relic_publication_submission
                ON relic_publication(server_url, submission_id)
                WHERE submission_id IS NOT NULL;
            CREATE INDEX IF NOT EXISTS relic_publication_content
                ON relic_publication(server_url, object_type, object_sha256);
            CREATE INDEX IF NOT EXISTS relic_publication_state
                ON relic_publication(state, last_checked_at);
            CREATE INDEX IF NOT EXISTS relic_publication_batch
                ON relic_publication(local_batch_id, last_checked_at);
            PRAGMA user_version = 2;
            ",
        )?;
        secure_file(&self.path)?;
        Ok(())
    }

    fn lookup(&mut self, query: &PublicationQuery) -> Result<Vec<PublicationRecord>> {
        self.initialise()?;
        let connection = self.connection()?;
        let mut statement = connection.prepare(
            "SELECT local_publication_id, local_batch_id, object_type, object_sha256, server_url,
                    submission_id, remote_object_id, state, posted_at, confirmed_at,
                    last_checked_at, integrity_id, error
               FROM relic_publication
              ORDER BY last_checked_at DESC, local_publication_id",
        )?;
        let rows = statement.query_map([], row_to_record)?;
        let mut records = Vec::new();
        for record in rows {
            let record = record?;
            if matches_query(&record, query) {
                records.push(record);
            }
        }
        Ok(records)
    }

    fn record(&mut self, record: &PublicationRecord) -> Result<PublicationRecord> {
        self.initialise()?;
        let mut candidate = record.clone();
        candidate.validate()?;
        let mut connection = self.connection()?;
        let transaction = connection.transaction()?;
        let previous = transaction.query_row(
            "SELECT local_publication_id, local_batch_id, object_type, object_sha256, server_url,
                    submission_id, remote_object_id, state, posted_at, confirmed_at,
                    last_checked_at, integrity_id, error
               FROM relic_publication WHERE local_publication_id = ?1",
            [&candidate.local_publication_id.to_string()],
            row_to_record,
        );
        match previous {
            Ok(previous) => {
                if previous.local_batch_id != candidate.local_batch_id
                    || previous.object_type != candidate.object_type
                    || previous.object_sha256 != candidate.object_sha256
                    || previous.server_url != candidate.server_url
                {
                    bail!("an existing publication cannot change object or server identity");
                }
                validate_transition(previous.state, candidate.state)?;
            }
            Err(rusqlite::Error::QueryReturnedNoRows) => {}
            Err(error) => return Err(error.into()),
        }
        transaction.execute(
            "INSERT INTO relic_publication (
                 local_publication_id, local_batch_id, object_type, object_sha256, server_url,
                 submission_id, remote_object_id, state, posted_at, confirmed_at,
                 last_checked_at, integrity_id, error
             ) VALUES (?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13)
             ON CONFLICT(local_publication_id) DO UPDATE SET
                 submission_id=excluded.submission_id,
                 remote_object_id=excluded.remote_object_id,
                 state=excluded.state,
                 confirmed_at=excluded.confirmed_at,
                 last_checked_at=excluded.last_checked_at,
                 integrity_id=excluded.integrity_id,
                 error=excluded.error",
            params![
                candidate.local_publication_id.to_string(),
                candidate.local_batch_id.map(|value| value.to_string()),
                candidate.object_type,
                candidate.object_sha256,
                candidate.server_url,
                candidate.submission_id,
                candidate.remote_object_id,
                candidate.state.to_string(),
                candidate.posted_at,
                candidate.confirmed_at,
                candidate.last_checked_at,
                candidate.integrity_id,
                candidate.error,
            ],
        )?;
        transaction.commit()?;
        Ok(candidate)
    }
}

fn row_to_record(row: &rusqlite::Row<'_>) -> rusqlite::Result<PublicationRecord> {
    let local_id: String = row.get(0)?;
    let local_batch_id: Option<String> = row.get(1)?;
    let state: String = row.get(7)?;
    Ok(PublicationRecord {
        local_publication_id: Uuid::parse_str(&local_id).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                0,
                rusqlite::types::Type::Text,
                Box::new(error),
            )
        })?,
        local_batch_id: local_batch_id
            .map(|value| Uuid::parse_str(&value))
            .transpose()
            .map_err(|error| {
                rusqlite::Error::FromSqlConversionFailure(
                    1,
                    rusqlite::types::Type::Text,
                    Box::new(error),
                )
            })?,
        object_type: row.get(2)?,
        object_sha256: row.get(3)?,
        server_url: row.get(4)?,
        submission_id: row.get(5)?,
        remote_object_id: row.get(6)?,
        state: state.parse::<PublicationState>().map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(
                7,
                rusqlite::types::Type::Text,
                Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    error.to_string(),
                )),
            )
        })?,
        posted_at: row.get(8)?,
        confirmed_at: row.get(9)?,
        last_checked_at: row.get(10)?,
        integrity_id: row.get(11)?,
        error: row.get(12)?,
    })
}

struct JsonlStore {
    path: PathBuf,
}

impl JsonlStore {
    fn records(&self) -> Result<Vec<PublicationRecord>> {
        if !self.path.exists() {
            return Ok(Vec::new());
        }
        let contents = fs::read_to_string(&self.path)?;
        let mut snapshots = BTreeMap::new();
        for (index, line) in contents.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            let record: PublicationRecord = serde_json::from_str(line).with_context(|| {
                format!(
                    "invalid JSONL record {} in {}",
                    index + 1,
                    self.path.display()
                )
            })?;
            snapshots.insert(record.local_publication_id, record);
        }
        Ok(snapshots.into_values().collect())
    }
}

impl PublicationStore for JsonlStore {
    fn initialise(&mut self) -> Result<()> {
        ensure_parent(&self.path)?;
        OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        secure_file(&self.path)
    }

    fn lookup(&mut self, query: &PublicationQuery) -> Result<Vec<PublicationRecord>> {
        self.initialise()?;
        let mut records: Vec<_> = self
            .records()?
            .into_iter()
            .filter(|record| matches_query(record, query))
            .collect();
        records.sort_by(|left, right| right.last_checked_at.cmp(&left.last_checked_at));
        Ok(records)
    }

    fn record(&mut self, record: &PublicationRecord) -> Result<PublicationRecord> {
        self.initialise()?;
        let mut candidate = record.clone();
        candidate.validate()?;
        if let Some(previous) = self
            .records()?
            .into_iter()
            .find(|item| item.local_publication_id == candidate.local_publication_id)
        {
            if previous.local_batch_id != candidate.local_batch_id
                || previous.object_type != candidate.object_type
                || previous.object_sha256 != candidate.object_sha256
                || previous.server_url != candidate.server_url
            {
                bail!("an existing publication cannot change object or server identity");
            }
            validate_transition(previous.state, candidate.state)?;
        }
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        serde_json::to_writer(&mut file, &candidate)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
        Ok(candidate)
    }
}

struct CommandStore {
    program: PathBuf,
    arguments: Vec<String>,
    working_directory: Option<PathBuf>,
}

impl CommandStore {
    fn request<T: Serialize, R: DeserializeOwned>(
        &self,
        operation: &'static str,
        payload: T,
    ) -> Result<Vec<R>> {
        let request_id = Uuid::new_v4();
        let request = ProviderRequest {
            protocol: STORE_PROTOCOL,
            request_id,
            operation,
            payload,
        };
        let mut command = Command::new(&self.program);
        command.args(&self.arguments);
        if let Some(directory) = &self.working_directory {
            command.current_dir(directory);
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .with_context(|| format!("could not start provider {}", self.program.display()))?;
        {
            let mut input = child
                .stdin
                .take()
                .context("provider stdin was unavailable")?;
            serde_json::to_writer(&mut input, &request)?;
            input.write_all(b"\n")?;
        }
        let output = child.wait_with_output()?;
        if !output.status.success() {
            bail!(
                "provider {} failed: {}",
                self.program.display(),
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        let response: ProviderResponse<R> = serde_json::from_slice(&output.stdout)
            .context("provider did not return one valid JSON response")?;
        if response.protocol != STORE_PROTOCOL || response.request_id != request_id {
            bail!("provider response did not match the request protocol or ID");
        }
        if !response.ok {
            bail!(
                "provider rejected request: {}",
                response.error.unwrap_or_default()
            );
        }
        Ok(response.records)
    }
}

impl PublicationStore for CommandStore {
    fn initialise(&mut self) -> Result<()> {
        let _: Vec<PublicationRecord> = self.request("initialise", serde_json::json!({}))?;
        Ok(())
    }

    fn lookup(&mut self, query: &PublicationQuery) -> Result<Vec<PublicationRecord>> {
        self.request("lookup", query)
    }

    fn record(&mut self, record: &PublicationRecord) -> Result<PublicationRecord> {
        let records: Vec<PublicationRecord> = self.request("record", record)?;
        if records.len() != 1 {
            bail!("provider record response must contain exactly one record");
        }
        Ok(records.into_iter().next().expect("length checked"))
    }

    fn lookup_batches(&mut self, query: &BatchQuery) -> Result<Vec<PublicationBatchRecord>> {
        self.request("batch_lookup", query)
    }

    fn batch_members(&mut self, local_batch_id: Uuid) -> Result<Vec<BatchMemberRecord>> {
        self.request(
            "batch_members",
            serde_json::json!({"local_batch_id": local_batch_id}),
        )
    }

    fn local_inventory(&mut self) -> Result<Vec<LocalArtifactRecord>> {
        self.request("local_inventory", serde_json::json!({}))
    }
}

struct NullStore;

impl PublicationStore for NullStore {
    fn initialise(&mut self) -> Result<()> {
        Ok(())
    }

    fn lookup(&mut self, _query: &PublicationQuery) -> Result<Vec<PublicationRecord>> {
        Ok(Vec::new())
    }

    fn record(&mut self, record: &PublicationRecord) -> Result<PublicationRecord> {
        let mut record = record.clone();
        record.validate()?;
        Ok(record)
    }
}

fn ensure_parent(path: &Path) -> Result<()> {
    if path
        .symlink_metadata()
        .is_ok_and(|metadata| metadata.file_type().is_symlink())
    {
        bail!("publication store cannot be a symlink");
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    Ok(())
}

#[cfg(unix)]
fn secure_file(path: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
fn secure_file(_path: &Path) -> Result<()> {
    Ok(())
}
