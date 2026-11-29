use std::fmt;
use std::str::FromStr;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const STORE_PROTOCOL: &str = "relic-publication-store-v1";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PublicationState {
    Staged,
    Admitted,
    Rejected,
    Revoked,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BatchState {
    Ready,
    Uploading,
    Admitted,
    Rejected,
    Revoked,
}

impl fmt::Display for BatchState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Ready => "ready",
            Self::Uploading => "uploading",
            Self::Admitted => "admitted",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        })
    }
}

impl FromStr for BatchState {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "ready" => Ok(Self::Ready),
            "uploading" => Ok(Self::Uploading),
            "admitted" => Ok(Self::Admitted),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            _ => bail!("unknown batch state {value:?}"),
        }
    }
}

impl PublicationState {
    pub fn posted(self) -> bool {
        matches!(self, Self::Admitted | Self::Revoked)
    }
}

impl fmt::Display for PublicationState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Staged => "staged",
            Self::Admitted => "admitted",
            Self::Rejected => "rejected",
            Self::Revoked => "revoked",
        })
    }
}

impl FromStr for PublicationState {
    type Err = anyhow::Error;

    fn from_str(value: &str) -> Result<Self> {
        match value {
            "staged" => Ok(Self::Staged),
            "admitted" => Ok(Self::Admitted),
            "rejected" => Ok(Self::Rejected),
            "revoked" => Ok(Self::Revoked),
            _ => bail!("unknown publication state {value:?}"),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PublicationRecord {
    pub local_publication_id: Uuid,
    #[serde(default)]
    pub local_batch_id: Option<Uuid>,
    pub object_type: String,
    pub object_sha256: String,
    pub server_url: String,
    pub submission_id: Option<String>,
    pub remote_object_id: Option<String>,
    pub state: PublicationState,
    pub posted_at: String,
    pub confirmed_at: Option<String>,
    pub last_checked_at: String,
    pub integrity_id: Option<i64>,
    pub error: Option<String>,
}

impl PublicationRecord {
    pub fn validate(&mut self) -> Result<()> {
        self.object_type = self.object_type.trim().to_ascii_lowercase();
        self.object_sha256 = self.object_sha256.trim().to_ascii_lowercase();
        self.server_url = self.server_url.trim().trim_end_matches('/').to_string();
        if self.object_type.is_empty()
            || !self.object_type.chars().all(|character| {
                character.is_ascii_lowercase()
                    || character.is_ascii_digit()
                    || "_-".contains(character)
            })
        {
            bail!("object_type must be a lowercase token");
        }
        if self.object_sha256.len() != 64
            || !self
                .object_sha256
                .chars()
                .all(|character| character.is_ascii_hexdigit())
        {
            bail!("object_sha256 must contain 64 hexadecimal characters");
        }
        if self.server_url.is_empty() {
            bail!("server_url must not be empty");
        }
        if self.integrity_id.is_some_and(|value| value <= 0) {
            bail!("integrity_id must be positive");
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct PublicationQuery {
    pub local_publication_id: Option<Uuid>,
    pub local_batch_id: Option<Uuid>,
    pub object_type: Option<String>,
    pub object_sha256: Option<String>,
    pub server_url: Option<String>,
    pub submission_id: Option<String>,
    pub state: Option<PublicationState>,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct BatchQuery {
    pub local_batch_id: Option<Uuid>,
    pub server_url: Option<String>,
    pub state: Option<BatchState>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct PublicationBatchRecord {
    pub local_batch_id: Uuid,
    pub label: Option<String>,
    pub server_url: String,
    pub manifest_sha256: String,
    pub state: BatchState,
    pub member_count: i64,
    pub staged_count: i64,
    pub admitted_count: i64,
    pub rejected_count: i64,
    pub revoked_count: i64,
    pub created_at: String,
    pub ready_at: String,
    pub last_checked_at: String,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BatchMemberRecord {
    pub local_batch_id: Uuid,
    pub ordinal: i64,
    pub object_type: String,
    pub object_sha256: String,
    pub local_path: String,
    pub local_publication_id: Option<Uuid>,
    pub submission_id: Option<String>,
    pub remote_object_id: Option<String>,
    pub state: Option<PublicationState>,
    pub integrity_id: Option<i64>,
    pub error: Option<String>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct LocalArtifactRecord {
    pub object_type: String,
    pub local_path: String,
    pub size_bytes: u64,
    pub modified_ns: u64,
}

#[derive(Debug, Serialize)]
pub struct ProviderRequest<T> {
    pub protocol: &'static str,
    pub request_id: Uuid,
    pub operation: &'static str,
    pub payload: T,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(bound(deserialize = "T: Deserialize<'de>"))]
pub struct ProviderResponse<T> {
    pub protocol: String,
    pub request_id: Uuid,
    pub ok: bool,
    #[serde(default)]
    pub records: Vec<T>,
    pub error: Option<String>,
}
