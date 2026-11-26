use std::env;

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use serde::Deserialize;
use serde_json::Value;

use crate::config::ServerConfig;
use crate::model::{PublicationRecord, PublicationState};

#[derive(Debug, Deserialize)]
struct SubmissionStatus {
    submission_id: String,
    kind: String,
    status: String,
    result: Option<Value>,
    error: Option<String>,
}

pub struct RelicApi {
    base_url: String,
    token: String,
    client: Client,
}

impl RelicApi {
    pub fn from_config(config: &ServerConfig) -> Result<Self> {
        let token = env::var(&config.token_environment).with_context(|| {
            format!(
                "environment variable {} does not contain a RELIC access token",
                config.token_environment
            )
        })?;
        Ok(Self {
            base_url: config.url.trim_end_matches('/').to_string(),
            token,
            client: Client::builder().build()?,
        })
    }

    pub fn submission(&self, submission_id: &str) -> Result<RemoteReceipt> {
        let url = format!("{}/v1/submissions/{}", self.base_url, submission_id);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| format!("could not query {url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            let body = response.text().unwrap_or_default();
            bail!("RELIC returned {status} for submission {submission_id}: {body}");
        }
        let status: SubmissionStatus = response.json()?;
        let state = match status.status.as_str() {
            "pending" => PublicationState::Staged,
            "admitted" => PublicationState::Admitted,
            "rejected" => PublicationState::Rejected,
            other => bail!("RELIC returned unknown submission status {other:?}"),
        };
        let integrity_id = status
            .result
            .as_ref()
            .and_then(|result| result.get("integrity_id"))
            .and_then(Value::as_i64);
        Ok(RemoteReceipt {
            submission_id: status.submission_id.clone(),
            remote_object_id: if state == PublicationState::Admitted {
                Some(status.submission_id)
            } else {
                None
            },
            object_type: status.kind,
            state,
            integrity_id,
            error: status.error,
        })
    }
}

pub struct RemoteReceipt {
    pub submission_id: String,
    pub remote_object_id: Option<String>,
    pub object_type: String,
    pub state: PublicationState,
    pub integrity_id: Option<i64>,
    pub error: Option<String>,
}

impl RemoteReceipt {
    pub fn apply(
        self,
        record: &PublicationRecord,
        checked_at: String,
    ) -> Result<PublicationRecord> {
        if self.object_type != record.object_type {
            bail!(
                "submission {} is {}, but the local ledger says {}",
                self.submission_id,
                self.object_type,
                record.object_type
            );
        }
        let mut updated = record.clone();
        updated.submission_id = Some(self.submission_id);
        updated.remote_object_id = self.remote_object_id.or(updated.remote_object_id);
        updated.state = self.state;
        updated.last_checked_at = checked_at.clone();
        if self.state.posted() && updated.confirmed_at.is_none() {
            updated.confirmed_at = Some(checked_at);
        }
        updated.integrity_id = self.integrity_id.or(updated.integrity_id);
        updated.error = self.error;
        Ok(updated)
    }
}
