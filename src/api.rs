use std::env;

use anyhow::{Context, Result, bail};
use reqwest::blocking::Client;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::config::{IdentityConfig, ServerConfig};
use crate::crypto::{Challenge, KeySigner, SignedBsim, sign_login};
use crate::model::{PublicationRecord, PublicationState};

#[derive(Debug, Deserialize, Serialize)]
pub struct SubmissionStatus {
    pub submission_id: String,
    pub kind: String,
    pub status: String,
    pub result: Option<Value>,
    pub error: Option<String>,
}

pub struct RelicApi {
    base_url: String,
    token: String,
    client: Client,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct Identity {
    pub user_id: String,
    pub role: Option<String>,
    pub owner_type: String,
    pub public_key: String,
    pub created_at: String,
    pub revoked: bool,
}

#[derive(Debug, Deserialize)]
struct TokenResponse {
    access_token: String,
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

    pub fn login(config: &ServerConfig, identity: &IdentityConfig) -> Result<Self> {
        let base_url = config.url.trim_end_matches('/').to_string();
        let client = Client::builder().build()?;
        let signer =
            KeySigner::from_openssh_file(&identity.key, identity.key_passphrase_file.as_deref())?;
        let challenge_url = format!("{base_url}/v1/auth/challenge");
        let response = client
            .post(&challenge_url)
            .json(&serde_json::json!({"purpose": "login"}))
            .send()
            .with_context(|| format!("could not request challenge from {challenge_url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for login challenge: {}",
                response.text().unwrap_or_default()
            );
        }
        let challenge: Challenge = response.json()?;
        let login_url = format!("{base_url}/v1/auth/login");
        let response = client
            .post(&login_url)
            .json(&serde_json::json!({
                "challenge_id": challenge.challenge_id,
                "public_key": hex::encode(signer.public_key()),
                "signature": sign_login(&challenge, &signer)?,
            }))
            .send()
            .with_context(|| format!("could not log in to {login_url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for login: {}",
                response.text().unwrap_or_default()
            );
        }
        let token: TokenResponse = response.json()?;
        Ok(Self {
            base_url,
            token: token.access_token,
            client,
        })
    }

    pub fn authenticated(config: &ServerConfig, identity: Option<&IdentityConfig>) -> Result<Self> {
        match env::var(&config.token_environment) {
            Ok(_) => Self::from_config(config),
            Err(_) => Self::login(
                config,
                identity.context("no bearer token or [identity] key configured")?,
            ),
        }
    }

    pub fn me(&self) -> Result<Identity> {
        self.get_json("/v1/me")
    }

    pub fn submit_bsim(&self, submission: &SignedBsim) -> Result<SubmissionStatus> {
        let url = format!("{}/v1/bsim", self.base_url);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.token)
            .json(submission)
            .send()
            .with_context(|| format!("could not submit BSim to {url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for BSim submission: {}",
                response.text().unwrap_or_default()
            );
        }
        Ok(response.json()?)
    }

    pub fn inclusion_proof(&self, integrity_id: i64) -> Result<Value> {
        self.get_json(&format!("/v1/integrity/{integrity_id}/proof"))
    }

    fn get_json<T: serde::de::DeserializeOwned>(&self, path: &str) -> Result<T> {
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| format!("could not query {url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for {path}: {}",
                response.text().unwrap_or_default()
            );
        }
        Ok(response.json()?)
    }

    pub fn submission(&self, submission_id: &str) -> Result<RemoteReceipt> {
        let status: SubmissionStatus =
            self.get_json(&format!("/v1/submissions/{submission_id}"))?;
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
