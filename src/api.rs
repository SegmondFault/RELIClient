use std::{
    env,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::Path,
};

use anyhow::{Context, Result, bail};
use md5::{Digest as Md5Digest, Md5};
use reqwest::{
    blocking::{Body, Client},
    header::{CONTENT_LENGTH, CONTENT_TYPE},
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest as ShaDigest, Sha256};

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
    pub fn health(config: &ServerConfig) -> Result<Value> {
        let base_url = config.url.trim_end_matches('/');
        let url = format!("{base_url}/healthz");
        let response = Client::builder()
            .build()?
            .get(&url)
            .send()
            .with_context(|| format!("could not query {url}"))?;
        Self::json_response(response, "health endpoint")
    }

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

    pub fn submissions(&self) -> Result<Value> {
        self.get_json("/v1/submissions?limit=100")
    }

    pub fn registrations(&self, status: &str) -> Result<Value> {
        self.get_json(&format!("/v1/registrations?status={status}"))
    }

    pub fn registrations_boundary(&self, status: &str) -> Result<Value> {
        let path = format!("/v1/registrations?status={status}");
        let url = format!("{}{}", self.base_url, path);
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| format!("could not query {url}"))?;
        Self::boundary_response(response)
    }

    /// Exercise the admission boundary without creating a valid submission.
    /// Success means RELIC rejected the deliberately unsigned body.
    pub fn assert_unsigned_bsim_rejected(&self) -> Result<Value> {
        let url = format!("{}/v1/bsim", self.base_url);
        let response = self
            .client
            .post(&url)
            .bearer_auth(&self.token)
            .json(&serde_json::json!({}))
            .send()
            .with_context(|| format!("could not run unsigned admission probe against {url}"))?;
        let status = response.status();
        let body = response.text().unwrap_or_default();
        if status.is_success() {
            bail!("RELIC accepted a deliberately unsigned BSim probe ({status})");
        }
        Ok(serde_json::json!({
            "rejected": true,
            "status": status.as_u16(),
            "response": body,
        }))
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

    pub fn upload_bsim_bundle(&self, bundle: &Path, expected: &Value) -> Result<Value> {
        let sha256 = expected
            .get("sha256")
            .and_then(Value::as_str)
            .context("object_json.bundle.sha256 is missing")?
            .to_ascii_lowercase();
        if sha256.len() != 64 || !sha256.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("object_json.bundle.sha256 must contain 64 hexadecimal characters");
        }
        let expected_bytes = expected
            .get("bytes")
            .and_then(Value::as_u64)
            .context("object_json.bundle.bytes is missing")?;
        let expected_md5 = expected
            .get("md5")
            .and_then(Value::as_str)
            .context("object_json.bundle.md5 is missing")?
            .to_ascii_lowercase();

        let mut file = File::open(bundle)
            .with_context(|| format!("could not open BSim bundle {}", bundle.display()))?;
        let length = file.metadata()?.len();
        if length != expected_bytes {
            bail!("BSim bundle size mismatch: object_json={expected_bytes}, file={length}");
        }
        let mut actual_sha256 = Sha256::new();
        let mut actual_md5 = Md5::new();
        let mut buffer = [0_u8; 64 * 1024];
        loop {
            let count = file.read(&mut buffer)?;
            if count == 0 {
                break;
            }
            actual_sha256.update(&buffer[..count]);
            actual_md5.update(&buffer[..count]);
        }
        let actual_sha256 = hex::encode(actual_sha256.finalize());
        let actual_md5 = hex::encode(actual_md5.finalize());
        if actual_sha256 != sha256 || actual_md5 != expected_md5 {
            bail!(
                "BSim bundle digest mismatch: expected sha256={sha256} md5={expected_md5}, got sha256={actual_sha256} md5={actual_md5}"
            );
        }

        let file = File::open(bundle)
            .with_context(|| format!("could not reopen BSim bundle {}", bundle.display()))?;
        let upload_url = format!("{}/v1/bsim-objects/{sha256}", self.base_url);
        let response = self
            .client
            .put(&upload_url)
            .bearer_auth(&self.token)
            .header(CONTENT_LENGTH, length)
            .body(Body::sized(file, length))
            .send()
            .with_context(|| format!("could not upload BSim bundle to {upload_url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for BSim bundle upload: {}",
                response.text().unwrap_or_default()
            );
        }
        Ok(response.json()?)
    }

    pub fn submit_bsim_with_bundle(
        &self,
        submission: &SignedBsim,
        bundle: Option<&Path>,
    ) -> Result<(Option<Value>, SubmissionStatus)> {
        let object: Value = serde_json::from_str(&submission.object_json)
            .context("signed BSim object_json is not valid JSON")?;
        let bundle_metadata = object.get("bundle");
        let upload = match (bundle_metadata, bundle) {
            (Some(metadata), Some(path)) => Some(self.upload_bsim_bundle(path, metadata)?),
            (Some(_), None) => {
                bail!("BSim object declares a bundle but no local bundle path was supplied")
            }
            (None, Some(_)) => {
                bail!("a local BSim bundle was supplied but object_json has no bundle metadata")
            }
            (None, None) => None,
        };
        Ok((upload, self.submit_bsim(submission)?))
    }

    pub fn submit_fidbf(
        &self,
        signed_manifest: &str,
        fidbf_object: &Path,
        sha256: &str,
    ) -> Result<(Value, SubmissionStatus)> {
        let file = File::open(fidbf_object)
            .with_context(|| format!("could not open {}", fidbf_object.display()))?;
        let length = file.metadata()?.len();
        let upload_path = format!("/v1/fidbf-objects/{sha256}");
        let upload_url = format!("{}{}", self.base_url, upload_path);
        let response = self
            .client
            .put(&upload_url)
            .bearer_auth(&self.token)
            .header(CONTENT_LENGTH, length)
            .body(Body::sized(file, length))
            .send()
            .with_context(|| format!("could not upload FIDBF object to {upload_url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for FIDBF object upload: {}",
                response.text().unwrap_or_default()
            );
        }
        let upload: Value = response.json()?;

        let manifest_url = format!("{}/v1/fidbf", self.base_url);
        let response = self
            .client
            .post(&manifest_url)
            .bearer_auth(&self.token)
            .header(CONTENT_TYPE, "application/json")
            .body(signed_manifest.to_owned())
            .send()
            .with_context(|| format!("could not submit FIDBF manifest to {manifest_url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for FIDBF manifest submission: {}",
                response.text().unwrap_or_default()
            );
        }
        Ok((upload, response.json()?))
    }

    pub fn catalogue_list(
        &self,
        resource: &str,
        after: Option<&str>,
        limit: u16,
        filters: &[(String, String)],
    ) -> Result<Value> {
        let url = format!("{}/v1/{resource}", self.base_url);
        let mut request = self.client.get(&url).bearer_auth(&self.token);
        request = request.query(&[("limit", limit.to_string())]);
        if let Some(after) = after {
            request = request.query(&[("after", after)]);
        }
        request = request.query(filters);
        let response = request
            .send()
            .with_context(|| format!("could not query {url}"))?;
        Self::json_response(response, resource)
    }

    pub fn catalogue_get(&self, resource: &str, identifier: &str) -> Result<Value> {
        self.get_json(&format!("/v1/{resource}/{identifier}"))
    }

    pub fn fidbf_memberships(&self, fidbf_id: &str) -> Result<Value> {
        self.get_json(&format!("/v1/fidbf/{fidbf_id}/memberships"))
    }

    pub fn bsim_signatures(&self, bsim_id: &str) -> Result<Value> {
        self.get_json(&format!("/v1/bsim/{bsim_id}/signatures"))
    }

    pub fn similar_bsim_signatures(
        &self,
        signature_id: &str,
        limit: u16,
        min_similarity: f64,
        probe_features: u16,
        exact: bool,
    ) -> Result<Value> {
        let url = format!(
            "{}/v1/bsim-signatures/{signature_id}/similar",
            self.base_url
        );
        let response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .query(&[
                ("limit", limit.to_string()),
                ("min_similarity", min_similarity.to_string()),
                ("probe_features", probe_features.to_string()),
                ("exact", exact.to_string()),
            ])
            .send()
            .with_context(|| format!("could not query {url}"))?;
        Self::json_response(response, "BSim similarity endpoint")
    }

    pub fn compare_bsim_signatures(&self, left_id: &str, right_id: &str) -> Result<Value> {
        self.get_json(&format!("/v1/bsim-signatures/{left_id}/cosine/{right_id}"))
    }

    pub fn download_fidbf(&self, fidbf_id: &str, output: &Path) -> Result<Value> {
        if output.exists() {
            bail!("refusing to overwrite existing output {}", output.display());
        }
        let path = format!("/v1/fidbf/{fidbf_id}/download");
        let url = format!("{}{}", self.base_url, path);
        let mut response = self
            .client
            .get(&url)
            .bearer_auth(&self.token)
            .send()
            .with_context(|| format!("could not download {url}"))?;
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for {path}: {}",
                response.text().unwrap_or_default()
            );
        }
        let expected_sha256 = response
            .headers()
            .get("x-content-sha256")
            .context("RELIC download omitted X-Content-SHA256")?
            .to_str()?
            .to_owned();
        let expected_md5 = response
            .headers()
            .get("x-content-md5")
            .context("RELIC download omitted X-Content-MD5")?
            .to_str()?
            .to_owned();
        let temporary = output.with_extension(format!("part-{}", std::process::id()));
        let result = (|| -> Result<(u64, String, String)> {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temporary)
                .with_context(|| format!("could not create {}", temporary.display()))?;
            let mut sha256 = Sha256::new();
            let mut md5 = Md5::new();
            let mut size = 0_u64;
            let mut buffer = [0_u8; 64 * 1024];
            loop {
                let count = response.read(&mut buffer)?;
                if count == 0 {
                    break;
                }
                file.write_all(&buffer[..count])?;
                sha256.update(&buffer[..count]);
                md5.update(&buffer[..count]);
                size += count as u64;
            }
            file.sync_all()?;
            Ok((
                size,
                hex::encode(sha256.finalize()),
                hex::encode(md5.finalize()),
            ))
        })();
        let (size, actual_sha256, actual_md5) = match result {
            Ok(result) => result,
            Err(error) => {
                let _ = fs::remove_file(&temporary);
                return Err(error);
            }
        };
        if actual_sha256 != expected_sha256 || actual_md5 != expected_md5 {
            let _ = fs::remove_file(&temporary);
            bail!(
                "download digest mismatch: expected sha256={expected_sha256} md5={expected_md5}, got sha256={actual_sha256} md5={actual_md5}"
            );
        }
        fs::rename(&temporary, output).with_context(|| {
            format!(
                "could not move verified download {} to {}",
                temporary.display(),
                output.display()
            )
        })?;
        Ok(serde_json::json!({
            "fidbf_id": fidbf_id,
            "output": output,
            "size_bytes": size,
            "sha256": actual_sha256,
            "md5": actual_md5,
            "verified": true,
        }))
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

    fn json_response(response: reqwest::blocking::Response, what: &str) -> Result<Value> {
        if !response.status().is_success() {
            let status = response.status();
            bail!(
                "RELIC returned {status} for {what}: {}",
                response.text().unwrap_or_default()
            );
        }
        Ok(response.json()?)
    }

    fn boundary_response(response: reqwest::blocking::Response) -> Result<Value> {
        let status = response.status();
        let body = response.text().unwrap_or_default();
        let parsed = serde_json::from_str::<Value>(&body).unwrap_or(Value::String(body));
        Ok(serde_json::json!({
            "allowed": status.is_success(),
            "status": status.as_u16(),
            "response": parsed,
        }))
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
