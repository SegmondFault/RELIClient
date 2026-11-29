use std::{fs, path::Path};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signer as _, SigningKey};
use md5::Md5;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use ssh_key::PrivateKey;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const LOGIN_RECORD_DOMAIN: &[u8] = b"RELIC:login-challenge:v1";
pub const LOGIN_SIGNATURE_DOMAIN: &[u8] = b"RELIC:login-signature:v1";
pub const BSIM_RECORD_DOMAIN: &[u8] = b"RELIC:analyst-bsim:v1";
pub const BSIM_SIGNATURE_DOMAIN: &[u8] = b"RELIC:analyst-bsim-signature:v1";

pub struct KeySigner(SigningKey);

impl KeySigner {
    pub fn from_openssh_file(path: &Path, passphrase_file: Option<&Path>) -> Result<Self> {
        let encoded = Zeroizing::new(
            fs::read(path).with_context(|| format!("could not read key {}", path.display()))?,
        );
        let parsed = PrivateKey::from_openssh(&*encoded)
            .with_context(|| format!("{} is not an OpenSSH private key", path.display()))?;
        let decrypted = if parsed.is_encrypted() {
            let passphrase_path =
                passphrase_file.context("encrypted key requires --key-passphrase-file")?;
            let mut passphrase = Zeroizing::new(fs::read(passphrase_path).with_context(|| {
                format!("could not read passphrase {}", passphrase_path.display())
            })?);
            if passphrase.ends_with(b"\r\n") {
                let new_len = passphrase.len() - 2;
                passphrase.truncate(new_len);
            } else if passphrase.ends_with(b"\n") {
                let new_len = passphrase.len() - 1;
                passphrase.truncate(new_len);
            }
            parsed
                .decrypt(&*passphrase)
                .context("could not decrypt OpenSSH key")?
        } else {
            parsed
        };
        let keypair = decrypted
            .key_data()
            .ed25519()
            .context("private key must be Ed25519")?;
        let seed = Zeroizing::new(keypair.private.to_bytes());
        Ok(Self(SigningKey::from_bytes(&seed)))
    }

    pub fn public_key(&self) -> [u8; 32] {
        self.0.verifying_key().to_bytes()
    }

    pub fn sign_digest(&self, domain: &[u8], digest: &[u8; 32]) -> [u8; 64] {
        self.0.sign(&signing_message(domain, digest)).to_bytes()
    }
}

pub fn encode_fields(domain: &[u8], fields: &[&[u8]]) -> Vec<u8> {
    let mut output = Vec::new();
    frame(&mut output, domain);
    for field in fields {
        frame(&mut output, field);
    }
    output
}

fn frame(output: &mut Vec<u8>, value: &[u8]) {
    output.extend_from_slice(&(value.len() as u64).to_be_bytes());
    output.extend_from_slice(value);
}

fn digest(value: &[u8]) -> [u8; 32] {
    <Sha256 as sha2::Digest>::digest(value).into()
}

fn signing_message(domain: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    let mut message = Vec::new();
    frame(&mut message, domain);
    message.extend_from_slice(digest);
    message
}

#[derive(Clone, Debug, Deserialize)]
pub struct Challenge {
    pub challenge_id: Uuid,
    pub nonce: String,
    pub audience: String,
    pub expires_at_unix_micros: i64,
}

pub fn sign_login(challenge: &Challenge, signer: &KeySigner) -> Result<String> {
    let nonce = hex::decode(&challenge.nonce).context("challenge nonce is not hexadecimal")?;
    if nonce.len() != 32 {
        bail!("challenge nonce must be 32 bytes");
    }
    let public_key = signer.public_key();
    let record = encode_fields(
        LOGIN_RECORD_DOMAIN,
        &[
            challenge.challenge_id.as_bytes(),
            &nonce,
            challenge.audience.as_bytes(),
            &challenge.expires_at_unix_micros.to_be_bytes(),
            &public_key,
        ],
    );
    Ok(hex::encode(
        signer.sign_digest(LOGIN_SIGNATURE_DOMAIN, &digest(&record)),
    ))
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct FunctionLink {
    pub function_id: Uuid,
    pub binary_id: Uuid,
}

#[derive(Clone, Debug, Serialize)]
pub struct SignedBsim {
    pub bsim_id: Uuid,
    pub analyst_id: Uuid,
    pub source_id: Uuid,
    pub object_json: String,
    pub functions: Vec<FunctionLink>,
    pub signature: String,
}

pub fn sign_bsim(
    signer: &KeySigner,
    bsim_id: Uuid,
    analyst_id: Uuid,
    source_id: Uuid,
    object_json: String,
    functions: Vec<FunctionLink>,
) -> Result<SignedBsim> {
    let object: serde_json::Value = serde_json::from_str(&object_json)?;
    if !object.is_object() {
        bail!("BSim object must be a JSON object");
    }
    let is_bundle = object.get("bundle").is_some();
    if functions.len() > 10_000 || (!is_bundle && functions.is_empty()) {
        bail!(
            "a non-bundle BSim submission must contain 1 to 10000 function links; a bundle may contain 0 to 10000"
        );
    }
    let mut links: Vec<[u8; 32]> = functions
        .iter()
        .map(|link| {
            let mut bytes = [0_u8; 32];
            bytes[..16].copy_from_slice(link.function_id.as_bytes());
            bytes[16..].copy_from_slice(link.binary_id.as_bytes());
            bytes
        })
        .collect();
    links.sort_unstable();
    let original_count = links.len();
    links.dedup();
    if links.len() != original_count {
        bail!("BSim function links must be distinct");
    }
    let sha256 = hex::encode(<Sha256 as sha2::Digest>::digest(object_json.as_bytes()));
    let md5 = hex::encode(<Md5 as md5::Digest>::digest(object_json.as_bytes()));
    let link_bytes: Vec<u8> = links.into_iter().flatten().collect();
    let record = encode_fields(
        BSIM_RECORD_DOMAIN,
        &[
            bsim_id.as_bytes(),
            analyst_id.as_bytes(),
            source_id.as_bytes(),
            sha256.as_bytes(),
            md5.as_bytes(),
            &link_bytes,
        ],
    );
    let signature = hex::encode(signer.sign_digest(BSIM_SIGNATURE_DOMAIN, &digest(&record)));
    Ok(SignedBsim {
        bsim_id,
        analyst_id,
        source_id,
        object_json,
        functions,
        signature,
    })
}

pub fn object_sha256(object_json: &str) -> String {
    hex::encode(<Sha256 as sha2::Digest>::digest(object_json.as_bytes()))
}
