use std::fs;
use std::path::{Path, PathBuf};

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub server: ServerConfig,
    #[serde(default)]
    pub identity: Option<IdentityConfig>,
    pub publication_store: PublicationStoreConfig,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ServerConfig {
    pub url: String,
    #[serde(default = "default_token_environment")]
    pub token_environment: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IdentityConfig {
    #[serde(default)]
    pub display_name: Option<String>,
    pub key: PathBuf,
    #[serde(default)]
    pub key_passphrase_file: Option<PathBuf>,
}

fn default_token_environment() -> String {
    "RELIC_ACCESS_TOKEN".to_string()
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "backend", rename_all = "snake_case", deny_unknown_fields)]
pub enum PublicationStoreConfig {
    Sqlite {
        path: PathBuf,
    },
    Jsonl {
        path: PathBuf,
    },
    Command {
        program: PathBuf,
        #[serde(default)]
        arguments: Vec<String>,
        #[serde(default)]
        working_directory: Option<PathBuf>,
    },
    None,
}

impl ClientConfig {
    pub fn load(path: &Path) -> Result<Self> {
        let contents = fs::read_to_string(path)
            .with_context(|| format!("could not read config {}", path.display()))?;
        let mut config: Self = toml::from_str(&contents)
            .with_context(|| format!("invalid config {}", path.display()))?;
        let base = path.parent().unwrap_or_else(|| Path::new("."));
        config.publication_store.resolve_paths(base);
        if let Some(identity) = &mut config.identity {
            identity.display_name = identity
                .display_name
                .take()
                .map(|value| value.trim().to_string())
                .filter(|value| !value.is_empty());
            if identity.key.is_relative() {
                identity.key = base.join(&identity.key);
            }
            if let Some(path) = &mut identity.key_passphrase_file
                && path.is_relative()
            {
                *path = base.join(&*path);
            }
        }
        config.server.url = config.server.url.trim().trim_end_matches('/').to_string();
        Ok(config)
    }
}

impl PublicationStoreConfig {
    fn resolve_paths(&mut self, base: &Path) {
        match self {
            Self::Sqlite { path } | Self::Jsonl { path } if path.is_relative() => {
                *path = base.join(&*path);
            }
            Self::Command {
                program,
                working_directory,
                ..
            } => {
                if program.is_relative() && program.components().count() > 1 {
                    *program = base.join(&*program);
                }
                if let Some(directory) = working_directory
                    && directory.is_relative()
                {
                    *directory = base.join(&*directory);
                }
            }
            _ => {}
        }
    }
}
