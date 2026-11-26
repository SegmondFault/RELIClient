# RELIClient

`relic-client` is the machine-readable command-line client between evidence
producers such as FIDB-gen and a RELIC server. It keeps local publication state
separate from RELIC's authoritative submission state.

RELIClient and FIDB-gen remain independent programs. RELIClient can use its own
SQLite or JSONL ledger without FIDB-gen, and FIDB-gen does not require
RELIClient for generation work. Their optional integration is a subprocess
adapter over a versioned JSON-lines protocol, not a source-code dependency.

This first implementation provides:

- config-selected `sqlite`, `jsonl`, `command`, and `none` publication stores;
- exact local lookup by object type, SHA-256, submission ID, state or local ID;
- state transitions from `staged` to `admitted` or `rejected`, and from
  `admitted` to `revoked`;
- reconciliation of staged entries with `GET /v1/submissions/{id}`;
- JSON output on stdout and errors on stderr; and
- a versioned JSON-lines command-provider protocol for host applications.

The client performs key-based login and can canonically sign and stage BSim
objects. It never stores the private key or bearer token, and never infers that
a local hash is admitted merely because an upload was attempted. `posted`
means RELIC returned `admitted`.

## Build

```sh
cargo build --release --locked
```

The executable is `target/release/relic-client`.

## Configuration

Every command takes `--config`, or reads `RELIC_CLIENT_CONFIG`. Paths are
resolved relative to the config file.

Standalone SQLite:

```toml
[server]
url = "https://relic.example"
token_environment = "RELIC_ACCESS_TOKEN"

[identity]
key = "/home/analyst/.ssh/relic_ed25519"
# Optional for an encrypted key; this file must contain only the passphrase.
key_passphrase_file = "/home/analyst/.config/relic/key-passphrase"

[publication_store]
backend = "sqlite"
path = "state/publications.sqlite3"
```

FIDB-gen provider:

```toml
[server]
url = "https://relic.example"
token_environment = "RELIC_ACCESS_TOKEN"

[publication_store]
backend = "command"
program = "uv"
arguments = [
  "run", "fidb-relic-posting",
  "--database", "var/relic-publications.sqlite3",
  "provider",
]
working_directory = "/path/to/FIDB-POC-unified"
```

Other applications can implement the same command-provider protocol without
using SQLite. JSONL provides an append-only portable ledger; `none` makes the
client explicitly stateless.

## Commands

```sh
relic-client --config relic-client.toml init

relic-client --config relic-client.toml record \
  --object-type bsim \
  --sha256 "$OBJECT_SHA256" \
  --state staged \
  --submission-id "$SUBMISSION_ID"

relic-client --config relic-client.toml status \
  --object-type bsim --sha256 "$OBJECT_SHA256"

# `check` is a programmatic alias for `status`.
relic-client --config relic-client.toml check \
  --object-type bsim --sha256 "$OBJECT_SHA256"

export RELIC_ACCESS_TOKEN='short-lived bearer token'
relic-client --config relic-client.toml sync

# Or omit RELIC_ACCESS_TOKEN and authenticate with [identity].
relic-client --config relic-client.toml login

relic-client --config relic-client.toml submit-bsim \
  --analyst-id "$ANALYST_ID" --source-id "$SOURCE_ID" \
  --object bsim.json --functions links.json

relic-client --config relic-client.toml proof --integrity-id 42
```

`sync` checks staged records with submission IDs against the configured RELIC
server. It records the authoritative state and `integrity_id` returned by the
server. `sync --all` rechecks every locally known submission.

## Provider protocol

The command backend starts the configured program once per operation, writes
one JSON request to stdin, closes stdin, and reads one JSON response from
stdout. Both carry:

```json
{
  "protocol": "relic-publication-store-v1",
  "request_id": "uuid",
  "operation": "lookup",
  "payload": {}
}
```

Operations are `initialise`, `lookup`, and `record`. Responses repeat the
protocol and request ID, provide `ok`, and return zero or more `records`.
Program arguments are passed directly without a shell.
