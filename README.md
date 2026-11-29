# RELIClient

`relic-client` is the command-line client between evidence producers such as
FIDB-gen and a RELIC server. It keeps local publication state separate from
RELIC's authoritative submission state. With no subcommand it opens an
interactive operator console; every explicit subcommand retains stable JSON
output for scripts.

RELIClient and FIDB-gen remain independent programs. RELIClient can use its own
SQLite or JSONL ledger without FIDB-gen, and FIDB-gen does not require
RELIClient for generation work. Their optional integration is a subprocess
adapter over a versioned JSON-lines protocol, not a source-code dependency.

This implementation provides:

- config-selected `sqlite`, `jsonl`, `command`, and `none` publication stores;
- exact local lookup by object type, SHA-256, submission ID, state or local ID;
- state transitions from `staged` to `admitted` or `rejected`, and from
  `admitted` to `revoked`;
- reconciliation of staged entries with `GET /v1/submissions/{id}`;
- complete local publication-batch projection from a producer-owned command
  backend, including member receipts and aggregate state;
- atomic FIDBF admission delivery (object upload, signed manifest submission,
  and local receipt tracking);
- authenticated catalogue list/get operations for viewers, analysts and
  moderators;
- ordered aggregate-FIDBF membership inspection from both the CLI and TUI;
- digest-checked FIDBF downloads that are only renamed into place after both
  SHA-256 and MD5 match the server's catalogue headers;
- a zero-argument DOS-style operator console with role-aware Queries, Uploads,
  Verification and Account screens;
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
display_name = "Analyst"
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

## Operator console

Run the client with a config and no subcommand:

```sh
relic-client --config relic-client.toml
```

The console reads the same configured publication backend and RELIC API as the
scriptable commands. It separates the demo into five role-aware screens:

- **Overview** identifies the active named profile and summarises the complete
  cursor-paged RELIC catalogue, discovered local corpus, producer batches,
  submission receipts and MMR state.
- **Queries** lists server batches, BSim objects, FIDBF objects and integrity
  rows. `[`/`]` changes collection, `/` performs an exact UUID, integrity-ID or
  SHA-256 lookup, and `d` downloads a selected FIDBF with SHA-256 and MD5
  verification. On a selected FIDBF, `m` retrieves the authoritative ordered
  binary membership so aggregate files can be audited without trusting the
  nullable legacy `fidbf.binary_id` compatibility pointer.
- **Uploads** is visible only to an analyst identity. Its three `[`/`]` views
  distinguish the read-only local artifact corpus, complete upload-ready
  producer batches shown as a local-to-RELIC diff, and the live RELIC batch
  catalogue. The corpus view never silently turns discovered files into a
  publication batch. `u` uploads the selected eligible batch, `a` full-syncs
  all eligible batches, `s` reconciles receipts, and `n` demonstrates unsigned
  admission rejection. Every mutation requires confirmation.
- **Verification** exposes local admission receipts and live MMR checkpoints;
  Enter requests the applicable inclusion proof.
- **Account** shows the active server, key, local ledger and role. It discovers
  profiles in `~/.config/relic/clients`; Enter changes server, credentials and
  ledger together instead of mixing authorities.

`Tab`/`Shift-Tab` changes screen, arrow keys or `j`/`k` move, `r` refreshes,
`?` shows help and `q` exits. TUI uploads use producer-owned batch membership,
skip objects found by an exact remote SHA-256 query, and never infer missing
metadata. A FIDBF member requires a signed manifest beside the object as
`manifest.signed.json`, `signed-manifest.json`, or
`OBJECT.manifest.signed.json`. A BSim member requires a sibling
`OBJECT.relic-upload.toml` (or `relic-upload.toml`) naming `analyst_id`,
`source_id`, `functions`, and optionally `bsim_id`. Missing descriptors are
reported as blocked. A multi-member TUI upload is an orchestrated sequence of
RELIC admissions, not one database transaction; a mid-batch failure is shown as
partial and prior admissions remain. When stdin or stdout is not a terminal,
zero-argument mode fails clearly instead of emitting terminal control sequences
into a pipeline.

For a bundle-backed BSim, the descriptor must also name the local raw archive:

```toml
analyst_id = "c54b8ad1-0aa5-4a6a-ae66-bf5fe8e87e72"
source_id = "41c165e9-dc9d-4df2-8ccb-ac3c067b5c54"
functions = "empty-functions.json"
bundle = "bsim-signatures.tar.zst"
```

RELIClient validates the bundle byte count, SHA-256 and MD5 against
`object_json.bundle`, uploads the raw archive, and only then submits the signed
BSim metadata. Inline legacy BSim objects without `object_json.bundle` omit
`bundle`.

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

# These require a batch-aware command provider such as FIDB-gen. The producer,
# not RELIClient, owns the complete local batch declaration.
relic-client --config relic-client.toml batches
relic-client --config relic-client.toml batch-members "$LOCAL_BATCH_ID"

# Unlike `status`, which only queries the local publication ledger,
# `api-status` checks the live server, authenticates, and identifies the account.
relic-client --config relic-client.toml api-status

# Moderator-only account registration queue. Analyst and viewer profiles
# receive HTTP 403 from the same command, making the RBAC boundary explicit.
relic-client --config relic-client.toml registrations --status pending

# Side-effect-free RBAC/signature boundary probe. Analysts reach request
# validation; viewers and moderators are stopped by the role check first.
relic-client --config relic-client.toml admission-probe

# Repeatable RBAC diagnostic using one authenticated session. It exercises a
# read query, the moderator queue and the unsigned admission boundary.
relic-client --config relic-client.toml role-boundaries \
  "$LEFT_SIGNATURE_ID" "$RIGHT_SIGNATURE_ID"

# `check` is a programmatic alias for `status`.
relic-client --config relic-client.toml check \
  --object-type bsim --sha256 "$OBJECT_SHA256"

export RELIC_ACCESS_TOKEN='short-lived bearer token'
relic-client --config relic-client.toml sync

# Or omit RELIC_ACCESS_TOKEN and authenticate with [identity].
relic-client --config relic-client.toml login

relic-client --config relic-client.toml submit-bsim \
  --local-batch-id "$LOCAL_BATCH_ID" \
  --analyst-id "$ANALYST_ID" --source-id "$SOURCE_ID" \
  --object bsim.json --bundle bsim-signatures.tar.zst \
  --functions links.json

# One FIDBF manifest is one atomic RELIC admission transaction. Sign on the
# analyst machine with RELIC's canonical signer, then deliver both immutable
# parts:
relic-sign-fidbf \
  --manifest unsigned-manifest.json \
  --fidbf-object sample.fidbf \
  --analyst-key "$ANALYST_KEY" \
  --analyst-key-passphrase-file "$ANALYST_KEY_PASS" \
  --canonical-storage-path \
  --output signed-manifest.json

relic-client --config analyst.toml submit-fidbf \
  --local-batch-id "$LOCAL_BATCH_ID" \
  --signed-manifest signed-manifest.json \
  --object sample.fidbf

# A viewer config uses the viewer's own Ed25519 identity. The same read
# commands also work for analysts and moderators.
relic-client --config viewer.toml catalogue batches --limit 100
relic-client --config viewer.toml catalogue binaries \
  --filter batch_id="$BATCH_ID"
relic-client --config viewer.toml get fidbf "$FIDBF_ID"
relic-client --config viewer.toml fidbf-memberships "$FIDBF_ID"
relic-client --config viewer.toml download-fidbf "$FIDBF_ID" \
  --output downloaded.fidbf

# BSim comparison is deliberately scriptable CLI functionality rather than a
# batch-dashboard concern. A BSim bundle contains many per-function signatures.
relic-client --config viewer.toml bsim signatures "$BSIM_ID"
relic-client --config viewer.toml bsim similar "$SIGNATURE_ID" \
  --limit 20 --min-similarity 0.75
relic-client --config viewer.toml bsim similar "$SIGNATURE_ID" \
  --exact --limit 20 --min-similarity 0.75
relic-client --config viewer.toml bsim compare \
  "$LEFT_SIGNATURE_ID" "$RIGHT_SIGNATURE_ID"

relic-client --config relic-client.toml proof --integrity-id 42
```

BSim similarity is defined between indexed **function signatures**, not between
whole BSim bundle objects. `bsim similar` uses RELIC's approximate candidate
discovery by default and exact cosine scoring for the candidates it finds.
`--exact` uses every query feature for exhaustive candidate discovery.
`bsim compare` computes the exact cosine score for two explicitly selected
signature IDs. All three commands are read-only and work with viewer, analyst
or moderator credentials.

`submit-fidbf` refuses an unsigned manifest and verifies the local object's
SHA-256 before making a request. RELIC then stages the exact object and signed
manifest; its admission worker validates the canonical source, batch and
FIDBF signatures and commits source, batch, binary, FIDBF, functions and the
integrity entry in one database transaction. The client records `staged`
until `sync` observes `admitted`; an attempted upload is never treated as
publication.

When `--local-batch-id` is supplied, the command backend must confirm that the
exact object type and SHA-256 are members of that complete producer-owned
batch before RELIClient contacts RELIC. Standalone SQLite and JSONL stores can
track a batch UUID on receipts, but they deliberately do not invent batch
completeness authority.

Catalogue lists use RELIC cursor pagination. Pass the final primary key from a
page as `--after` to fetch the next page. `--filter key=value` is repeatable;
the accepted filters are defined by the selected RELIC API route.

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

Operations are `initialise`, `lookup`, `record`, `local_inventory`,
`batch_lookup`, and `batch_members`. Inventory and the two batch operations are
optional extensions used by batch-aware producers. Inventory is read-only and
does not confer upload eligibility. Responses repeat the protocol and request ID, provide
`ok`, and return zero or more `records`. Program arguments are passed directly
without a shell.
