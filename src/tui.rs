use std::{
    collections::{BTreeMap, HashSet},
    env, fs,
    io::{self, IsTerminal, Read, Stdout},
    path::{Path, PathBuf},
    sync::mpsc::{self, Receiver, Sender},
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use ratatui::{
    Frame, Terminal,
    backend::CrosstermBackend,
    crossterm::{
        event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
        execute,
        terminal::{EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode},
    },
    layout::{Constraint, Direction, Layout, Rect},
    style::{Color, Modifier, Style},
    text::{Line, Span, Text},
    widgets::{Block, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap},
};
use serde::Deserialize;
use serde_json::Value;
use sha2::{Digest, Sha256};
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use uuid::Uuid;

use crate::{
    api::{Identity, RelicApi, SubmissionStatus},
    config::{ClientConfig, PublicationStoreConfig},
    crypto::{FunctionLink, KeySigner, object_sha256, sign_bsim},
    model::{
        BatchMemberRecord, BatchQuery, BatchState, LocalArtifactRecord, PublicationBatchRecord,
        PublicationQuery, PublicationRecord, PublicationState,
    },
    store,
};

const TICK_RATE: Duration = Duration::from_millis(100);
const DOS_BG: Color = Color::Blue;
const DOS_FG: Color = Color::White;
const DOS_MUTED: Color = Color::LightCyan;
const DOS_ACCENT: Color = Color::Cyan;
const DOS_HOTKEY: Color = Color::Yellow;
const DOS_SELECT_BG: Color = Color::Gray;
const DOS_SELECT_FG: Color = Color::Black;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum View {
    Overview,
    Queries,
    Uploads,
    Verification,
    Account,
}

impl View {
    fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Queries => "Queries",
            Self::Uploads => "Uploads",
            Self::Verification => "Verification",
            Self::Account => "Account",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum QueryKind {
    Batches,
    Bsim,
    Fidbf,
    Integrity,
}

impl QueryKind {
    const ALL: [Self; 4] = [Self::Batches, Self::Bsim, Self::Fidbf, Self::Integrity];

    fn title(self) -> &'static str {
        match self {
            Self::Batches => "server batches",
            Self::Bsim => "BSim objects",
            Self::Fidbf => "FIDBF objects",
            Self::Integrity => "integrity chain",
        }
    }

    fn path(self) -> &'static str {
        match self {
            Self::Batches => "batches",
            Self::Bsim => "bsim",
            Self::Fidbf => "fidbf",
            Self::Integrity => "integrity",
        }
    }

    fn cursor_key(self) -> &'static str {
        match self {
            Self::Batches => "batch_id",
            Self::Bsim => "bsim_id",
            Self::Fidbf => "fidbf_id",
            Self::Integrity => "integrity_id",
        }
    }

    fn index(self) -> usize {
        Self::ALL
            .iter()
            .position(|candidate| *candidate == self)
            .unwrap()
    }

    fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    fn previous(self) -> Self {
        Self::ALL[(self.index() + Self::ALL.len() - 1) % Self::ALL.len()]
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum VerificationKind {
    Publications,
    Checkpoints,
}

impl VerificationKind {
    fn next(self) -> Self {
        match self {
            Self::Publications => Self::Checkpoints,
            Self::Checkpoints => Self::Publications,
        }
    }
}

#[derive(Clone, Debug)]
struct ProfileSummary {
    path: PathBuf,
    display_name: String,
    server_url: String,
    key_path: Option<PathBuf>,
    store: String,
}

#[derive(Default)]
struct Snapshot {
    health: Option<Value>,
    identity: Option<Identity>,
    profile: Option<ProfileSummary>,
    local_artifacts: Vec<LocalArtifactRecord>,
    local_batches: Vec<PublicationBatchRecord>,
    batch_members: BTreeMap<Uuid, Vec<BatchMemberRecord>>,
    publications: Vec<PublicationRecord>,
    server_rows: [Vec<Value>; 4],
    submissions: Vec<Value>,
    checkpoints: Vec<Value>,
    warnings: Vec<String>,
}

#[derive(Clone, Debug)]
enum InputMode {
    Query,
    Download { fidbf_id: String },
}

#[derive(Clone, Copy, Debug)]
enum PendingAction {
    Sync,
    UnsignedProbe,
    UploadBatch(Uuid),
    UploadAll,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UploadView {
    Corpus,
    Reconciliation,
    RemoteBatches,
}

enum WorkerRequest {
    Refresh,
    BatchMembers(Uuid),
    Query(QueryKind, String),
    InclusionProof(i64),
    FidbfMemberships(String),
    DownloadFidbf(String, PathBuf),
    Sync,
    UnsignedProbe,
    UploadBatch(Uuid),
    UploadAll,
    SwitchProfile(PathBuf),
}

enum WorkerResponse {
    Snapshot(Box<Snapshot>),
    BatchMembers(Uuid, Result<Vec<BatchMemberRecord>, String>),
    Query(QueryKind, String, Result<Vec<Value>, String>),
    InclusionProof(i64, Result<Value, String>),
    FidbfMemberships(String, Result<Value, String>),
    Download(Result<Value, String>),
    Sync(Result<String, String>),
    UnsignedProbe(Result<Value, String>),
    Upload(Result<String, String>),
}

struct App {
    view: View,
    snapshot: Snapshot,
    query_kind: QueryKind,
    query_rows: Vec<Value>,
    query_label: String,
    query_selected: usize,
    artifact_selected: usize,
    batch_selected: usize,
    remote_batch_selected: usize,
    upload_view: UploadView,
    publication_selected: usize,
    checkpoint_selected: usize,
    profile_selected: usize,
    verification_kind: VerificationKind,
    profiles: Vec<PathBuf>,
    members: Option<(Uuid, Vec<BatchMemberRecord>)>,
    proof: Option<(i64, Value)>,
    input_mode: Option<InputMode>,
    input: String,
    pending: Option<PendingAction>,
    result: Option<Value>,
    status: String,
    refreshing: bool,
    show_help: bool,
    quit: bool,
}

impl App {
    fn new(config_path: &Path) -> Self {
        Self {
            view: View::Overview,
            snapshot: Snapshot::default(),
            query_kind: QueryKind::Batches,
            query_rows: Vec::new(),
            query_label: "all server batches".to_string(),
            query_selected: 0,
            artifact_selected: 0,
            batch_selected: 0,
            remote_batch_selected: 0,
            upload_view: UploadView::Corpus,
            publication_selected: 0,
            checkpoint_selected: 0,
            profile_selected: 0,
            verification_kind: VerificationKind::Publications,
            profiles: discover_profiles(config_path),
            members: None,
            proof: None,
            input_mode: None,
            input: String::new(),
            pending: None,
            result: None,
            status: "Loading local ledger and RELIC API…".to_string(),
            refreshing: true,
            show_help: false,
            quit: false,
        }
    }

    fn role(&self) -> Option<&str> {
        self.snapshot.identity.as_ref()?.role.as_deref()
    }

    fn is_analyst(&self) -> bool {
        self.role() == Some("analyst")
    }

    fn views(&self) -> Vec<View> {
        let mut views = vec![View::Overview, View::Queries];
        if self.is_analyst() {
            views.push(View::Uploads);
        }
        views.extend([View::Verification, View::Account]);
        views
    }

    fn move_view(&mut self, delta: isize) {
        let views = self.views();
        let current = views
            .iter()
            .position(|view| *view == self.view)
            .unwrap_or(0);
        let next = (current as isize + delta).rem_euclid(views.len() as isize) as usize;
        self.view = views[next];
        self.result = None;
    }

    fn apply(&mut self, response: WorkerResponse) {
        match response {
            WorkerResponse::Snapshot(snapshot) => {
                self.snapshot = *snapshot;
                if self.view == View::Uploads && !self.is_analyst() {
                    self.view = View::Overview;
                }
                self.query_rows = self.snapshot.server_rows[self.query_kind.index()].clone();
                self.query_label = format!("all {}", self.query_kind.title());
                self.query_selected = clamp(self.query_selected, self.query_rows.len());
                self.artifact_selected =
                    clamp(self.artifact_selected, self.snapshot.local_artifacts.len());
                self.batch_selected = clamp(self.batch_selected, self.snapshot.local_batches.len());
                self.remote_batch_selected = clamp(
                    self.remote_batch_selected,
                    self.snapshot.server_rows[QueryKind::Batches.index()].len(),
                );
                self.publication_selected =
                    clamp(self.publication_selected, self.snapshot.publications.len());
                self.checkpoint_selected =
                    clamp(self.checkpoint_selected, self.snapshot.checkpoints.len());
                self.refreshing = false;
                self.status = if self.snapshot.warnings.is_empty() {
                    "Ready. ? shows the full demo controls.".to_string()
                } else {
                    format!(
                        "Ready with {} warning(s); see Overview.",
                        self.snapshot.warnings.len()
                    )
                };
            }
            WorkerResponse::BatchMembers(batch_id, result) => match result {
                Ok(members) => {
                    self.status = format!("Loaded {} exact local batch member(s).", members.len());
                    self.members = Some((batch_id, members));
                }
                Err(error) => self.status = format!("Batch member lookup failed: {error}"),
            },
            WorkerResponse::Query(kind, term, result) => match result {
                Ok(rows) => {
                    self.query_kind = kind;
                    self.query_label = if term.is_empty() {
                        format!("all {}", kind.title())
                    } else {
                        format!("{} matching {term}", kind.title())
                    };
                    self.query_rows = rows;
                    self.query_selected = 0;
                    self.status = format!("Query returned {} record(s).", self.query_rows.len());
                }
                Err(error) => self.status = format!("Query failed: {error}"),
            },
            WorkerResponse::InclusionProof(integrity_id, result) => match result {
                Ok(proof) => {
                    self.status =
                        format!("RELIC returned the MMR proof for integrity {integrity_id}.");
                    self.proof = Some((integrity_id, proof));
                }
                Err(error) => self.status = format!("Inclusion proof failed: {error}"),
            },
            WorkerResponse::FidbfMemberships(fidbf_id, result) => match result {
                Ok(memberships) => {
                    self.status = format!("Loaded aggregate membership for FIDBF {fidbf_id}.");
                    self.result = Some(memberships);
                }
                Err(error) => self.status = format!("FIDBF membership lookup failed: {error}"),
            },
            WorkerResponse::Download(result) => match result {
                Ok(value) => {
                    self.status = "FIDBF downloaded; SHA-256 and MD5 both verified.".to_string();
                    self.result = Some(value);
                }
                Err(error) => self.status = format!("Download failed: {error}"),
            },
            WorkerResponse::Sync(result) => match result {
                Ok(summary) => {
                    self.status = summary;
                    self.refreshing = true;
                }
                Err(error) => self.status = format!("Receipt reconciliation failed: {error}"),
            },
            WorkerResponse::UnsignedProbe(result) => match result {
                Ok(value) => {
                    self.status = "PASS: RELIC rejected the unsigned admission probe.".to_string();
                    self.result = Some(value);
                }
                Err(error) => self.status = format!("SECURITY FAILURE: {error}"),
            },
            WorkerResponse::Upload(result) => match result {
                Ok(summary) => {
                    self.status = summary;
                    self.refreshing = true;
                }
                Err(error) => self.status = format!("Upload failed: {error}"),
            },
        }
    }

    fn handle_key(&mut self, key: KeyEvent) -> Option<WorkerRequest> {
        if key.kind != KeyEventKind::Press {
            return None;
        }
        if let Some(mode) = self.input_mode.clone() {
            return self.handle_input(key, mode);
        }
        if let Some(action) = self.pending {
            return self.handle_confirmation(key, action);
        }
        if self.show_help {
            self.show_help = false;
            return None;
        }
        if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
            self.quit = true;
            return None;
        }
        match key.code {
            KeyCode::Char('q') => self.quit = true,
            KeyCode::Char('?') => self.show_help = true,
            KeyCode::Tab | KeyCode::Right | KeyCode::Char('l') => self.move_view(1),
            KeyCode::BackTab | KeyCode::Left | KeyCode::Char('h') => self.move_view(-1),
            KeyCode::Up | KeyCode::Char('k') => self.select_previous(),
            KeyCode::Down | KeyCode::Char('j') => self.select_next(),
            KeyCode::Char('r') => {
                self.refreshing = true;
                self.status = "Refreshing local ledger and RELIC API…".to_string();
                return Some(WorkerRequest::Refresh);
            }
            KeyCode::Char('[') => self.change_subview(false),
            KeyCode::Char(']') => self.change_subview(true),
            KeyCode::Char('/') if self.view == View::Queries => {
                self.input.clear();
                self.input_mode = Some(InputMode::Query);
            }
            KeyCode::Char('d')
                if self.view == View::Queries && self.query_kind == QueryKind::Fidbf =>
            {
                if let Some(id) = self.selected_query_id("fidbf_id") {
                    self.input = format!("./{id}.fidbf");
                    self.input_mode = Some(InputMode::Download { fidbf_id: id });
                }
            }
            KeyCode::Char('m')
                if self.view == View::Queries && self.query_kind == QueryKind::Fidbf =>
            {
                if let Some(id) = self.selected_query_id("fidbf_id") {
                    return Some(WorkerRequest::FidbfMemberships(id));
                }
            }
            KeyCode::Char('s') if self.view == View::Uploads => {
                self.pending = Some(PendingAction::Sync);
            }
            KeyCode::Char('n') if self.view == View::Uploads => {
                self.pending = Some(PendingAction::UnsignedProbe);
            }
            KeyCode::Char('u') if self.view == View::Uploads => {
                if self.upload_view == UploadView::Reconciliation
                    && let Some(batch) = self.snapshot.local_batches.get(self.batch_selected)
                {
                    self.pending = Some(PendingAction::UploadBatch(batch.local_batch_id));
                }
            }
            KeyCode::Char('a') if self.view == View::Uploads => {
                if self.upload_view == UploadView::Reconciliation {
                    self.pending = Some(PendingAction::UploadAll);
                }
            }
            KeyCode::Esc => {
                self.members = None;
                self.proof = None;
                self.result = None;
                self.status = "Closed drill-down.".to_string();
            }
            KeyCode::Enter => return self.drill_down(),
            _ => {}
        }
        None
    }

    fn handle_input(&mut self, key: KeyEvent, mode: InputMode) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::Esc => {
                self.input_mode = None;
                self.input.clear();
            }
            KeyCode::Backspace => {
                self.input.pop();
            }
            KeyCode::Char(character) => self.input.push(character),
            KeyCode::Enter => {
                let value = self.input.trim().to_string();
                self.input_mode = None;
                self.input.clear();
                return match mode {
                    InputMode::Query => Some(WorkerRequest::Query(self.query_kind, value)),
                    InputMode::Download { fidbf_id } if !value.is_empty() => {
                        Some(WorkerRequest::DownloadFidbf(fidbf_id, PathBuf::from(value)))
                    }
                    InputMode::Download { .. } => None,
                };
            }
            _ => {}
        }
        None
    }

    fn handle_confirmation(
        &mut self,
        key: KeyEvent,
        action: PendingAction,
    ) -> Option<WorkerRequest> {
        match key.code {
            KeyCode::Char('y') | KeyCode::Char('Y') => {
                self.pending = None;
                match action {
                    PendingAction::Sync => Some(WorkerRequest::Sync),
                    PendingAction::UnsignedProbe => Some(WorkerRequest::UnsignedProbe),
                    PendingAction::UploadBatch(batch_id) => {
                        Some(WorkerRequest::UploadBatch(batch_id))
                    }
                    PendingAction::UploadAll => Some(WorkerRequest::UploadAll),
                }
            }
            KeyCode::Char('n') | KeyCode::Char('N') | KeyCode::Esc => {
                self.pending = None;
                self.status = "Cancelled.".to_string();
                None
            }
            _ => None,
        }
    }

    fn change_subview(&mut self, next: bool) {
        match self.view {
            View::Queries => {
                self.query_kind = if next {
                    self.query_kind.next()
                } else {
                    self.query_kind.previous()
                };
                self.query_rows = self.snapshot.server_rows[self.query_kind.index()].clone();
                self.query_label = format!("all {}", self.query_kind.title());
                self.query_selected = 0;
            }
            View::Verification => {
                self.verification_kind = self.verification_kind.next();
            }
            View::Uploads => {
                self.upload_view = match self.upload_view {
                    UploadView::Corpus if next => UploadView::Reconciliation,
                    UploadView::Corpus => UploadView::RemoteBatches,
                    UploadView::Reconciliation if next => UploadView::RemoteBatches,
                    UploadView::Reconciliation => UploadView::Corpus,
                    UploadView::RemoteBatches if next => UploadView::Corpus,
                    UploadView::RemoteBatches => UploadView::Reconciliation,
                };
            }
            _ => {}
        }
    }

    fn select_previous(&mut self) {
        let selection = self.current_selection();
        *selection = selection.saturating_sub(1);
    }

    fn select_next(&mut self) {
        let length = self.current_length();
        if length > 0 {
            let selection = self.current_selection();
            *selection = (*selection + 1).min(length - 1);
        }
    }

    fn current_selection(&mut self) -> &mut usize {
        match self.view {
            View::Queries => &mut self.query_selected,
            View::Uploads if self.upload_view == UploadView::Reconciliation => {
                &mut self.batch_selected
            }
            View::Uploads if self.upload_view == UploadView::Corpus => &mut self.artifact_selected,
            View::Uploads => &mut self.remote_batch_selected,
            View::Verification if self.verification_kind == VerificationKind::Publications => {
                &mut self.publication_selected
            }
            View::Verification => &mut self.checkpoint_selected,
            View::Account => &mut self.profile_selected,
            View::Overview => &mut self.query_selected,
        }
    }

    fn current_length(&self) -> usize {
        match self.view {
            View::Queries => self.query_rows.len(),
            View::Uploads if self.upload_view == UploadView::Reconciliation => {
                self.snapshot.local_batches.len()
            }
            View::Uploads if self.upload_view == UploadView::Corpus => {
                self.snapshot.local_artifacts.len()
            }
            View::Uploads => self.snapshot.server_rows[QueryKind::Batches.index()].len(),
            View::Verification if self.verification_kind == VerificationKind::Publications => {
                self.snapshot.publications.len()
            }
            View::Verification => self.snapshot.checkpoints.len(),
            View::Account => self.profiles.len(),
            View::Overview => 0,
        }
    }

    fn selected_query_id(&self, key: &str) -> Option<String> {
        self.query_rows
            .get(self.query_selected)?
            .get(key)?
            .as_str()
            .map(ToOwned::to_owned)
    }

    fn drill_down(&mut self) -> Option<WorkerRequest> {
        match self.view {
            View::Overview => None,
            View::Queries => {
                self.result = self.query_rows.get(self.query_selected).cloned();
                None
            }
            View::Uploads if self.upload_view == UploadView::Reconciliation => self
                .snapshot
                .local_batches
                .get(self.batch_selected)
                .map(|batch| {
                    self.status = format!("Loading exact membership for {}…", batch.local_batch_id);
                    WorkerRequest::BatchMembers(batch.local_batch_id)
                }),
            View::Uploads if self.upload_view == UploadView::Corpus => None,
            View::Uploads => {
                self.result = self.snapshot.server_rows[QueryKind::Batches.index()]
                    .get(self.remote_batch_selected)
                    .cloned();
                None
            }
            View::Verification if self.verification_kind == VerificationKind::Publications => self
                .snapshot
                .publications
                .get(self.publication_selected)
                .and_then(|publication| publication.integrity_id)
                .map(WorkerRequest::InclusionProof),
            View::Verification => self
                .snapshot
                .checkpoints
                .get(self.checkpoint_selected)
                .and_then(last_integrity_id)
                .map(WorkerRequest::InclusionProof),
            View::Account => self
                .profiles
                .get(self.profile_selected)
                .cloned()
                .map(|path| {
                    self.refreshing = true;
                    self.status = format!("Switching to {}…", path.display());
                    WorkerRequest::SwitchProfile(path)
                }),
        }
    }
}

struct TerminalGuard;

impl Drop for TerminalGuard {
    fn drop(&mut self) {
        let _ = disable_raw_mode();
        let _ = execute!(io::stdout(), LeaveAlternateScreen);
    }
}

pub fn run(config: ClientConfig, config_path: PathBuf) -> Result<()> {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        bail!(
            "the zero-argument RELIClient dashboard requires an interactive terminal; use --help or a subcommand for automation"
        );
    }

    let (request_tx, request_rx) = mpsc::channel();
    let (response_tx, response_rx) = mpsc::channel();
    let app_path = config_path.clone();
    thread::Builder::new()
        .name("relic-tui-worker".to_string())
        .spawn(move || worker(config, config_path, request_rx, response_tx))
        .context("could not start RELIClient TUI worker")?;
    request_tx.send(WorkerRequest::Refresh)?;

    enable_raw_mode().context("could not enable terminal raw mode")?;
    let _guard = TerminalGuard;
    execute!(io::stdout(), EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(io::stdout());
    let mut terminal = Terminal::new(backend)?;
    terminal.clear()?;

    let mut app = App::new(&app_path);
    let result = event_loop(&mut terminal, &mut app, request_tx, response_rx);
    terminal.show_cursor()?;
    result
}

fn event_loop(
    terminal: &mut Terminal<CrosstermBackend<Stdout>>,
    app: &mut App,
    request_tx: Sender<WorkerRequest>,
    response_rx: Receiver<WorkerResponse>,
) -> Result<()> {
    let mut last_draw = Instant::now() - TICK_RATE;
    loop {
        while let Ok(response) = response_rx.try_recv() {
            let refresh_after = matches!(
                response,
                WorkerResponse::Sync(Ok(_)) | WorkerResponse::Upload(Ok(_))
            );
            app.apply(response);
            if refresh_after {
                request_tx.send(WorkerRequest::Refresh)?;
            }
        }
        if last_draw.elapsed() >= TICK_RATE {
            terminal.draw(|frame| render(frame, app))?;
            last_draw = Instant::now();
        }
        if app.quit {
            return Ok(());
        }
        if event::poll(TICK_RATE.saturating_sub(last_draw.elapsed()))?
            && let Event::Key(key) = event::read()?
            && let Some(request) = app.handle_key(key)
        {
            request_tx
                .send(request)
                .context("RELIClient TUI worker stopped unexpectedly")?;
        }
    }
}

fn worker(
    mut config: ClientConfig,
    mut config_path: PathBuf,
    request_rx: Receiver<WorkerRequest>,
    response_tx: Sender<WorkerResponse>,
) {
    let mut api = None;
    while let Ok(request) = request_rx.recv() {
        let response = match request {
            WorkerRequest::Refresh => {
                let authentication_error = ensure_authenticated(&mut api, &config)
                    .err()
                    .map(|error| format!("{error:#}"));
                WorkerResponse::Snapshot(Box::new(load_snapshot(
                    &config,
                    &config_path,
                    api.as_ref(),
                    authentication_error,
                )))
            }
            WorkerRequest::SwitchProfile(path) => match ClientConfig::load(&path) {
                Ok(next) => {
                    config = next;
                    config_path = path;
                    api = None;
                    let authentication_error = ensure_authenticated(&mut api, &config)
                        .err()
                        .map(|error| format!("{error:#}"));
                    WorkerResponse::Snapshot(Box::new(load_snapshot(
                        &config,
                        &config_path,
                        api.as_ref(),
                        authentication_error,
                    )))
                }
                Err(error) => {
                    WorkerResponse::Sync(Err(format!("could not load profile: {error:#}")))
                }
            },
            WorkerRequest::BatchMembers(batch_id) => {
                let result = (|| -> Result<Vec<BatchMemberRecord>> {
                    let mut publication_store = store::open(&config.publication_store)?;
                    publication_store.batch_members(batch_id)
                })()
                .map_err(|error| format!("{error:#}"));
                WorkerResponse::BatchMembers(batch_id, result)
            }
            WorkerRequest::Query(kind, term) => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| run_query(api, kind, &term))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::Query(kind, term, result)
            }
            WorkerRequest::InclusionProof(integrity_id) => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| api.inclusion_proof(integrity_id))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::InclusionProof(integrity_id, result)
            }
            WorkerRequest::FidbfMemberships(fidbf_id) => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| api.fidbf_memberships(&fidbf_id))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::FidbfMemberships(fidbf_id, result)
            }
            WorkerRequest::DownloadFidbf(fidbf_id, output) => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| api.download_fidbf(&fidbf_id, &output))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::Download(result)
            }
            WorkerRequest::Sync => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| sync_receipts(&config, api))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::Sync(result)
            }
            WorkerRequest::UnsignedProbe => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| api.assert_unsigned_bsim_rejected())
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::UnsignedProbe(result)
            }
            WorkerRequest::UploadBatch(batch_id) => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| upload_one_batch(&config, api, batch_id))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::Upload(result)
            }
            WorkerRequest::UploadAll => {
                let result = ensure_authenticated(&mut api, &config)
                    .and_then(|api| upload_all_batches(&config, api))
                    .map_err(|error| format!("{error:#}"));
                WorkerResponse::Upload(result)
            }
        };
        if response_tx.send(response).is_err() {
            return;
        }
    }
}

fn authenticated(config: &ClientConfig) -> Result<RelicApi> {
    RelicApi::authenticated(&config.server, config.identity.as_ref())
}

fn ensure_authenticated<'a>(
    api: &'a mut Option<RelicApi>,
    config: &ClientConfig,
) -> Result<&'a RelicApi> {
    if api.is_none() {
        *api = Some(authenticated(config)?);
    }
    api.as_ref()
        .context("authenticated API session was not initialised")
}

fn load_snapshot(
    config: &ClientConfig,
    config_path: &Path,
    api: Option<&RelicApi>,
    authentication_error: Option<String>,
) -> Snapshot {
    let mut snapshot = Snapshot {
        profile: Some(profile_summary(config, config_path)),
        ..Snapshot::default()
    };
    match store::open(&config.publication_store) {
        Ok(mut publication_store) => {
            match publication_store.lookup(&PublicationQuery::default()) {
                Ok(records) => snapshot.publications = records,
                Err(error) => snapshot
                    .warnings
                    .push(format!("local publications: {error:#}")),
            }
            if !matches!(config.publication_store, PublicationStoreConfig::None) {
                match publication_store.local_inventory() {
                    Ok(records) => snapshot.local_artifacts = records,
                    Err(error) => snapshot
                        .warnings
                        .push(format!("local corpus inventory: {error:#}")),
                }
                match publication_store.lookup_batches(&BatchQuery::default()) {
                    Ok(batches) => {
                        snapshot.local_batches = batches;
                        for batch in &snapshot.local_batches {
                            match publication_store.batch_members(batch.local_batch_id) {
                                Ok(members) => {
                                    snapshot.batch_members.insert(batch.local_batch_id, members);
                                }
                                Err(error) => snapshot.warnings.push(format!(
                                    "local batch {} membership: {error:#}",
                                    batch.local_batch_id
                                )),
                            }
                        }
                    }
                    Err(error) => snapshot.warnings.push(format!("local batches: {error:#}")),
                }
            }
        }
        Err(error) => snapshot
            .warnings
            .push(format!("publication store: {error:#}")),
    }

    match RelicApi::health(&config.server) {
        Ok(health) => snapshot.health = Some(health),
        Err(error) => snapshot.warnings.push(format!("API health: {error:#}")),
    }
    match api {
        Some(api) => {
            match api.me() {
                Ok(identity) => snapshot.identity = Some(identity),
                Err(error) => snapshot.warnings.push(format!("API identity: {error:#}")),
            }
            for kind in QueryKind::ALL {
                match catalogue_all(api, kind.path(), kind.cursor_key(), &[]) {
                    Ok(rows) => snapshot.server_rows[kind.index()] = rows,
                    Err(error) => snapshot
                        .warnings
                        .push(format!("{}: {error:#}", kind.title())),
                }
            }
            match api.submissions() {
                Ok(value) => snapshot.submissions = extract_rows(value),
                Err(error) => snapshot.warnings.push(format!("submissions: {error:#}")),
            }
            match catalogue_all(api, "mmr-checkpoints", "mmr_checkpoint_id", &[]) {
                Ok(rows) => snapshot.checkpoints = rows,
                Err(error) => snapshot
                    .warnings
                    .push(format!("MMR checkpoints: {error:#}")),
            }
        }
        None => snapshot.warnings.push(format!(
            "API authentication: {}",
            authentication_error.unwrap_or_else(|| "unavailable".to_string())
        )),
    }
    snapshot
}

fn catalogue_all(
    api: &RelicApi,
    resource: &str,
    cursor_key: &str,
    filters: &[(String, String)],
) -> Result<Vec<Value>> {
    const PAGE_SIZE: u16 = 100;
    const MAX_ROWS: usize = 1_000_000;

    let mut rows = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let page =
            extract_rows(api.catalogue_list(resource, after.as_deref(), PAGE_SIZE, filters)?);
        let page_len = page.len();
        if page_len == 0 {
            break;
        }

        let next = page
            .last()
            .and_then(|row| row.get(cursor_key))
            .map(cursor_text)
            .with_context(|| format!("RELIC {resource} page omitted cursor field {cursor_key}"))?;
        if after.as_deref() == Some(next.as_str()) {
            bail!("RELIC {resource} pagination did not advance past {next}");
        }

        rows.extend(page);
        if rows.len() > MAX_ROWS {
            bail!("RELIC {resource} catalogue exceeded the {MAX_ROWS}-row TUI safety limit");
        }
        if page_len < usize::from(PAGE_SIZE) {
            break;
        }
        after = Some(next);
    }
    Ok(rows)
}

fn cursor_text(value: &Value) -> String {
    match value {
        Value::String(value) => value.clone(),
        other => other.to_string(),
    }
}

fn run_query(api: &RelicApi, kind: QueryKind, term: &str) -> Result<Vec<Value>> {
    if term.is_empty() {
        return catalogue_all(api, kind.path(), kind.cursor_key(), &[]);
    }
    let value = match kind {
        QueryKind::Bsim | QueryKind::Fidbf if is_sha256(term) => api.catalogue_list(
            kind.path(),
            None,
            100,
            &[("sha256".to_string(), term.to_ascii_lowercase())],
        )?,
        QueryKind::Integrity if term.bytes().all(|byte| byte.is_ascii_digit()) => {
            api.catalogue_get(kind.path(), term)?
        }
        _ => api.catalogue_get(kind.path(), term)?,
    };
    Ok(extract_rows(value))
}

fn sync_receipts(config: &ClientConfig, api: &RelicApi) -> Result<String> {
    let mut publication_store = store::open(&config.publication_store)?;
    let candidates = publication_store.lookup(&PublicationQuery {
        state: Some(PublicationState::Staged),
        server_url: Some(config.server.url.clone()),
        ..PublicationQuery::default()
    })?;
    let mut checked = 0;
    let mut admitted = 0;
    let mut rejected = 0;
    for candidate in candidates {
        let Some(submission_id) = candidate.submission_id.as_deref() else {
            continue;
        };
        let receipt = api.submission(submission_id)?;
        let checked_at = OffsetDateTime::now_utc().format(&Rfc3339)?;
        let updated = receipt.apply(&candidate, checked_at)?;
        let updated = publication_store.record(&updated)?;
        checked += 1;
        admitted += usize::from(updated.state == PublicationState::Admitted);
        rejected += usize::from(updated.state == PublicationState::Rejected);
    }
    Ok(format!(
        "Reconciled {checked} staged receipt(s): {admitted} admitted, {rejected} rejected."
    ))
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BsimUploadDescriptor {
    analyst_id: Uuid,
    source_id: Uuid,
    #[serde(default)]
    bsim_id: Option<Uuid>,
    #[serde(default)]
    bundle: Option<PathBuf>,
    functions: PathBuf,
}

#[derive(Default)]
struct UploadSummary {
    batches: usize,
    uploaded: usize,
    skipped_online: usize,
    blocked: usize,
    failed: usize,
}

impl UploadSummary {
    fn render(&self) -> String {
        format!(
            "Processed {} batch(es): {} uploaded, {} already online, {} blocked, {} failed.",
            self.batches, self.uploaded, self.skipped_online, self.blocked, self.failed
        )
    }
}

fn upload_all_batches(config: &ClientConfig, api: &RelicApi) -> Result<String> {
    let mut publication_store = store::open(&config.publication_store)?;
    let batches = publication_store.lookup_batches(&BatchQuery::default())?;
    if batches.is_empty() {
        bail!("the producer ledger contains no complete local batches");
    }
    let mut total = UploadSummary::default();
    for batch in batches {
        if !matches!(batch.state, BatchState::Ready | BatchState::Uploading) {
            total.batches += 1;
            if batch.state == BatchState::Admitted {
                total.skipped_online += batch.member_count.max(0) as usize;
            } else {
                total.blocked += batch.member_count.max(0) as usize;
            }
            continue;
        }
        let summary = upload_batch_with_store(
            config,
            api,
            publication_store.as_mut(),
            batch.local_batch_id,
        )?;
        total.batches += 1;
        total.uploaded += summary.uploaded;
        total.skipped_online += summary.skipped_online;
        total.blocked += summary.blocked;
        total.failed += summary.failed;
    }
    Ok(total.render())
}

fn upload_one_batch(config: &ClientConfig, api: &RelicApi, batch_id: Uuid) -> Result<String> {
    let mut publication_store = store::open(&config.publication_store)?;
    let summary = upload_batch_with_store(config, api, publication_store.as_mut(), batch_id)?;
    Ok(summary.render())
}

fn upload_batch_with_store(
    config: &ClientConfig,
    api: &RelicApi,
    publication_store: &mut dyn store::PublicationStore,
    batch_id: Uuid,
) -> Result<UploadSummary> {
    let batches = publication_store.lookup_batches(&BatchQuery {
        local_batch_id: Some(batch_id),
        ..BatchQuery::default()
    })?;
    let batch = batches
        .iter()
        .find(|batch| batch.local_batch_id == batch_id)
        .with_context(|| format!("local batch {batch_id} is not registered"))?;
    if !matches!(batch.state, BatchState::Ready | BatchState::Uploading) {
        bail!("local batch {batch_id} is not uploadable: {}", batch.state);
    }
    let members = publication_store.batch_members(batch_id)?;
    if members.len() as i64 != batch.member_count {
        bail!(
            "local batch {batch_id} declares {} members but the provider returned {}",
            batch.member_count,
            members.len()
        );
    }
    let mut summary = UploadSummary {
        batches: 1,
        ..UploadSummary::default()
    };
    for member in members {
        if member.state.is_some_and(PublicationState::posted)
            || remote_object_exists(api, &member.object_type, &member.object_sha256)?
        {
            summary.skipped_online += 1;
            continue;
        }
        let result = match member.object_type.as_str() {
            "fidbf" => upload_fidbf_member(config, api, publication_store, &member),
            "bsim" => upload_bsim_member(config, api, publication_store, &member),
            other => Err(anyhow::anyhow!(
                "upload descriptor missing: unsupported batch member type {other:?} at {}",
                member.local_path
            )),
        };
        match result {
            Ok(()) => summary.uploaded += 1,
            Err(error) if error.to_string().starts_with("upload descriptor missing") => {
                summary.blocked += 1;
            }
            Err(_) => summary.failed += 1,
        }
    }
    Ok(summary)
}

fn remote_object_exists(api: &RelicApi, object_type: &str, sha256: &str) -> Result<bool> {
    if !matches!(object_type, "bsim" | "fidbf") {
        return Ok(false);
    }
    let value = api.catalogue_list(
        object_type,
        None,
        1,
        &[("sha256".to_string(), sha256.to_ascii_lowercase())],
    )?;
    Ok(!extract_rows(value).is_empty())
}

fn upload_fidbf_member(
    config: &ClientConfig,
    api: &RelicApi,
    publication_store: &mut dyn store::PublicationStore,
    member: &BatchMemberRecord,
) -> Result<()> {
    let object = resolve_member_path(config, &member.local_path);
    let signed_manifest_path = find_signed_manifest(&object).with_context(|| {
        format!(
            "upload descriptor missing: no signed FIDBF manifest beside {}",
            object.display()
        )
    })?;
    let signed_manifest = fs::read_to_string(&signed_manifest_path).with_context(|| {
        format!(
            "could not read signed manifest {}",
            signed_manifest_path.display()
        )
    })?;
    validate_fidbf_manifest(&signed_manifest, &object, &member.object_sha256)?;
    let (_, receipt) = api.submit_fidbf(&signed_manifest, &object, &member.object_sha256)?;
    record_receipt(config, publication_store, member, &receipt)
}

fn upload_bsim_member(
    config: &ClientConfig,
    api: &RelicApi,
    publication_store: &mut dyn store::PublicationStore,
    member: &BatchMemberRecord,
) -> Result<()> {
    let object = resolve_member_path(config, &member.local_path);
    let descriptor_path = find_bsim_descriptor(&object).with_context(|| {
        format!(
            "upload descriptor missing: no BSim upload descriptor beside {}",
            object.display()
        )
    })?;
    let descriptor: BsimUploadDescriptor =
        toml::from_str(&fs::read_to_string(&descriptor_path)?)
            .with_context(|| format!("invalid descriptor {}", descriptor_path.display()))?;
    let functions_path = if descriptor.functions.is_absolute() {
        descriptor.functions.clone()
    } else {
        descriptor_path
            .parent()
            .unwrap_or_else(|| Path::new("."))
            .join(&descriptor.functions)
    };
    let functions: Vec<FunctionLink> = serde_json::from_slice(&fs::read(&functions_path)?)?;
    let object_json = fs::read_to_string(&object)?;
    if object_sha256(&object_json) != member.object_sha256.to_ascii_lowercase() {
        bail!("BSim SHA-256 changed after local batch registration");
    }
    let identity = config
        .identity
        .as_ref()
        .context("BSim upload requires an analyst identity key")?;
    let signer =
        KeySigner::from_openssh_file(&identity.key, identity.key_passphrase_file.as_deref())?;
    let submission = sign_bsim(
        &signer,
        descriptor.bsim_id.unwrap_or_else(Uuid::new_v4),
        descriptor.analyst_id,
        descriptor.source_id,
        object_json,
        functions,
    )?;
    let bundle_path = descriptor.bundle.as_ref().map(|path| {
        if path.is_absolute() {
            path.clone()
        } else {
            descriptor_path
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
        }
    });
    let (_, receipt) = api.submit_bsim_with_bundle(&submission, bundle_path.as_deref())?;
    record_receipt(config, publication_store, member, &receipt)
}

fn resolve_member_path(config: &ClientConfig, path: &str) -> PathBuf {
    let path = PathBuf::from(path);
    if path.is_absolute() {
        return path;
    }
    match &config.publication_store {
        PublicationStoreConfig::Command {
            working_directory: Some(directory),
            ..
        } => directory.join(path),
        _ => path,
    }
}

fn find_signed_manifest(object: &Path) -> Option<PathBuf> {
    let directory = object.parent()?;
    let stem = object.file_stem()?.to_string_lossy();
    [
        directory.join("manifest.signed.json"),
        directory.join("signed-manifest.json"),
        directory.join(format!("{stem}.manifest.signed.json")),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn find_bsim_descriptor(object: &Path) -> Option<PathBuf> {
    let directory = object.parent()?;
    let stem = object.file_stem()?.to_string_lossy();
    [
        directory.join(format!("{stem}.relic-upload.toml")),
        directory.join("relic-upload.toml"),
    ]
    .into_iter()
    .find(|candidate| candidate.is_file())
}

fn validate_fidbf_manifest(
    signed_manifest: &str,
    object: &Path,
    expected_sha256: &str,
) -> Result<()> {
    let manifest: Value = serde_json::from_str(signed_manifest)?;
    let signatures = manifest
        .get("analyst_signatures")
        .and_then(Value::as_object)
        .context("manifest has no analyst_signatures")?;
    for part in ["source", "batch", "fidbf"] {
        let signature = signatures
            .get(part)
            .and_then(Value::as_str)
            .with_context(|| format!("manifest has no {part} analyst signature"))?;
        if signature.len() != 128 || !signature.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            bail!("{part} analyst signature is not 128 hexadecimal characters");
        }
    }
    let manifest_sha256 = manifest
        .pointer("/fidbf/sha256")
        .and_then(Value::as_str)
        .context("manifest has no fidbf.sha256")?
        .to_ascii_lowercase();
    let actual_sha256 = sha256_file(object)?;
    if manifest_sha256 != actual_sha256 || expected_sha256.to_ascii_lowercase() != actual_sha256 {
        bail!("FIDBF object SHA-256 does not match the signed manifest and batch ledger");
    }
    Ok(())
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        hasher.update(&buffer[..count]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn record_receipt(
    config: &ClientConfig,
    publication_store: &mut dyn store::PublicationStore,
    member: &BatchMemberRecord,
    receipt: &SubmissionStatus,
) -> Result<()> {
    let state = match receipt.status.as_str() {
        "pending" => PublicationState::Staged,
        "admitted" => PublicationState::Admitted,
        "rejected" => PublicationState::Rejected,
        other => bail!("RELIC returned unknown submission status {other:?}"),
    };
    let checked_at = OffsetDateTime::now_utc().format(&Rfc3339)?;
    let record = PublicationRecord {
        local_publication_id: member.local_publication_id.unwrap_or_else(Uuid::new_v4),
        local_batch_id: Some(member.local_batch_id),
        object_type: member.object_type.clone(),
        object_sha256: member.object_sha256.clone(),
        server_url: config.server.url.clone(),
        submission_id: Some(receipt.submission_id.clone()),
        remote_object_id: (state == PublicationState::Admitted)
            .then(|| receipt.submission_id.clone()),
        state,
        posted_at: checked_at.clone(),
        confirmed_at: state.posted().then(|| checked_at.clone()),
        last_checked_at: checked_at,
        integrity_id: receipt
            .result
            .as_ref()
            .and_then(|result| result.get("integrity_id"))
            .and_then(Value::as_i64),
        error: receipt.error.clone(),
    };
    publication_store.record(&record)?;
    Ok(())
}

fn profile_summary(config: &ClientConfig, path: &Path) -> ProfileSummary {
    let display_name = config
        .identity
        .as_ref()
        .and_then(|identity| identity.display_name.clone())
        .or_else(|| {
            path.file_stem()
                .and_then(|value| value.to_str())
                .map(ToOwned::to_owned)
        })
        .unwrap_or_else(|| "unnamed".to_string());
    let store = match &config.publication_store {
        PublicationStoreConfig::Sqlite { path } => format!("SQLite • {}", path.display()),
        PublicationStoreConfig::Jsonl { path } => format!("JSONL • {}", path.display()),
        PublicationStoreConfig::Command { program, .. } => {
            format!("producer provider • {}", program.display())
        }
        PublicationStoreConfig::None => "stateless".to_string(),
    };
    ProfileSummary {
        path: path.to_path_buf(),
        display_name,
        server_url: config.server.url.clone(),
        key_path: config
            .identity
            .as_ref()
            .map(|identity| identity.key.clone()),
        store,
    }
}

fn discover_profiles(current: &Path) -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Some(home) = env::var_os("HOME") {
        let directory = PathBuf::from(home).join(".config/relic/clients");
        if let Ok(entries) = fs::read_dir(directory) {
            paths.extend(
                entries.flatten().map(|entry| entry.path()).filter(|path| {
                    path.extension().and_then(|value| value.to_str()) == Some("toml")
                }),
            );
        }
    }
    if current.is_file() && !paths.iter().any(|path| path == current) {
        paths.push(current.to_path_buf());
    }
    paths.sort();
    paths.dedup();
    paths
}

fn extract_rows(value: Value) -> Vec<Value> {
    match value {
        Value::Array(rows) => rows,
        Value::Object(mut object) => ["items", "records", "data"]
            .iter()
            .find_map(|key| {
                object
                    .remove(*key)
                    .and_then(|value| value.as_array().cloned())
            })
            .unwrap_or_else(|| vec![Value::Object(object)]),
        Value::Null => Vec::new(),
        other => vec![other],
    }
}

fn render(frame: &mut Frame<'_>, app: &mut App) {
    frame.render_widget(
        Block::default().style(Style::default().fg(DOS_FG).bg(DOS_BG)),
        frame.area(),
    );
    let [header, tabs, body, footer] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3),
            Constraint::Length(3),
            Constraint::Min(8),
            Constraint::Length(1),
        ])
        .areas(frame.area());

    let health = if app.snapshot.health.is_some() {
        Span::styled("API online", Style::default().fg(Color::Green))
    } else if app.refreshing {
        Span::styled("checking API", Style::default().fg(Color::Yellow))
    } else {
        Span::styled("API unavailable", Style::default().fg(Color::Red))
    };
    let profile = app.snapshot.profile.as_ref();
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(" RELIClient ", Style::default().bold().fg(DOS_HOTKEY)),
            Span::raw("• "),
            Span::styled(
                profile.map_or("loading", |profile| profile.display_name.as_str()),
                Style::default().bold(),
            ),
            Span::raw(" • "),
            health,
            Span::raw(" • "),
            Span::styled(
                profile.map_or("—", |profile| profile.server_url.as_str()),
                Style::default().fg(DOS_MUTED),
            ),
        ]))
        .style(Style::default().fg(DOS_FG).bg(DOS_BG))
        .block(dos_panel("")),
        header,
    );

    let views = app.views();
    let selected = views.iter().position(|view| *view == app.view).unwrap_or(0);
    frame.render_widget(
        Tabs::new(
            views
                .iter()
                .map(|view| Line::from(format!(" {} ", view.title())))
                .collect::<Vec<_>>(),
        )
        .select(selected)
        .style(Style::default().fg(DOS_FG).bg(DOS_BG))
        .highlight_style(Style::default().fg(DOS_HOTKEY).bg(DOS_BG).bold())
        .divider("│"),
        tabs,
    );

    match app.view {
        View::Overview => render_overview(frame, body, app),
        View::Queries => render_queries(frame, body, app),
        View::Uploads => render_uploads(frame, body, app),
        View::Verification => render_verification(frame, body, app),
        View::Account => render_account(frame, body, app),
    }

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            footer_key(" q "),
            Span::raw(" quit  "),
            footer_key(" Tab "),
            Span::raw(" section  "),
            footer_key(" ↑↓ "),
            Span::raw(" select  "),
            footer_key(" Enter "),
            Span::raw(" open  "),
            footer_key(" ? "),
            Span::raw(" help  "),
            Span::styled(&app.status, Style::default().fg(Color::Blue).bold()),
        ]))
        .style(Style::default().fg(Color::Black).bg(DOS_SELECT_BG)),
        footer,
    );

    if app.show_help {
        render_help(frame);
    }
    if let Some(mode) = &app.input_mode {
        render_input(frame, mode, &app.input);
    }
    if let Some(action) = app.pending {
        render_confirmation(frame, action);
    }
}

fn render_overview(frame: &mut Frame<'_>, area: Rect, app: &App) {
    let role = app.role().unwrap_or("not authenticated");
    let server_batches = app.snapshot.server_rows[QueryKind::Batches.index()].len();
    let server_bsim = app.snapshot.server_rows[QueryKind::Bsim.index()].len();
    let server_fidbf = app.snapshot.server_rows[QueryKind::Fidbf.index()].len();
    let ready = app
        .snapshot
        .local_batches
        .iter()
        .filter(|batch| batch.state == BatchState::Ready)
        .count();
    let mut lines = vec![
        Line::from(vec![
            Span::styled("Account       ", Style::default().bold()),
            Span::raw(role),
        ]),
        Line::from(vec![
            Span::styled("Remote RELIC  ", Style::default().bold()),
            Span::raw(format!(
                "{server_batches} batches • {server_fidbf} FIDBF • {server_bsim} BSim"
            )),
        ]),
        Line::from(vec![
            Span::styled("Local corpus  ", Style::default().bold()),
            Span::raw(format!(
                "{} artifacts discovered",
                app.snapshot.local_artifacts.len()
            )),
        ]),
        Line::from(vec![
            Span::styled("Upload-ready  ", Style::default().bold()),
            Span::raw(format!(
                "{} complete batches • {ready} ready • {} receipts",
                app.snapshot.local_batches.len(),
                app.snapshot.publications.len()
            )),
        ]),
        Line::from(vec![
            Span::styled("Verification  ", Style::default().bold()),
            Span::raw(format!(
                "{} integrity rows • {} MMR checkpoints",
                app.snapshot.server_rows[QueryKind::Integrity.index()].len(),
                app.snapshot.checkpoints.len()
            )),
        ]),
        Line::from(""),
        Line::styled(
            if app.is_analyst() {
                "Demo path: Queries → Uploads → Verification → Account/profile switch"
            } else {
                "Demo path: Queries → Verification → Account/profile switch"
            },
            Style::default().fg(DOS_HOTKEY).bold(),
        ),
    ];
    if !app.snapshot.warnings.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "Warnings",
            Style::default().fg(Color::Yellow).bold(),
        ));
        lines.extend(
            app.snapshot
                .warnings
                .iter()
                .map(|warning| Line::from(format!("• {warning}"))),
        );
    }
    render_detail(frame, area, " Operational state ", Text::from(lines));
}

fn render_queries(frame: &mut Frame<'_>, area: Rect, app: &mut App) {
    let [list_area, detail_area] = split_columns(area);
    let items = app
        .query_rows
        .iter()
        .map(|row| ListItem::new(query_summary(app.query_kind, row)))
        .collect::<Vec<_>>();
    render_selectable_list(
        frame,
        list_area,
        " Remote catalogue  [ / ] type  / search ",
        items,
        app.query_selected,
    );
    let mut lines = vec![Line::styled(
        format!("{} — {}", app.query_kind.title(), app.query_label),
        Style::default().fg(DOS_HOTKEY).bold(),
    )];
    if let Some(row) = app.query_rows.get(app.query_selected) {
        lines.extend(json_lines(row));
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "Enter expands • / exact ID or SHA-256 search",
            Style::default().fg(DOS_MUTED),
        ));
        if app.query_kind == QueryKind::Fidbf {
            lines.push(Line::styled(
                "d downloads this FIDBF and verifies SHA-256 + MD5",
                Style::default().fg(DOS_MUTED),
            ));
            lines.push(Line::styled(
                "m lists the ordered binary membership of this FIDBF",
                Style::default().fg(DOS_MUTED),
            ));
        }
    } else {
        lines.push(Line::from("No remote records matched this query."));
    }
    if let Some(result) = &app.result {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "Result",
            Style::default().fg(DOS_HOTKEY).bold(),
        ));
        lines.extend(json_lines(result));
    }
    render_detail(frame, detail_area, " Record detail ", Text::from(lines));
}

fn render_uploads(frame: &mut Frame<'_>, area: Rect, app: &mut App) {
    let [list_area, detail_area] = split_columns(area);
    if app.upload_view == UploadView::Corpus {
        let items = app
            .snapshot
            .local_artifacts
            .iter()
            .map(|artifact| {
                ListItem::new(Line::from(format!(
                    "[ LOCAL ] {:<5} {:>9}  {}",
                    artifact.object_type,
                    human_bytes(artifact.size_bytes),
                    short_text(&artifact.local_path, 54)
                )))
            })
            .collect::<Vec<_>>();
        render_selectable_list(
            frame,
            list_area,
            " Local corpus — [ / ] upload batches / RELIC server ",
            items,
            app.artifact_selected,
        );
        let text = app
            .snapshot
            .local_artifacts
            .get(app.artifact_selected)
            .map(local_artifact_detail)
            .unwrap_or_else(|| Text::from("No produced FIDBF or BSim artifacts were discovered."));
        render_detail(frame, detail_area, " Local artifact ", text);
        return;
    }
    if app.upload_view == UploadView::RemoteBatches {
        let batches = &app.snapshot.server_rows[QueryKind::Batches.index()];
        let items = batches
            .iter()
            .map(|batch| {
                ListItem::new(Line::from(format!(
                    "[ ONLINE ] {}  {}",
                    short_text(&json_field(batch, &["batch_id", "id"]), 12),
                    short_text(&json_field(batch, &["content_sha256", "sha256"]), 12)
                )))
            })
            .collect::<Vec<_>>();
        render_selectable_list(
            frame,
            list_area,
            " RELIC server batches — [ / ] local corpus / upload batches ",
            items,
            app.remote_batch_selected,
        );
        let text = batches
            .get(app.remote_batch_selected)
            .map(|batch| Text::from(json_lines(batch)))
            .unwrap_or_else(|| Text::from("No server batches visible to this account."));
        render_detail(frame, detail_area, " Remote batch record ", text);
        return;
    }

    let items = app
        .snapshot
        .local_batches
        .iter()
        .map(|batch| {
            let diff = batch_diff(&app.snapshot, batch);
            ListItem::new(Line::from(vec![
                state_span(diff.label),
                Span::raw(format!(
                    " {:>3}/{:<3} online  {}  {}",
                    diff.online,
                    diff.total,
                    batch.label.as_deref().unwrap_or("unlabelled"),
                    short_uuid(batch.local_batch_id)
                )),
            ]))
        })
        .collect::<Vec<_>>();
    render_selectable_list(
        frame,
        list_area,
        " Upload-ready batches ↔ RELIC — [ / ] corpus / server ",
        items,
        app.batch_selected,
    );

    let text = app
        .snapshot
        .local_batches
        .get(app.batch_selected)
        .map(|batch| upload_batch_detail(app, batch))
        .unwrap_or_else(|| {
            Text::from(vec![
                Line::styled("No upload-ready local batches.", Style::default().bold()),
                Line::from(""),
                Line::from("This is the producer-owned FIDB publication ledger."),
                Line::from("It does not describe the remote RELIC catalogue."),
                Line::from("Use Queries to inspect objects already on the server."),
                Line::from(""),
                Line::styled(
                    "A batch appears here only after FIDB-gen hashes every declared member",
                    Style::default().fg(DOS_MUTED),
                ),
                Line::styled(
                    "and registers the complete batch with fidb-relic-posting batch-register.",
                    Style::default().fg(DOS_MUTED),
                ),
                Line::from(""),
                Line::from(format!(
                    "Remote own submissions visible: {}",
                    app.snapshot.submissions.len()
                )),
                Line::from("[ / ] shows server batches • s reconciles staged receipts"),
            ])
        });
    render_detail(
        frame,
        detail_area,
        " Batch reconciliation and upload ",
        text,
    );
}

fn local_artifact_detail(artifact: &LocalArtifactRecord) -> Text<'_> {
    Text::from(vec![
        Line::styled(&artifact.local_path, Style::default().bold()),
        Line::from(format!("type: {}", artifact.object_type)),
        Line::from(format!(
            "size: {} bytes ({})",
            artifact.size_bytes,
            human_bytes(artifact.size_bytes)
        )),
        Line::from(""),
        Line::styled(
            "LOCAL CORPUS ONLY — not automatically upload-ready",
            Style::default().fg(DOS_HOTKEY).bold(),
        ),
        Line::from("Register a complete hashed publication batch before upload."),
        Line::from("[ / ] switches to upload batches and the live RELIC catalogue."),
    ])
}

fn human_bytes(bytes: u64) -> String {
    const UNITS: [&str; 4] = ["B", "KiB", "MiB", "GiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit + 1 < UNITS.len() {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{bytes}B")
    } else {
        format!("{value:.1}{}", UNITS[unit])
    }
}

fn upload_batch_detail<'a>(app: &'a App, batch: &'a PublicationBatchRecord) -> Text<'a> {
    let diff = batch_diff(&app.snapshot, batch);
    let mut lines = vec![
        Line::styled(batch.local_batch_id.to_string(), Style::default().bold()),
        Line::from(format!(
            "diff: {} • {} online • {} local-only • {} staged • {} rejected",
            diff.label, diff.online, diff.local_only, diff.staged, diff.rejected
        )),
        Line::from(format!("producer ledger state: {}", batch.state)),
        Line::from(format!("manifest: {}", batch.manifest_sha256)),
        Line::from(format!(
            "members: {} • staged {} • admitted {} • rejected {} • revoked {}",
            batch.member_count,
            batch.staged_count,
            batch.admitted_count,
            batch.rejected_count,
            batch.revoked_count
        )),
        Line::from(""),
    ];
    match app.snapshot.batch_members.get(&batch.local_batch_id) {
        Some(members) => {
            lines.push(Line::styled(
                "Declared members — local ↔ online",
                Style::default().fg(DOS_HOTKEY).bold(),
            ));
            lines.extend(members.iter().take(50).map(|member| {
                let presence = member_presence(&app.snapshot, member);
                Line::from(format!(
                    "{:>3}  {:<6}  {}  {:<10} {}",
                    member.ordinal,
                    member.object_type,
                    &member.object_sha256[..member.object_sha256.len().min(12)],
                    presence,
                    short_text(&member.local_path, 28)
                ))
            }));
        }
        _ => lines.push(Line::styled(
            "Enter loads exact declared membership.",
            Style::default().fg(DOS_MUTED),
        )),
    }
    lines.push(Line::from(""));
    lines.push(Line::styled(
        "u upload selected batch • a full sync all eligible batches",
        Style::default().fg(DOS_HOTKEY).bold(),
    ));
    lines.push(Line::from(
        "s reconcile receipts • n unsigned-rejection probe • [ / ] online catalogue",
    ));
    lines.push(Line::styled(
        "Uploads are confirmed first; already-online SHA-256 members are skipped.",
        Style::default().fg(DOS_MUTED),
    ));
    Text::from(lines)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct BatchDiff {
    total: usize,
    online: usize,
    local_only: usize,
    staged: usize,
    rejected: usize,
    label: &'static str,
}

fn remote_hashes(snapshot: &Snapshot) -> HashSet<(String, String)> {
    let mut hashes = HashSet::new();
    for kind in [QueryKind::Bsim, QueryKind::Fidbf] {
        let object_type = kind.path().to_string();
        for row in &snapshot.server_rows[kind.index()] {
            if let Some(sha256) = row.get("sha256").and_then(Value::as_str) {
                hashes.insert((object_type.clone(), sha256.to_ascii_lowercase()));
            }
        }
    }
    hashes
}

fn member_presence(snapshot: &Snapshot, member: &BatchMemberRecord) -> &'static str {
    if member.state.is_some_and(PublicationState::posted) {
        return "ONLINE";
    }
    if member.state == Some(PublicationState::Staged) {
        return "STAGED";
    }
    if member.state == Some(PublicationState::Rejected) {
        return "REJECTED";
    }
    if remote_hashes(snapshot).contains(&(
        member.object_type.to_ascii_lowercase(),
        member.object_sha256.to_ascii_lowercase(),
    )) {
        return "ONLINE";
    }
    "LOCAL ONLY"
}

fn batch_diff(snapshot: &Snapshot, batch: &PublicationBatchRecord) -> BatchDiff {
    let Some(members) = snapshot.batch_members.get(&batch.local_batch_id) else {
        return BatchDiff {
            label: "UNKNOWN",
            ..BatchDiff::default()
        };
    };
    let mut diff = BatchDiff {
        total: members.len(),
        ..BatchDiff::default()
    };
    for member in members {
        match member_presence(snapshot, member) {
            "ONLINE" => diff.online += 1,
            "STAGED" => diff.staged += 1,
            "REJECTED" => diff.rejected += 1,
            _ => diff.local_only += 1,
        }
    }
    diff.label = if diff.total > 0 && diff.online == diff.total {
        "ONLINE"
    } else if diff.online > 0 || diff.staged > 0 {
        "PARTIAL"
    } else if diff.rejected > 0 {
        "REJECTED"
    } else {
        "LOCAL"
    };
    diff
}

fn render_verification(frame: &mut Frame<'_>, area: Rect, app: &mut App) {
    let [list_area, detail_area] = split_columns(area);
    match app.verification_kind {
        VerificationKind::Publications => {
            let items = app
                .snapshot
                .publications
                .iter()
                .map(|publication| {
                    ListItem::new(Line::from(vec![
                        state_span(&publication.state.to_string()),
                        Span::raw(format!(
                            " {:<6} {} integrity {}",
                            publication.object_type,
                            &publication.object_sha256[..publication.object_sha256.len().min(12)],
                            publication
                                .integrity_id
                                .map_or("—".to_string(), |id| id.to_string())
                        )),
                    ]))
                })
                .collect::<Vec<_>>();
            render_selectable_list(
                frame,
                list_area,
                " Verification  [ / ] receipts or checkpoints ",
                items,
                app.publication_selected,
            );
            let text = app
                .snapshot
                .publications
                .get(app.publication_selected)
                .map(|publication| publication_detail(app, publication))
                .unwrap_or_else(|| {
                    Text::from("No local receipts yet. Switch to checkpoints with ].")
                });
            render_detail(frame, detail_area, " Receipt / inclusion proof ", text);
        }
        VerificationKind::Checkpoints => {
            let items = app
                .snapshot
                .checkpoints
                .iter()
                .map(|checkpoint| {
                    ListItem::new(format!(
                        "#{:<6} leaves {:<6} last integrity {}",
                        json_field(checkpoint, &["mmr_checkpoint_id", "id"]),
                        json_field(checkpoint, &["leaf_count"]),
                        json_field(checkpoint, &["last_integrity_id"]),
                    ))
                })
                .collect::<Vec<_>>();
            render_selectable_list(
                frame,
                list_area,
                " Verification  [ / ] receipts or checkpoints ",
                items,
                app.checkpoint_selected,
            );
            let text = app
                .snapshot
                .checkpoints
                .get(app.checkpoint_selected)
                .map(|checkpoint| checkpoint_detail(app, checkpoint))
                .unwrap_or_else(|| Text::from("No MMR checkpoints returned by RELIC."));
            render_detail(frame, detail_area, " Checkpoint / inclusion proof ", text);
        }
    }
}

fn publication_detail<'a>(app: &'a App, publication: &'a PublicationRecord) -> Text<'a> {
    let mut lines = vec![
        Line::from(format!("type: {}", publication.object_type)),
        Line::from(format!("sha256: {}", publication.object_sha256)),
        Line::from(format!("state: {}", publication.state)),
        Line::from(format!(
            "submission: {}",
            publication.submission_id.as_deref().unwrap_or("—")
        )),
        Line::from(format!(
            "integrity: {}",
            publication
                .integrity_id
                .map_or("—".to_string(), |id| id.to_string())
        )),
        Line::from(""),
    ];
    if let Some(integrity_id) = publication.integrity_id {
        lines.push(Line::styled(
            "Enter requests the MMR inclusion proof.",
            Style::default().fg(DOS_MUTED),
        ));
        append_matching_proof(app, integrity_id, &mut lines);
    } else {
        lines.push(Line::from("No admitted integrity entry yet."));
    }
    Text::from(lines)
}

fn checkpoint_detail<'a>(app: &'a App, checkpoint: &'a Value) -> Text<'a> {
    let mut lines = json_lines(checkpoint);
    if let Some(integrity_id) = last_integrity_id(checkpoint) {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "Enter proves inclusion of the checkpoint's last integrity entry.",
            Style::default().fg(DOS_MUTED),
        ));
        append_matching_proof(app, integrity_id, &mut lines);
    }
    Text::from(lines)
}

fn append_matching_proof(app: &App, integrity_id: i64, lines: &mut Vec<Line<'static>>) {
    if let Some((proof_id, proof)) = &app.proof
        && *proof_id == integrity_id
    {
        lines.push(Line::from(""));
        lines.push(Line::styled(
            "MMR inclusion proof",
            Style::default().fg(DOS_HOTKEY).bold(),
        ));
        lines.extend(json_lines(proof));
    }
}

fn render_account(frame: &mut Frame<'_>, area: Rect, app: &mut App) {
    let [list_area, detail_area] = split_columns(area);
    let items = app
        .profiles
        .iter()
        .map(|path| {
            let label = path
                .file_stem()
                .and_then(|value| value.to_str())
                .unwrap_or("profile");
            let current = app
                .snapshot
                .profile
                .as_ref()
                .is_some_and(|profile| profile.path == *path);
            ListItem::new(format!(
                "{} {label}",
                if current { "[active]" } else { "        " }
            ))
        })
        .collect::<Vec<_>>();
    render_selectable_list(
        frame,
        list_area,
        " Connection profiles ",
        items,
        app.profile_selected,
    );

    let mut lines = Vec::new();
    if let Some(profile) = &app.snapshot.profile {
        lines.extend([
            Line::styled(
                &profile.display_name,
                Style::default().fg(DOS_HOTKEY).bold(),
            ),
            Line::from(format!("role: {}", app.role().unwrap_or("unknown"))),
            Line::from(format!("server: {}", profile.server_url)),
            Line::from(format!("config: {}", profile.path.display())),
            Line::from(format!(
                "key: {}",
                profile
                    .key_path
                    .as_ref()
                    .map_or("—".to_string(), |path| path.display().to_string())
            )),
            Line::from(format!("local ledger: {}", profile.store)),
            Line::from(""),
            Line::styled("Capabilities", Style::default().fg(DOS_HOTKEY).bold()),
            Line::from("viewer: query catalogue, verified downloads, request proofs"),
            Line::from("analyst: viewer + signed submissions + own receipt sync"),
            Line::from("moderator: viewer + account/revocation review APIs"),
            Line::from(""),
            Line::styled(
                "Select a profile and press Enter to switch server, key and ledger together.",
                Style::default().fg(DOS_MUTED),
            ),
        ]);
    }
    render_detail(
        frame,
        detail_area,
        " Active credentials and server ",
        Text::from(lines),
    );
}

fn query_summary(kind: QueryKind, row: &Value) -> Line<'static> {
    let text = match kind {
        QueryKind::Batches => format!(
            "{}  {}",
            json_field(row, &["batch_id"]),
            short_text(&json_field(row, &["content_sha256"]), 16)
        ),
        QueryKind::Bsim => format!(
            "{}  {}",
            json_field(row, &["bsim_id"]),
            short_text(&json_field(row, &["sha256"]), 16)
        ),
        QueryKind::Fidbf => format!(
            "{}  {}  {} member(s)",
            json_field(row, &["fidbf_id"]),
            short_text(&json_field(row, &["sha256"]), 16),
            json_field(row, &["member_count"])
        ),
        QueryKind::Integrity => format!(
            "#{:<6} {:<8} {}",
            json_field(row, &["integrity_id"]),
            json_field(row, &["source_type"]),
            short_text(&json_field(row, &["chain_hash"]), 16)
        ),
    };
    Line::from(text)
}

fn render_input(frame: &mut Frame<'_>, mode: &InputMode, input: &str) {
    let area = centered_rect(76, 24, frame.area());
    frame.render_widget(Clear, area);
    let prompt = match mode {
        InputMode::Query => "Exact UUID, integrity ID, or SHA-256 (blank lists all)",
        InputMode::Download { .. } => {
            "Verified download path (existing files are never overwritten)"
        }
    };
    frame.render_widget(
        Paragraph::new(vec![
            Line::from(prompt),
            Line::from(""),
            Line::styled(input, Style::default().bold()),
        ])
        .style(Style::default().fg(Color::Black).bg(DOS_SELECT_BG))
        .block(
            Block::default()
                .title(" Input — Enter accepts, Esc cancels ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        ),
        area,
    );
}

fn render_confirmation(frame: &mut Frame<'_>, action: PendingAction) {
    let area = centered_rect(72, 28, frame.area());
    frame.render_widget(Clear, area);
    let lines = match action {
        PendingAction::Sync => vec![
            Line::from("Reconcile staged local receipts with RELIC?"),
            Line::from(
                "This updates only the local publication ledger from authoritative API state.",
            ),
        ],
        PendingAction::UnsignedProbe => vec![
            Line::from("Send one deliberately unsigned BSim admission probe?"),
            Line::from(
                "PASS means RELIC rejects it. No valid object can be admitted by this probe.",
            ),
        ],
        PendingAction::UploadBatch(batch_id) => vec![
            Line::from(format!("Upload local batch {batch_id}?")),
            Line::from("Already-online objects are skipped after an exact SHA-256 query."),
            Line::from(
                "If one member fails, the batch is reported PARTIAL; prior admissions remain.",
            ),
        ],
        PendingAction::UploadAll => vec![
            Line::from("Full-sync every eligible local batch?"),
            Line::from("Batches are processed in ledger order; online members are skipped."),
            Line::from("This is not one server transaction across all batches."),
        ],
    };
    frame.render_widget(
        Paragraph::new(lines)
            .style(Style::default().fg(Color::Black).bg(DOS_SELECT_BG))
            .block(
                Block::default()
                    .title(" Confirm — y yes, n no ")
                    .borders(Borders::ALL)
                    .border_style(Style::default().fg(Color::Blue)),
            )
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_help(frame: &mut Frame<'_>) {
    let area = centered_rect(78, 76, frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(
        Paragraph::new(vec![
            Line::styled(
                "RELIClient demo controls",
                Style::default().fg(Color::Blue).bold(),
            ),
            Line::from(""),
            Line::from("Tab / Shift-Tab / h / l   move between role-aware sections"),
            Line::from("Up / Down / j / k          move selection"),
            Line::from("[ / ]                      change query or verification type"),
            Line::from("Enter                      inspect, prove, or switch profile"),
            Line::from("/ (Queries)                exact ID or SHA-256 lookup"),
            Line::from("d (FIDBF query)             download and verify SHA-256 + MD5"),
            Line::from("m (FIDBF query)             inspect ordered binary membership"),
            Line::from("[ / ] (Uploads)             local diff / online batch catalogue"),
            Line::from("u (Uploads)                 upload selected complete local batch"),
            Line::from("a (Uploads)                 full sync all eligible local batches"),
            Line::from("s (Uploads)                reconcile staged receipts"),
            Line::from("n (Uploads)                prove unsigned admission is rejected"),
            Line::from("r                           refresh local and remote state"),
            Line::from("q / Ctrl-C                  quit"),
            Line::from(""),
            Line::styled(
                "Uploads require a complete producer batch and valid analyst signatures.",
                Style::default().fg(Color::Red).bold(),
            ),
            Line::from(
                "The Account section switches server, credentials and local ledger as one profile.",
            ),
            Line::from(""),
            Line::from("Press any key to close help."),
        ])
        .style(Style::default().fg(Color::Black).bg(DOS_SELECT_BG))
        .block(
            Block::default()
                .title(" Help ")
                .borders(Borders::ALL)
                .border_style(Style::default().fg(Color::Blue)),
        )
        .wrap(Wrap { trim: false }),
        area,
    );
}

fn render_selectable_list(
    frame: &mut Frame<'_>,
    area: Rect,
    title: &'static str,
    items: Vec<ListItem<'_>>,
    selection: usize,
) {
    let mut state = ListState::default();
    if !items.is_empty() {
        state.select(Some(selection.min(items.len() - 1)));
    }
    frame.render_stateful_widget(
        List::new(items)
            .style(Style::default().fg(DOS_FG).bg(DOS_BG))
            .block(dos_panel(title))
            .highlight_style(
                Style::default()
                    .fg(DOS_SELECT_FG)
                    .bg(DOS_SELECT_BG)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("► "),
        area,
        &mut state,
    );
}

fn render_detail(frame: &mut Frame<'_>, area: Rect, title: &'static str, text: Text<'_>) {
    frame.render_widget(
        Paragraph::new(text)
            .style(Style::default().fg(DOS_FG).bg(DOS_BG))
            .block(dos_panel(title))
            .wrap(Wrap { trim: false }),
        area,
    );
}

fn split_columns(area: Rect) -> [Rect; 2] {
    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(47), Constraint::Percentage(53)])
        .areas(area)
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let [_, vertical, _] = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .areas(area);
    let [_, centered, _] = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .areas(vertical);
    centered
}

fn state_span(state: &str) -> Span<'static> {
    let color = match state {
        "admitted" | "ONLINE" => Color::Green,
        "ready" | "uploading" | "staged" => Color::Yellow,
        "rejected" | "REJECTED" => Color::Red,
        "PARTIAL" => Color::Yellow,
        "LOCAL" | "UNKNOWN" => Color::LightCyan,
        "revoked" => Color::Magenta,
        _ => DOS_MUTED,
    };
    Span::styled(format!("[{state:^9}]"), Style::default().fg(color))
}

fn dos_panel(title: &'static str) -> Block<'static> {
    Block::default()
        .title(title)
        .borders(Borders::ALL)
        .border_style(Style::default().fg(DOS_ACCENT).bg(DOS_BG))
        .style(Style::default().fg(DOS_FG).bg(DOS_BG))
}

fn footer_key(label: &'static str) -> Span<'static> {
    Span::styled(
        label,
        Style::default().fg(Color::Blue).bg(DOS_SELECT_BG).bold(),
    )
}

fn json_lines(value: &Value) -> Vec<Line<'static>> {
    serde_json::to_string_pretty(value)
        .unwrap_or_else(|_| value.to_string())
        .lines()
        .take(80)
        .map(|line| Line::from(line.to_string()))
        .collect()
}

fn json_field(value: &Value, keys: &[&str]) -> String {
    keys.iter()
        .find_map(|key| value.get(*key))
        .map(|value| match value {
            Value::String(value) => value.clone(),
            other => other.to_string(),
        })
        .unwrap_or_else(|| "—".to_string())
}

fn last_integrity_id(value: &Value) -> Option<i64> {
    value.get("last_integrity_id").and_then(|value| {
        value
            .as_i64()
            .or_else(|| value.as_str().and_then(|value| value.parse().ok()))
    })
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn short_text(value: &str, length: usize) -> String {
    value.chars().take(length).collect()
}

fn clamp(selection: usize, length: usize) -> usize {
    if length == 0 {
        0
    } else {
        selection.min(length - 1)
    }
}

fn short_uuid(value: Uuid) -> String {
    value.to_string()[..8].to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{Terminal, backend::TestBackend};

    fn sample_app() -> App {
        let mut app = App::new(Path::new("/tmp/segmond_fault.toml"));
        app.refreshing = false;
        app.snapshot.profile = Some(ProfileSummary {
            path: PathBuf::from("/tmp/segmond_fault.toml"),
            display_name: "Segmond_Fault".to_string(),
            server_url: "https://relic.example".to_string(),
            key_path: Some(PathBuf::from("/tmp/key")),
            store: "producer provider".to_string(),
        });
        app.snapshot.identity = Some(Identity {
            user_id: "c54b8ad1-0aa5-4a6a-ae66-bf5fe8e87e72".to_string(),
            role: Some("analyst".to_string()),
            owner_type: "human".to_string(),
            public_key: "ab".repeat(32),
            created_at: "2026-11-29T00:00:00Z".to_string(),
            revoked: false,
        });
        app.snapshot.server_rows[QueryKind::Batches.index()].push(serde_json::json!({
            "batch_id": "c9349820-8054-4bf7-9dda-03f07e6ef8af",
            "content_sha256": "ab".repeat(32)
        }));
        app.snapshot.server_rows[QueryKind::Fidbf.index()].push(serde_json::json!({
            "fidbf_id": "40885e1a-7c39-4d76-89ae-d5fd4c718e35",
            "sha256": "cd".repeat(32)
        }));
        app.snapshot.checkpoints.push(serde_json::json!({
            "mmr_checkpoint_id": 7,
            "last_integrity_id": 42,
            "leaf_count": 42,
            "commitment": "ef".repeat(32)
        }));
        app.query_rows = app.snapshot.server_rows[QueryKind::Batches.index()].clone();
        app
    }

    #[test]
    fn analyst_gets_uploads_but_viewer_does_not() {
        let mut app = sample_app();
        assert!(app.views().contains(&View::Uploads));
        app.snapshot.identity.as_mut().unwrap().role = Some("viewer".to_string());
        assert!(!app.views().contains(&View::Uploads));
    }

    #[test]
    fn query_types_cycle_and_exact_hash_is_recognised() {
        assert_eq!(QueryKind::Batches.previous(), QueryKind::Integrity);
        assert_eq!(QueryKind::Integrity.next(), QueryKind::Batches);
        assert!(is_sha256(&"ab".repeat(32)));
        assert!(!is_sha256("ab"));
    }

    #[test]
    fn dashboard_renders_name_remote_counts_and_demo_sections() {
        let backend = TestBackend::new(140, 32);
        let mut terminal = Terminal::new(backend).unwrap();
        let mut app = sample_app();
        terminal.draw(|frame| render(frame, &mut app)).unwrap();
        let rendered = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .map(|cell| cell.symbol())
            .collect::<String>();
        assert!(rendered.contains("Segmond_Fault"));
        assert!(rendered.contains("Queries"));
        assert!(rendered.contains("Uploads"));
        assert!(rendered.contains("1 batches"));
    }

    #[test]
    fn checkpoint_rows_are_extracted_from_api_envelope() {
        let rows = extract_rows(serde_json::json!({
            "items": [{"last_integrity_id": 9}],
            "next": null
        }));
        assert_eq!(rows.len(), 1);
        assert_eq!(last_integrity_id(&rows[0]), Some(9));
    }

    #[test]
    fn batch_diff_distinguishes_online_and_local_members() {
        let mut app = sample_app();
        let batch_id = Uuid::new_v4();
        let batch = PublicationBatchRecord {
            local_batch_id: batch_id,
            label: Some("demo".to_string()),
            server_url: "https://relic.example".to_string(),
            manifest_sha256: "aa".repeat(32),
            state: BatchState::Ready,
            member_count: 2,
            staged_count: 0,
            admitted_count: 0,
            rejected_count: 0,
            revoked_count: 0,
            created_at: "2026-11-29T00:00:00Z".to_string(),
            ready_at: "2026-11-29T00:00:00Z".to_string(),
            last_checked_at: "2026-11-29T00:00:00Z".to_string(),
            error: None,
        };
        app.snapshot.server_rows[QueryKind::Fidbf.index()].push(serde_json::json!({
            "fidbf_id": Uuid::new_v4(),
            "sha256": "11".repeat(32)
        }));
        app.snapshot.batch_members.insert(
            batch_id,
            vec![
                BatchMemberRecord {
                    local_batch_id: batch_id,
                    ordinal: 0,
                    object_type: "fidbf".to_string(),
                    object_sha256: "11".repeat(32),
                    local_path: "one.fidbf".to_string(),
                    local_publication_id: None,
                    submission_id: None,
                    remote_object_id: None,
                    state: None,
                    integrity_id: None,
                    error: None,
                },
                BatchMemberRecord {
                    local_batch_id: batch_id,
                    ordinal: 1,
                    object_type: "fidbf".to_string(),
                    object_sha256: "22".repeat(32),
                    local_path: "two.fidbf".to_string(),
                    local_publication_id: None,
                    submission_id: None,
                    remote_object_id: None,
                    state: None,
                    integrity_id: None,
                    error: None,
                },
            ],
        );
        assert_eq!(
            batch_diff(&app.snapshot, &batch),
            BatchDiff {
                total: 2,
                online: 1,
                local_only: 1,
                staged: 0,
                rejected: 0,
                label: "PARTIAL",
            }
        );
    }
}
