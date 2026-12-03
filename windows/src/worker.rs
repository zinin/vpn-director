use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::api::{ApiError, RouterClient, StatusOutcome};
use crate::config::{
    load_user_config, parse_router_addr, resolve_effective, save_user_config_atomic, MachineConfig,
    RouterTarget, UserConfig,
};
use crate::i18n::{resolve_lang, strings, Lang, LanguagePref};
use crate::platform::Logger;
use crate::state::{build_menu, derive_state, AppState, MenuModel};

pub const DEFAULT_POLL_INTERVAL: Duration = Duration::from_secs(15);

pub trait Backend: Send + Sync + 'static {
    fn get_status(
        &self,
        target: &RouterTarget,
        pinned_sha256: Option<&str>,
        refresh: bool,
    ) -> Result<StatusOutcome, ApiError>;

    fn pause(&self, target: &RouterTarget, pinned_sha256: Option<&str>) -> Result<(), ApiError>;

    fn resume(&self, target: &RouterTarget, pinned_sha256: Option<&str>) -> Result<(), ApiError>;

    fn set_route(
        &self,
        target: &RouterTarget,
        pinned_sha256: Option<&str>,
        route: &str,
    ) -> Result<(), ApiError>;
}

pub struct HttpBackend;

impl Backend for HttpBackend {
    fn get_status(
        &self,
        target: &RouterTarget,
        pinned_sha256: Option<&str>,
        refresh: bool,
    ) -> Result<StatusOutcome, ApiError> {
        RouterClient::new(target.clone(), pinned_sha256.map(str::to_string)).get_status(refresh)
    }

    fn pause(&self, target: &RouterTarget, pinned_sha256: Option<&str>) -> Result<(), ApiError> {
        RouterClient::new(target.clone(), pinned_sha256.map(str::to_string)).pause()
    }

    fn resume(&self, target: &RouterTarget, pinned_sha256: Option<&str>) -> Result<(), ApiError> {
        RouterClient::new(target.clone(), pinned_sha256.map(str::to_string)).resume()
    }

    fn set_route(
        &self,
        target: &RouterTarget,
        pinned_sha256: Option<&str>,
        route: &str,
    ) -> Result<(), ApiError> {
        RouterClient::new(target.clone(), pinned_sha256.map(str::to_string)).set_route(route)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerCommand {
    Poll {
        force_refresh: bool,
    },
    Pause {
        expected_authority: Option<String>,
    },
    Resume {
        expected_authority: Option<String>,
    },
    SetRoute {
        route: String,
        expected_authority: Option<String>,
    },
    SetRouterAddr(String),
    TrustCert {
        host: String,
        sha256: String,
    },
    SetLanguage(LanguagePref),
    Shutdown,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WorkerEvent {
    StateUpdated,
    MutationError(String),
}

#[derive(Debug, Clone)]
pub struct WorkerSnapshot {
    pub state: AppState,
    pub state_authority: Option<String>,
    pub menu: MenuModel,
    pub busy: bool,
    pub lang: Lang,
    pub lang_pref: LanguagePref,
    pub user_router_override: String,
    pub default_router_display: String,
    pub last_updated: Option<Instant>,
}

pub struct WorkerConfig {
    pub machine_config: Arc<dyn Fn() -> MachineConfig + Send + Sync>,
    pub user_config_path: PathBuf,
    pub os_lang: Lang,
    pub poll_interval: Duration,
    pub logger: Logger,
    pub gateway_fn: Arc<dyn Fn() -> Option<Ipv4Addr> + Send + Sync>,
    pub on_event: Arc<dyn Fn(WorkerEvent) + Send + Sync>,
}

pub struct WorkerHandle {
    tx: Sender<WorkerCommand>,
    snapshot: Arc<Mutex<WorkerSnapshot>>,
    busy: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

struct WorkerRuntime<B: Backend> {
    backend: Arc<B>,
    cfg: WorkerConfig,
    user: UserConfig,
    state: AppState,
    state_authority: Option<String>,
    snapshot: Arc<Mutex<WorkerSnapshot>>,
    busy: Arc<AtomicBool>,
    last_updated: Option<Instant>,
}

fn default_router_label(machine: &MachineConfig, gw: Option<Ipv4Addr>, lang: Lang) -> String {
    let fallback = resolve_effective(machine, &UserConfig::default(), gw);
    fallback
        .target
        .map(|t| t.authority())
        .unwrap_or_else(|| strings(lang).dialog_router_auto_none.to_string())
}

fn format_api_error(err: &ApiError, lang: Lang) -> String {
    let s = strings(lang);
    match err {
        ApiError::NotAllowed { ip, .. } => {
            if ip.is_empty() {
                s.status_not_allowed_prefix.to_string()
            } else {
                format!("{} ({ip})", s.status_not_allowed_prefix)
            }
        }
        ApiError::RouterStopped => s.status_router_stopped.to_string(),
        ApiError::Ipv4Required => s.status_ipv4_required.to_string(),
        ApiError::CertMismatch(_) => s.status_cert_changed.to_string(),
        ApiError::Transport(_) => s.status_offline.to_string(),
        ApiError::RateLimited => s.error_rate_limited.to_string(),
        ApiError::UnexpectedServer(_) => s.error_unexpected_server.to_string(),
        ApiError::HttpError { status, message } => {
            format!("{} (HTTP {status}): {message}", s.error_http_prefix)
        }
    }
}

impl<B: Backend> WorkerRuntime<B> {
    fn lang(&self) -> Lang {
        resolve_lang(self.user.language, self.cfg.os_lang)
    }

    fn publish_snapshot(&self, machine: &MachineConfig, gw: Option<Ipv4Addr>, busy: bool) {
        let lang = self.lang();
        let default_router_display = default_router_label(machine, gw, lang);
        let menu = build_menu(&self.state, busy, lang);

        let mut snap = self.snapshot.lock().unwrap_or_else(|e| e.into_inner());
        snap.state = self.state.clone();
        snap.state_authority = self.state_authority.clone();
        snap.menu = menu;
        snap.busy = busy;
        snap.lang = lang;
        snap.lang_pref = self.user.language;
        snap.user_router_override = self.user.router.clone().unwrap_or_default();
        snap.default_router_display = default_router_display;
        snap.last_updated = self.last_updated;
        drop(snap);

        (self.cfg.on_event)(WorkerEvent::StateUpdated);
    }

    fn persist_user_config(&self) {
        if let Err(err) = save_user_config_atomic(&self.cfg.user_config_path, &self.user) {
            self.cfg
                .logger
                .log("ERROR", &format!("failed to save user config: {err}"));
        }
    }

    fn maybe_persist_tofu(&mut self, authority: &str, pinned: bool, observed: Option<String>) {
        if pinned {
            return;
        }
        if let Some(fp) = observed {
            let lower = fp.to_ascii_lowercase();
            self.user.cert_host = Some(authority.to_string());
            self.user.cert_sha256 = Some(lower);
            self.persist_user_config();
            self.cfg
                .logger
                .log("INFO", &format!("pinned TLS certificate for {authority}"));
        }
    }

    fn poll(&mut self, force_refresh: bool, clear_busy: bool) {
        let machine = (self.cfg.machine_config)();
        let gw = (self.cfg.gateway_fn)();
        let eff = resolve_effective(&machine, &self.user, gw);

        let Some(target) = eff.target else {
            self.state = AppState::Offline {
                message: "No router address or default gateway found".into(),
            };
            self.state_authority = None;
            self.last_updated = Some(Instant::now());
            let busy = if clear_busy {
                self.busy.store(false, Ordering::Release);
                false
            } else {
                self.busy.load(Ordering::Acquire)
            };
            self.publish_snapshot(&machine, gw, busy);
            return;
        };

        let authority = target.authority();
        let has_pin = eff.pinned_sha256.is_some();
        let res = self
            .backend
            .get_status(&target, eff.pinned_sha256.as_deref(), force_refresh);

        let mapped = match res {
            Ok(outcome) => {
                self.maybe_persist_tofu(&authority, has_pin, outcome.observed_cert_sha256);
                Ok(outcome.status)
            }
            Err(ApiError::NotAllowed {
                ip,
                observed_cert_sha256,
            }) => {
                self.maybe_persist_tofu(&authority, has_pin, observed_cert_sha256);
                Err(ApiError::NotAllowed {
                    ip,
                    observed_cert_sha256: None,
                })
            }
            Err(err) => {
                self.cfg
                    .logger
                    .log("WARN", &format!("poll {authority} failed: {err}"));
                Err(err)
            }
        };

        self.state = derive_state(mapped, &authority);
        self.state_authority = Some(authority);
        self.last_updated = Some(Instant::now());
        let busy = if clear_busy {
            self.busy.store(false, Ordering::Release);
            false
        } else {
            self.busy.load(Ordering::Acquire)
        };
        self.publish_snapshot(&machine, gw, busy);
    }

    fn run_mutation<F>(&mut self, action_name: &str, expected_authority: Option<&str>, f: F)
    where
        F: FnOnce(&B, &RouterTarget, Option<&str>) -> Result<(), ApiError>,
    {
        let machine = (self.cfg.machine_config)();
        let gw = (self.cfg.gateway_fn)();
        let eff = resolve_effective(&machine, &self.user, gw);

        // Emit busy = true so UI immediately greys out controls and shows "Applying...".
        self.publish_snapshot(&machine, gw, true);

        let Some(target) = eff.target else {
            self.cfg.logger.log(
                "ERROR",
                &format!("{action_name} failed: no router address or default gateway found"),
            );
            self.busy.store(false, Ordering::Release);
            self.publish_snapshot(&machine, gw, false);
            (self.cfg.on_event)(WorkerEvent::MutationError(
                strings(self.lang()).error_no_router.to_string(),
            ));
            return;
        };

        let current_authority = target.authority();
        let authority_matches =
            expected_authority.is_some_and(|exp| exp.eq_ignore_ascii_case(&current_authority));
        if !authority_matches {
            self.cfg.logger.log(
                "WARN",
                &format!(
                    "{action_name} aborted: expected router {expected_authority:?}, current is {current_authority}"
                ),
            );
            (self.cfg.on_event)(WorkerEvent::MutationError(
                strings(self.lang()).error_router_changed.to_string(),
            ));
            self.poll(false, true);
            return;
        }

        let result = f(&self.backend, &target, eff.pinned_sha256.as_deref());
        if let Err(err) = result {
            self.cfg
                .logger
                .log("ERROR", &format!("{action_name} failed: {err}"));
            (self.cfg.on_event)(WorkerEvent::MutationError(format_api_error(
                &err,
                self.lang(),
            )));
        } else {
            self.cfg
                .logger
                .log("INFO", &format!("{action_name} succeeded"));
        }

        // Refresh state from router and clear busy flag before emitting final snapshot.
        self.poll(false, true);
    }

    fn handle_set_router_addr(&mut self, raw: String) {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            self.user.router = None;
            let machine = (self.cfg.machine_config)();
            let gw = (self.cfg.gateway_fn)();
            let new_auth = resolve_effective(&machine, &self.user, gw)
                .target
                .map(|t| t.authority());
            let pin_still_matches = match (self.user.cert_host.as_deref(), new_auth.as_deref()) {
                (Some(h), Some(a)) => h.eq_ignore_ascii_case(a),
                _ => false,
            };
            if !pin_still_matches {
                self.user.cert_host = None;
                self.user.cert_sha256 = None;
            }
            self.persist_user_config();
            self.poll(true, false);
            return;
        }

        match parse_router_addr(trimmed) {
            Ok(target) => {
                let new_auth = target.authority();
                let same_host = self
                    .user
                    .cert_host
                    .as_deref()
                    .is_some_and(|h| h.eq_ignore_ascii_case(&new_auth));
                if !same_host {
                    self.user.cert_host = None;
                    self.user.cert_sha256 = None;
                }
                self.user.router = Some(target.canonical_config_str());
                self.persist_user_config();
                self.poll(true, false);
            }
            Err(err) => {
                self.cfg.logger.log(
                    "WARN",
                    &format!("rejected router address {trimmed:?}: {err}"),
                );
                (self.cfg.on_event)(WorkerEvent::MutationError(
                    strings(self.lang()).dialog_router_invalid.to_string(),
                ));
            }
        }
    }

    fn handle_trust_cert(&mut self, host: String, sha256: String) {
        self.user.cert_host = Some(host.clone());
        self.user.cert_sha256 = Some(sha256.to_ascii_lowercase());
        self.persist_user_config();
        self.cfg
            .logger
            .log("INFO", &format!("trusted new TLS certificate for {host}"));
        self.poll(false, false);
    }

    fn handle_set_language(&mut self, pref: LanguagePref) {
        self.user.language = pref;
        self.persist_user_config();
        let machine = (self.cfg.machine_config)();
        let gw = (self.cfg.gateway_fn)();
        let busy = self.busy.load(Ordering::Acquire);
        self.publish_snapshot(&machine, gw, busy);
    }
}

impl WorkerHandle {
    pub fn spawn<B: Backend>(backend: Arc<B>, cfg: WorkerConfig) -> Self {
        let machine = (cfg.machine_config)();
        let user = load_user_config(&cfg.user_config_path);
        let gw = (cfg.gateway_fn)();
        let lang = resolve_lang(user.language, cfg.os_lang);

        let initial_state = AppState::Loading;
        let initial_menu = build_menu(&initial_state, false, lang);
        let initial_snapshot = WorkerSnapshot {
            state: initial_state.clone(),
            state_authority: None,
            menu: initial_menu,
            busy: false,
            lang,
            lang_pref: user.language,
            user_router_override: user.router.clone().unwrap_or_default(),
            default_router_display: default_router_label(&machine, gw, lang),
            last_updated: None,
        };

        let snapshot = Arc::new(Mutex::new(initial_snapshot));
        let busy = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel::<WorkerCommand>();

        let mut rt = WorkerRuntime {
            backend,
            cfg,
            user,
            state: initial_state,
            state_authority: None,
            snapshot: Arc::clone(&snapshot),
            busy: Arc::clone(&busy),
            last_updated: None,
        };

        let join = thread::spawn(move || {
            rt.poll(false, false);

            let mut pending: Option<WorkerCommand> = None;
            loop {
                let cmd = match pending.take() {
                    Some(cmd) => Ok(cmd),
                    None => rx.recv_timeout(rt.cfg.poll_interval),
                };
                match cmd {
                    Ok(WorkerCommand::Poll { mut force_refresh }) => {
                        while let Ok(next) = rx.try_recv() {
                            match next {
                                WorkerCommand::Poll { force_refresh: fr } => {
                                    force_refresh |= fr;
                                }
                                other => {
                                    pending = Some(other);
                                    break;
                                }
                            }
                        }
                        rt.poll(force_refresh, false);
                    }
                    Ok(WorkerCommand::Pause { expected_authority }) => {
                        rt.run_mutation(
                            "pause",
                            expected_authority.as_deref(),
                            |b, target, pin| b.pause(target, pin),
                        );
                    }
                    Ok(WorkerCommand::Resume { expected_authority }) => {
                        rt.run_mutation(
                            "resume",
                            expected_authority.as_deref(),
                            |b, target, pin| b.resume(target, pin),
                        );
                    }
                    Ok(WorkerCommand::SetRoute {
                        route,
                        expected_authority,
                    }) => {
                        let action = format!("set_route({route})");
                        rt.run_mutation(
                            &action,
                            expected_authority.as_deref(),
                            |b, target, pin| b.set_route(target, pin, &route),
                        );
                    }
                    Ok(WorkerCommand::SetRouterAddr(addr)) => {
                        rt.handle_set_router_addr(addr);
                    }
                    Ok(WorkerCommand::TrustCert { host, sha256 }) => {
                        rt.handle_trust_cert(host, sha256);
                    }
                    Ok(WorkerCommand::SetLanguage(pref)) => {
                        rt.handle_set_language(pref);
                    }
                    Ok(WorkerCommand::Shutdown) | Err(RecvTimeoutError::Disconnected) => break,
                    Err(RecvTimeoutError::Timeout) => {
                        rt.poll(false, false);
                    }
                }
            }
        });

        Self {
            tx,
            snapshot,
            busy,
            join: Some(join),
        }
    }

    pub fn send(&self, cmd: WorkerCommand) -> bool {
        let is_mutation = matches!(
            cmd,
            WorkerCommand::Pause { .. }
                | WorkerCommand::Resume { .. }
                | WorkerCommand::SetRoute { .. }
        );
        if is_mutation
            && self
                .busy
                .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        if self.tx.send(cmd).is_err() {
            if is_mutation {
                self.busy.store(false, Ordering::Release);
            }
            return false;
        }
        true
    }

    pub fn snapshot(&self) -> WorkerSnapshot {
        self.snapshot
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    pub fn shutdown(mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

impl Drop for WorkerHandle {
    fn drop(&mut self) {
        let _ = self.tx.send(WorkerCommand::Shutdown);
        if let Some(join) = self.join.take() {
            let _ = join.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::VecDeque;
    use std::sync::mpsc;
    use std::sync::{Barrier, Mutex};
    use tempfile::tempdir;

    use crate::api::{RouteInfo, SelfStatus};
    use crate::config::{
        load_machine_config, load_user_config, save_user_config_atomic, MachineConfig, UserConfig,
    };
    use crate::tofu::CertMismatch;

    fn sample_status(paused: bool, route: &str) -> SelfStatus {
        SelfStatus {
            service: "vpn-director".into(),
            ip: "192.168.50.10".into(),
            active: !paused,
            paused,
            stopped: false,
            route: route.into(),
            effective_route: route.into(),
            failover: false,
            routes: vec![
                RouteInfo {
                    id: "xray".into(),
                    route_type: "xray".into(),
                    connected: true,
                    description: String::new(),
                },
                RouteInfo {
                    id: "wgc1".into(),
                    route_type: "wireguard".into(),
                    connected: true,
                    description: "Germany".into(),
                },
            ],
            tunnels_degraded: false,
        }
    }

    #[derive(Debug, Clone)]
    struct RecordedCall {
        kind: String,
        authority: String,
        pinned: Option<String>,
    }

    struct MockBackend {
        status_results: Mutex<VecDeque<Result<StatusOutcome, ApiError>>>,
        mutation_results: Mutex<VecDeque<Result<(), ApiError>>>,
        calls: Mutex<Vec<RecordedCall>>,
        status_enter_barrier: Mutex<Option<Arc<Barrier>>>,
        status_release_barrier: Mutex<Option<Arc<Barrier>>>,
        mutation_enter_barrier: Mutex<Option<Arc<Barrier>>>,
        mutation_release_barrier: Mutex<Option<Arc<Barrier>>>,
    }

    impl MockBackend {
        fn new(status_results: Vec<Result<StatusOutcome, ApiError>>) -> Self {
            Self {
                status_results: Mutex::new(status_results.into()),
                mutation_results: Mutex::new(VecDeque::new()),
                calls: Mutex::new(Vec::new()),
                status_enter_barrier: Mutex::new(None),
                status_release_barrier: Mutex::new(None),
                mutation_enter_barrier: Mutex::new(None),
                mutation_release_barrier: Mutex::new(None),
            }
        }

        fn push_status(&self, res: Result<StatusOutcome, ApiError>) {
            self.status_results.lock().unwrap().push_back(res);
        }

        fn push_mutation(&self, res: Result<(), ApiError>) {
            self.mutation_results.lock().unwrap().push_back(res);
        }

        fn set_status_barriers(&self, enter: Arc<Barrier>, release: Arc<Barrier>) {
            *self.status_enter_barrier.lock().unwrap() = Some(enter);
            *self.status_release_barrier.lock().unwrap() = Some(release);
        }

        fn set_mutation_barriers(&self, enter: Arc<Barrier>, release: Arc<Barrier>) {
            *self.mutation_enter_barrier.lock().unwrap() = Some(enter);
            *self.mutation_release_barrier.lock().unwrap() = Some(release);
        }

        fn calls(&self) -> Vec<RecordedCall> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Backend for MockBackend {
        fn get_status(
            &self,
            target: &RouterTarget,
            pinned_sha256: Option<&str>,
            refresh: bool,
        ) -> Result<StatusOutcome, ApiError> {
            self.calls.lock().unwrap().push(RecordedCall {
                kind: format!("get_status({refresh})"),
                authority: target.authority(),
                pinned: pinned_sha256.map(str::to_string),
            });
            if let Some(b) = self.status_enter_barrier.lock().unwrap().take() {
                b.wait();
            }
            if let Some(b) = self.status_release_barrier.lock().unwrap().take() {
                b.wait();
            }
            self.status_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or_else(|| Err(ApiError::Transport("no mock status queued".into())))
        }

        fn pause(
            &self,
            target: &RouterTarget,
            pinned_sha256: Option<&str>,
        ) -> Result<(), ApiError> {
            self.calls.lock().unwrap().push(RecordedCall {
                kind: "pause".into(),
                authority: target.authority(),
                pinned: pinned_sha256.map(str::to_string),
            });
            if let Some(b) = self.mutation_enter_barrier.lock().unwrap().take() {
                b.wait();
            }
            if let Some(b) = self.mutation_release_barrier.lock().unwrap().take() {
                b.wait();
            }
            self.mutation_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }

        fn resume(
            &self,
            target: &RouterTarget,
            pinned_sha256: Option<&str>,
        ) -> Result<(), ApiError> {
            self.calls.lock().unwrap().push(RecordedCall {
                kind: "resume".into(),
                authority: target.authority(),
                pinned: pinned_sha256.map(str::to_string),
            });
            self.mutation_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }

        fn set_route(
            &self,
            target: &RouterTarget,
            pinned_sha256: Option<&str>,
            route: &str,
        ) -> Result<(), ApiError> {
            self.calls.lock().unwrap().push(RecordedCall {
                kind: format!("set_route({route})"),
                authority: target.authority(),
                pinned: pinned_sha256.map(str::to_string),
            });
            self.mutation_results
                .lock()
                .unwrap()
                .pop_front()
                .unwrap_or(Ok(()))
        }
    }

    fn wait_event(rx: &mpsc::Receiver<WorkerEvent>) -> WorkerEvent {
        rx.recv_timeout(Duration::from_secs(3))
            .expect("timed out waiting for WorkerEvent")
    }

    #[test]
    fn worker_persists_tofu_pin_on_first_valid_status_and_not_allowed() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let fp_a = "aa".repeat(32);

        // Case 1: UnexpectedServer MUST NOT persist a pin.
        let (tx1, rx1) = mpsc::channel();
        let backend1 = Arc::new(MockBackend::new(vec![Err(ApiError::UnexpectedServer(
            "not vpn-director".into(),
        ))]));
        let mp1 = machine_path.clone();
        let handle1 = WorkerHandle::spawn(
            backend1,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&mp1)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path.clone()),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx1.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx1), WorkerEvent::StateUpdated);
        assert_eq!(load_user_config(&user_path).cert_sha256, None);
        handle1.shutdown();

        // Case 2: 403 NotAllowed with observed_cert_sha256 MUST persist TOFU pin.
        let (tx2, rx2) = mpsc::channel();
        let backend2 = Arc::new(MockBackend::new(vec![Err(ApiError::NotAllowed {
            ip: "192.168.50.10".into(),
            observed_cert_sha256: Some(fp_a.clone()),
        })]));
        let mp2 = machine_path.clone();
        let handle2 = WorkerHandle::spawn(
            backend2,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&mp2)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path.clone()),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx2.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx2), WorkerEvent::StateUpdated);
        let saved = load_user_config(&user_path);
        assert_eq!(saved.cert_host.as_deref(), Some("192.168.50.1:8444"));
        assert_eq!(saved.cert_sha256.as_deref(), Some(fp_a.as_str()));
        handle2.shutdown();

        // Case 3: 200 OK with fresh user config also persists TOFU pin.
        let user_path3 = dir.path().join("user3.json");
        let (tx3, rx3) = mpsc::channel();
        let backend3 = Arc::new(MockBackend::new(vec![Ok(StatusOutcome {
            status: sample_status(false, "xray"),
            observed_cert_sha256: Some(fp_a.clone()),
        })]));
        let handle3 = WorkerHandle::spawn(
            backend3,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path3.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx3.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx3), WorkerEvent::StateUpdated);
        let saved3 = load_user_config(&user_path3);
        assert_eq!(saved3.cert_host.as_deref(), Some("192.168.50.1:8444"));
        assert_eq!(saved3.cert_sha256.as_deref(), Some(fp_a.as_str()));
        handle3.shutdown();
    }

    #[test]
    fn worker_trust_new_cert_updates_pin_and_refreshes() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let fp_old = "aa".repeat(32);
        let fp_new = "bb".repeat(32);
        save_user_config_atomic(
            &user_path,
            &UserConfig {
                router: None,
                cert_host: Some("192.168.50.1:8444".into()),
                cert_sha256: Some(fp_old.clone()),
                language: LanguagePref::Auto,
            },
        )
        .unwrap();

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Err(ApiError::CertMismatch(CertMismatch {
                expected: fp_old,
                actual: fp_new.clone(),
            })),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: Some(fp_new.clone()),
            }),
        ]));

        let handle = WorkerHandle::spawn(
            backend.clone(),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert!(matches!(
            handle.snapshot().state,
            AppState::CertMismatch { .. }
        ));

        assert!(handle.send(WorkerCommand::TrustCert {
            host: "192.168.50.1:8444".into(),
            sha256: fp_new.clone(),
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert!(matches!(handle.snapshot().state, AppState::Active(_)));

        let saved = load_user_config(&user_path);
        assert_eq!(saved.cert_sha256.as_deref(), Some(fp_new.as_str()));
        let calls = backend.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[1].pinned.as_deref(), Some(fp_new.as_str()));
        handle.shutdown();
    }

    #[test]
    fn worker_set_router_address_updates_config_clears_old_pin_and_refreshes() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let machine_json = serde_json::to_vec(&MachineConfig {
            router: Some("192.168.1.1:8444".into()),
            cert_sha256: None,
        })
        .unwrap();
        std::fs::write(&machine_path, machine_json).unwrap();

        let fp_old = "aa".repeat(32);
        save_user_config_atomic(
            &user_path,
            &UserConfig {
                router: Some("10.0.0.1:8444".into()),
                cert_host: Some("10.0.0.1:8444".into()),
                cert_sha256: Some(fp_old),
                language: LanguagePref::Auto,
            },
        )
        .unwrap();

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "wgc1"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
        ]));

        let handle = WorkerHandle::spawn(
            backend.clone(),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);

        // Set a brand new router override -> old pin cleared, polls new host with no pin.
        assert!(handle.send(WorkerCommand::SetRouterAddr("10.0.0.2:9444".into())));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let saved = load_user_config(&user_path);
        assert_eq!(saved.router.as_deref(), Some("10.0.0.2:9444"));
        assert_eq!(saved.cert_sha256, None);

        // Clear user override -> falls back to machine default 192.168.1.1:8444.
        assert!(handle.send(WorkerCommand::SetRouterAddr("".into())));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let saved2 = load_user_config(&user_path);
        assert_eq!(saved2.router, None);

        let calls = backend.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[0].authority, "10.0.0.1:8444");
        assert_eq!(calls[1].authority, "10.0.0.2:9444");
        assert_eq!(calls[1].pinned, None);
        assert_eq!(calls[2].authority, "192.168.1.1:8444");
        handle.shutdown();
    }

    #[test]
    fn worker_mutation_sets_busy_then_refreshes_status() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![Ok(StatusOutcome {
            status: sample_status(false, "xray"),
            observed_cert_sha256: None,
        })]));
        let enter = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        backend.set_mutation_barriers(enter.clone(), release.clone());
        backend.push_mutation(Ok(()));
        backend.push_status(Ok(StatusOutcome {
            status: sample_status(true, "xray"),
            observed_cert_sha256: None,
        }));

        let handle = WorkerHandle::spawn(
            backend.clone(),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path,
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        // Initial poll complete.
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let init_snap = handle.snapshot();
        assert!(!init_snap.busy);
        assert_eq!(
            init_snap.state_authority.as_deref(),
            Some("192.168.50.1:8444")
        );

        // Trigger Pause; wait until backend.pause() is in flight.
        assert!(handle.send(WorkerCommand::Pause {
            expected_authority: init_snap.state_authority.clone(),
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        enter.wait();

        // While busy: snapshot shows busy=true, concurrent mutation is rejected.
        let mid = handle.snapshot();
        assert!(mid.busy);
        assert!(!mid.menu.toggle_enabled);
        assert!(!handle.send(WorkerCommand::SetRoute {
            route: "wgc1".into(),
            expected_authority: mid.state_authority.clone(),
        }));

        // Release backend.pause() -> refreshes status -> busy=false, state=Paused.
        release.wait();
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let after = handle.snapshot();
        assert!(!after.busy);
        assert!(matches!(after.state, AppState::Paused(_)));

        let calls = backend.calls();
        assert_eq!(calls.iter().filter(|c| c.kind == "pause").count(), 1);
        assert_eq!(
            calls
                .iter()
                .filter(|c| c.kind.starts_with("set_route"))
                .count(),
            0
        );
        handle.shutdown();
    }

    #[test]
    fn worker_set_language_persists_preference() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![Ok(StatusOutcome {
            status: sample_status(false, "xray"),
            observed_cert_sha256: None,
        })]));

        let handle = WorkerHandle::spawn(
            backend,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert_eq!(handle.snapshot().lang, Lang::En);
        assert_eq!(
            handle.snapshot().menu.toggle_label.as_deref(),
            Some("Disable VPN")
        );

        assert!(handle.send(WorkerCommand::SetLanguage(LanguagePref::Ru)));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);

        let snap = handle.snapshot();
        assert_eq!(snap.lang, Lang::Ru);
        assert_eq!(snap.lang_pref, LanguagePref::Ru);
        assert_eq!(snap.menu.toggle_label.as_deref(), Some("Выключить VPN"));
        assert_eq!(load_user_config(&user_path).language, LanguagePref::Ru);
        handle.shutdown();
    }

    #[test]
    fn worker_empty_router_dialog_preserves_pin_and_canonicalizes_saved_addr() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let fp_gw = "cc".repeat(32);
        save_user_config_atomic(
            &user_path,
            &UserConfig {
                router: None,
                cert_host: Some("192.168.50.1:8444".into()),
                cert_sha256: Some(fp_gw.clone()),
                language: LanguagePref::Auto,
            },
        )
        .unwrap();

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
        ]));

        let handle = WorkerHandle::spawn(
            backend,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);

        // Clicking OK on an already-blank router dialog must NOT wipe the matching TOFU pin.
        assert!(handle.send(WorkerCommand::SetRouterAddr("".into())));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let saved = load_user_config(&user_path);
        assert_eq!(saved.cert_host.as_deref(), Some("192.168.50.1:8444"));
        assert_eq!(saved.cert_sha256.as_deref(), Some(fp_gw.as_str()));

        // HTTPS input is persisted in canonical authority form (host:port).
        assert!(handle.send(WorkerCommand::SetRouterAddr(
            "HTTPS://10.0.0.2:8444/".into()
        )));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert_eq!(
            load_user_config(&user_path).router.as_deref(),
            Some("10.0.0.2:8444")
        );

        // HTTP input keeps its explicit http:// scheme.
        assert!(handle.send(WorkerCommand::SetRouterAddr(
            "HTTP://127.0.0.1:8444/".into()
        )));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert_eq!(
            load_user_config(&user_path).router.as_deref(),
            Some("http://127.0.0.1:8444")
        );

        handle.shutdown();
    }

    #[test]
    fn worker_coalesces_queued_polls_and_preserves_following_command() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(true, "xray"),
                observed_cert_sha256: None,
            }),
        ]));
        backend.push_mutation(Ok(()));

        let enter = Arc::new(Barrier::new(2));
        let release = Arc::new(Barrier::new(2));
        backend.set_status_barriers(enter.clone(), release.clone());

        let handle = WorkerHandle::spawn(
            backend.clone(),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path,
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        // Hold initial poll in flight so all queued commands sit in the channel together.
        enter.wait();
        assert!(handle.send(WorkerCommand::Poll {
            force_refresh: false,
        }));
        assert!(handle.send(WorkerCommand::Poll {
            force_refresh: true,
        }));
        assert!(handle.send(WorkerCommand::Poll {
            force_refresh: false,
        }));
        assert!(handle.send(WorkerCommand::Pause {
            expected_authority: Some("192.168.50.1:8444".into()),
        }));
        release.wait();

        // 1) initial poll, 2) single coalesced poll, 3) mutation busy, 4) post-mutation poll.
        for _ in 0..4 {
            assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        }
        assert!(matches!(handle.snapshot().state, AppState::Paused(_)));

        let kinds: Vec<String> = backend.calls().into_iter().map(|c| c.kind).collect();
        assert_eq!(
            kinds,
            vec![
                "get_status(false)",
                "get_status(true)",
                "pause",
                "get_status(false)",
            ]
        );
        handle.shutdown();
    }

    #[test]
    fn worker_poll_preserves_busy_flag_in_snapshot() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        // Normal poll branch.
        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
        ]));
        let mp1 = machine_path.clone();
        let handle = WorkerHandle::spawn(
            backend,
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&mp1)),
                user_config_path: user_path.clone(),
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path.clone()),
                gateway_fn: Arc::new(|| Some(Ipv4Addr::new(192, 168, 50, 1))),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        assert!(!handle.snapshot().busy);

        handle.busy.store(true, Ordering::Release);
        assert!(handle.send(WorkerCommand::Poll {
            force_refresh: false,
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let snap = handle.snapshot();
        assert!(snap.busy);
        assert!(!snap.menu.toggle_enabled);
        handle.shutdown();

        // No-target poll branch.
        let (tx2, rx2) = mpsc::channel();
        let handle2 = WorkerHandle::spawn(
            Arc::new(MockBackend::new(vec![])),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path,
                os_lang: Lang::En,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| None),
                on_event: Arc::new(move |ev| {
                    let _ = tx2.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx2), WorkerEvent::StateUpdated);
        assert!(!handle2.snapshot().busy);

        handle2.busy.store(true, Ordering::Release);
        assert!(handle2.send(WorkerCommand::Poll {
            force_refresh: false,
        }));
        assert_eq!(wait_event(&rx2), WorkerEvent::StateUpdated);
        assert!(handle2.snapshot().busy);
        handle2.shutdown();
    }

    #[test]
    fn format_api_error_localizes_all_variants_in_both_languages() {
        let cert_mismatch = CertMismatch {
            expected: "aa".repeat(32),
            actual: "bb".repeat(32),
        };
        let cases: Vec<(ApiError, String, String)> = vec![
            (
                ApiError::NotAllowed {
                    ip: "192.168.50.10".into(),
                    observed_cert_sha256: None,
                },
                "Управление не разрешено (192.168.50.10)".into(),
                "Not allowed on router (192.168.50.10)".into(),
            ),
            (
                ApiError::RouterStopped,
                strings(Lang::Ru).status_router_stopped.into(),
                strings(Lang::En).status_router_stopped.into(),
            ),
            (
                ApiError::Ipv4Required,
                strings(Lang::Ru).status_ipv4_required.into(),
                strings(Lang::En).status_ipv4_required.into(),
            ),
            (
                ApiError::CertMismatch(cert_mismatch),
                strings(Lang::Ru).status_cert_changed.into(),
                strings(Lang::En).status_cert_changed.into(),
            ),
            (
                ApiError::Transport("connection refused".into()),
                strings(Lang::Ru).status_offline.into(),
                strings(Lang::En).status_offline.into(),
            ),
            (
                ApiError::RateLimited,
                "Слишком много запросов, повторите чуть позже".into(),
                "Too many requests, try again shortly".into(),
            ),
            (
                ApiError::UnexpectedServer("not vpn-director".into()),
                "По этому адресу отвечает не VPN Director".into(),
                "The router address does not answer as VPN Director".into(),
            ),
            (
                ApiError::HttpError {
                    status: 500,
                    message: "apply failed".into(),
                },
                "Роутер вернул ошибку (HTTP 500): apply failed".into(),
                "The router returned an error (HTTP 500): apply failed".into(),
            ),
        ];

        for (err, want_ru, want_en) in cases {
            assert_eq!(format_api_error(&err, Lang::Ru), want_ru);
            assert_eq!(format_api_error(&err, Lang::En), want_en);
        }

        // Verify worker emits localized MutationError for missing router and invalid address.
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");
        let (tx, rx) = mpsc::channel();
        let handle = WorkerHandle::spawn(
            Arc::new(MockBackend::new(vec![])),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path,
                os_lang: Lang::Ru,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(|| None),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);

        assert!(handle.send(WorkerCommand::Pause {
            expected_authority: None,
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // busy=true
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // busy=false
        assert_eq!(
            wait_event(&rx),
            WorkerEvent::MutationError(strings(Lang::Ru).error_no_router.into())
        );

        assert!(handle.send(WorkerCommand::SetRouterAddr("ftp://bad".into())));
        assert_eq!(
            wait_event(&rx),
            WorkerEvent::MutationError(strings(Lang::Ru).dialog_router_invalid.into())
        );
        handle.shutdown();
    }

    #[test]
    fn worker_rejects_mutation_when_router_authority_changed() {
        let dir = tempdir().unwrap();
        let machine_path = dir.path().join("machine.json");
        let user_path = dir.path().join("user.json");
        let log_path = dir.path().join("tray.log");

        let gateway = Arc::new(Mutex::new(Some(Ipv4Addr::new(192, 168, 50, 1))));
        let gw_reader = Arc::clone(&gateway);

        let (tx, rx) = mpsc::channel();
        let backend = Arc::new(MockBackend::new(vec![
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "xray"),
                observed_cert_sha256: None,
            }),
            Ok(StatusOutcome {
                status: sample_status(false, "wgc1"),
                observed_cert_sha256: None,
            }),
        ]));
        backend.push_mutation(Ok(()));

        let handle = WorkerHandle::spawn(
            backend.clone(),
            WorkerConfig {
                machine_config: Arc::new(move || load_machine_config(&machine_path)),
                user_config_path: user_path,
                os_lang: Lang::Ru,
                poll_interval: Duration::from_secs(60),
                logger: Logger::new(log_path),
                gateway_fn: Arc::new(move || *gw_reader.lock().unwrap()),
                on_event: Arc::new(move |ev| {
                    let _ = tx.send(ev);
                }),
            },
        );

        // Initial poll records 192.168.50.1:8444 in snapshot.state_authority.
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated);
        let initial_snap = handle.snapshot();
        assert_eq!(
            initial_snap.state_authority.as_deref(),
            Some("192.168.50.1:8444")
        );

        // Network changes to another router before the user clicks Pause on the stale menu.
        *gateway.lock().unwrap() = Some(Ipv4Addr::new(192, 168, 1, 1));
        assert!(handle.send(WorkerCommand::Pause {
            expected_authority: initial_snap.state_authority.clone(),
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // busy=true
        assert_eq!(
            wait_event(&rx),
            WorkerEvent::MutationError(strings(Lang::Ru).error_router_changed.into())
        );
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // post-abort poll clears busy

        let after_abort = handle.snapshot();
        assert!(!after_abort.busy);
        assert_eq!(
            after_abort.state_authority.as_deref(),
            Some("192.168.1.1:8444")
        );

        // Expected None also counts as mismatch and sends no request.
        assert!(handle.send(WorkerCommand::Resume {
            expected_authority: None,
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // busy=true
        assert_eq!(
            wait_event(&rx),
            WorkerEvent::MutationError(strings(Lang::Ru).error_router_changed.into())
        );
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // poll clears busy
        assert!(!handle.snapshot().busy);

        // Matching authority sends the mutation to the current router.
        assert!(handle.send(WorkerCommand::SetRoute {
            route: "wgc1".into(),
            expected_authority: handle.snapshot().state_authority,
        }));
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // busy=true
        assert_eq!(wait_event(&rx), WorkerEvent::StateUpdated); // post-mutation poll
        assert!(!handle.snapshot().busy);

        let calls: Vec<(String, String)> = backend
            .calls()
            .into_iter()
            .map(|c| (c.kind, c.authority))
            .collect();
        assert_eq!(
            calls,
            vec![
                ("get_status(false)".into(), "192.168.50.1:8444".into()),
                ("get_status(false)".into(), "192.168.1.1:8444".into()),
                ("get_status(false)".into(), "192.168.1.1:8444".into()),
                ("set_route(wgc1)".into(), "192.168.1.1:8444".into()),
                ("get_status(false)".into(), "192.168.1.1:8444".into()),
            ]
        );
        handle.shutdown();
    }
}
