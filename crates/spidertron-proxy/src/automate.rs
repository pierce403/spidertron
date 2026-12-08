use crate::events::NodeEvent;
use crate::pools::{global_pool_manager, PoolBlockReason, PoolOutcomeAction};
use crate::replay::{send_raw_request, ReplayRequestParams};
use regex::Regex;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::fuzzer::{estimate_total_cases, AttackMode, FuzzCaseIter};
use spidertron_core::http::parse_raw_request;
use spidertron_core::payloads::{
    estimate_specs_cardinality, extract_fuzz_columns, synthesize_spec_case_at,
    validate_payload_specs, FuzzExtractColumn, PayloadSetSpec, PayloadSource,
};
use spidertron_core::sessions::detect_fuzz_protected_fields;
use spidertron_store::{FuzzJobRecord, FuzzResultRecord, ProjectStore};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use tokio::sync::{broadcast, watch};
use tokio::task::JoinSet;

const META_FUZZ_CHECKPOINT_PREFIX: &str = "fuzz_checkpoint:";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StartFuzzRequest {
    pub project_id: String,
    pub name: String,
    pub target_host: String,
    pub target_port: u16,
    pub use_tls: bool,
    pub attack_mode: AttackMode,
    pub template_raw: Vec<u8>,
    pub payload_sets: Vec<Vec<String>>,
    pub grep_pattern: String,
    pub concurrency: u32,
    pub delay_ms: u64,
    pub auto_content_length: bool,
    pub attribution: ActorAttribution,
    #[serde(default)]
    pub session_id: Option<String>,
    /// Optional explicit resource pool ID to govern concurrency, pacing, and request budget.
    #[serde(default)]
    pub pool_id: Option<String>,
    /// Enforce explicit project include scope before every request dispatch.
    #[serde(default)]
    pub require_in_scope: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzCheckpoint {
    pub job_id: String,
    pub project_id: String,
    pub next_iteration: u64,
    pub completed_requests: u64,
    pub pool_id: Option<String>,
    pub session_id: Option<String>,
    pub require_in_scope: bool,
    pub pause_reason: Option<String>,
    #[serde(default)]
    pub payload_specs: Vec<PayloadSetSpec>,
    #[serde(default)]
    pub extract_columns: Vec<FuzzExtractColumn>,
    pub updated_at_ms: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FuzzResultAnalysisRow {
    pub iteration: i64,
    pub exchange_id: Option<String>,
    pub status_code: Option<u16>,
    pub resp_len: i64,
    pub delta_len_from_baseline: i64,
    pub payload_reflected: bool,
    pub extracted: HashMap<String, Option<String>>,
}

struct JobControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
    cancel_tx: watch::Sender<bool>,
    pool_id: RwLock<Option<String>>,
}

enum IterTaskOutcome {
    Done {
        iteration: u64,
        pause_trigger: Option<String>,
        next_recursive_value: Option<Vec<u8>>,
        extracted: HashMap<String, Option<String>>,
        payload_reflected: bool,
    },
    Blocked {
        iteration: u64,
        reason: PoolBlockReason,
    },
    Cancelled {
        iteration: u64,
    },
}

pub fn load_fuzz_checkpoint(store: &dyn ProjectStore, job_id: &str) -> Option<FuzzCheckpoint> {
    let key = format!("{META_FUZZ_CHECKPOINT_PREFIX}{job_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str::<FuzzCheckpoint>(&s).ok())
}

pub fn save_fuzz_checkpoint(store: &dyn ProjectStore, cp: &FuzzCheckpoint) {
    let key = format!("{META_FUZZ_CHECKPOINT_PREFIX}{}", cp.job_id);
    if let Ok(json) = serde_json::to_string(cp) {
        let _ = store.set_meta(&key, &json);
    }
}

/// Build baseline-delta + reflection + custom-extractor analysis rows for a fuzz job (PAR-09).
pub fn build_fuzz_analysis(
    store: &dyn ProjectStore,
    project_id: &str,
    job_id: &str,
) -> Result<Vec<FuzzResultAnalysisRow>, String> {
    let results = store
        .list_fuzz_results(project_id, job_id)
        .map_err(|e| e.to_string())?;
    let meta_map: HashMap<u64, (HashMap<String, Option<String>>, bool)> = store
        .get_meta(&format!("fuzz_analysis:{job_id}"))
        .ok()
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();
    let baseline_len = results.first().map(|r| r.resp_len).unwrap_or(0);
    Ok(results
        .into_iter()
        .map(|r| {
            let (extracted, reflected) = meta_map
                .get(&(r.iteration.max(0) as u64))
                .cloned()
                .unwrap_or_default();
            FuzzResultAnalysisRow {
                iteration: r.iteration,
                exchange_id: r.exchange_id,
                status_code: r.status_code,
                resp_len: r.resp_len,
                delta_len_from_baseline: r.resp_len - baseline_len,
                payload_reflected: reflected,
                extracted,
            }
        })
        .collect())
}

/// Inspect HTTP method in raw template to enforce PAR-10 restart/resume idempotency policy.
pub fn is_idempotent_template(raw: &[u8]) -> (bool, String) {
    let method = parse_raw_request(raw)
        .map(|r| r.method)
        .unwrap_or_else(|_| {
            let line = String::from_utf8_lossy(raw);
            line.split_whitespace().next().unwrap_or("UNKNOWN").to_string()
        });
    let upper = method.to_ascii_uppercase();
    let idempotent = matches!(upper.as_str(), "GET" | "HEAD" | "OPTIONS" | "TRACE");
    (idempotent, upper)
}

pub struct AutomateRunner {
    controls: Mutex<HashMap<String, Arc<JobControl>>>,
}

impl AutomateRunner {
    pub fn new() -> Self {
        Self {
            controls: Mutex::new(HashMap::new()),
        }
    }

    pub fn pause(&self, job_id: &str) -> Result<(), String> {
        let guard = self.controls.lock().unwrap();
        let ctrl = guard
            .get(job_id)
            .ok_or_else(|| format!("active fuzz job {job_id} not found"))?;
        ctrl.paused.store(true, Ordering::SeqCst);
        Ok(())
    }

    pub fn resume(&self, job_id: &str) -> Result<(), String> {
        let guard = self.controls.lock().unwrap();
        let ctrl = guard
            .get(job_id)
            .ok_or_else(|| format!("active fuzz job {job_id} not found"))?;
        ctrl.paused.store(false, Ordering::SeqCst);
        Ok(())
    }

    pub fn cancel(&self, job_id: &str) -> Result<(), String> {
        let guard = self.controls.lock().unwrap();
        let ctrl = guard
            .get(job_id)
            .ok_or_else(|| format!("active fuzz job {job_id} not found"))?;
        ctrl.cancelled.store(true, Ordering::SeqCst);
        let _ = ctrl.cancel_tx.send(true);
        Ok(())
    }

    /// Move a running or paused fuzz job to a different resource pool without losing progress.
    pub fn reassign_pool(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        job_id: &str,
        new_pool_id: Option<String>,
    ) -> Result<FuzzCheckpoint, String> {
        let cleaned = new_pool_id.and_then(|s| {
            let t = s.trim().to_string();
            if t.is_empty() {
                None
            } else {
                Some(t)
            }
        });

        if let Some(ctrl) = self.controls.lock().unwrap().get(job_id).cloned() {
            *ctrl.pool_id.write().unwrap() = cleaned.clone();
        }

        let job = store
            .get_fuzz_job(project_id, job_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("fuzz job {job_id} not found"))?;

        let mut cp = load_fuzz_checkpoint(store, job_id).unwrap_or(FuzzCheckpoint {
            job_id: job.id.clone(),
            project_id: job.project_id.clone(),
            next_iteration: job.completed_requests.max(0) as u64,
            completed_requests: job.completed_requests.max(0) as u64,
            pool_id: None,
            session_id: None,
            require_in_scope: false,
            pause_reason: None,
            payload_specs: Vec::new(),
            extract_columns: Vec::new(),
            updated_at_ms: now_ms(),
        });
        cp.pool_id = cleaned;
        cp.updated_at_ms = now_ms();
        save_fuzz_checkpoint(store, &cp);
        Ok(cp)
    }

    /// On daemon startup, transition any stale `"running"` fuzz jobs from a previous process
    /// into `"interrupted"` so incomplete work is never falsely reported as completed and
    /// never silently re-dispatched without explicit operator policy.
    pub fn recover_interrupted_jobs(store: &dyn ProjectStore) -> usize {
        let mut recovered = 0usize;
        let Ok(projects) = store.list_projects() else {
            return 0;
        };
        for project in projects {
            let Ok(jobs) = store.list_fuzz_jobs(&project.id) else {
                continue;
            };
            for job in jobs {
                if job.status == "running" {
                    let _ = store.update_fuzz_job_progress(
                        &project.id,
                        &job.id,
                        "interrupted",
                        job.completed_requests,
                        None,
                    );
                    let mut cp = load_fuzz_checkpoint(store, &job.id).unwrap_or(FuzzCheckpoint {
                        job_id: job.id.clone(),
                        project_id: project.id.clone(),
                        next_iteration: job.completed_requests.max(0) as u64,
                        completed_requests: job.completed_requests.max(0) as u64,
                        pool_id: None,
                        session_id: None,
                        require_in_scope: false,
                        pause_reason: None,
                        payload_specs: Vec::new(),
                        extract_columns: Vec::new(),
                        updated_at_ms: now_ms(),
                    });
                    cp.pause_reason = Some("interrupted by node restart".into());
                    cp.updated_at_ms = now_ms();
                    save_fuzz_checkpoint(store, &cp);
                    recovered += 1;
                }
            }
        }
        recovered
    }

    pub fn start_job(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        req: StartFuzzRequest,
    ) -> Result<FuzzJobRecord, String> {
        self.start_job_with_specs(store, events, req, Vec::new(), Vec::new())
    }

    pub fn start_job_with_specs(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        req: StartFuzzRequest,
        payload_specs: Vec<PayloadSetSpec>,
        extract_columns: Vec<FuzzExtractColumn>,
    ) -> Result<FuzzJobRecord, String> {
        let concurrency = req.concurrency.clamp(1, 64);
        let total_u128 = if !payload_specs.is_empty() {
            validate_payload_specs(&payload_specs, concurrency)?;
            estimate_specs_cardinality(&req.template_raw, req.attack_mode, &payload_specs)?.0
        } else {
            estimate_total_cases(&req.template_raw, req.attack_mode, &req.payload_sets)
        };
        if total_u128 == 0 {
            return Err("no fuzz cases generated (ensure §markers§ and non-empty payload sets)".into());
        }

        let grep_re = if req.grep_pattern.is_empty() {
            None
        } else {
            Some(
                Regex::new(&req.grep_pattern)
                    .map_err(|e| format!("invalid grep regex: {e}"))?,
            )
        };

        let job_id = new_id();
        let total_i64 = i64::try_from(total_u128).unwrap_or(i64::MAX);
        let job = FuzzJobRecord {
            id: job_id.clone(),
            project_id: req.project_id.clone(),
            name: if req.name.trim().is_empty() {
                format!("Fuzz {}", req.target_host)
            } else {
                req.name.clone()
            },
            target_host: req.target_host.clone(),
            target_port: req.target_port,
            use_tls: req.use_tls,
            attack_mode: req.attack_mode,
            template_raw: req.template_raw.clone(),
            template_text: String::from_utf8_lossy(&req.template_raw).to_string(),
            payload_sets: req.payload_sets.clone(),
            grep_pattern: req.grep_pattern.clone(),
            concurrency,
            delay_ms: req.delay_ms,
            auto_content_length: req.auto_content_length,
            status: "running".into(),
            total_requests: total_i64,
            completed_requests: 0,
            actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(),
            task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
            finished_at_ms: None,
        };

        let saved_job = store.insert_fuzz_job(&job).map_err(|e| e.to_string())?;
        let checkpoint = FuzzCheckpoint {
            job_id: saved_job.id.clone(),
            project_id: saved_job.project_id.clone(),
            next_iteration: 0,
            completed_requests: 0,
            pool_id: req.pool_id.clone(),
            session_id: req.session_id.clone(),
            require_in_scope: req.require_in_scope,
            pause_reason: None,
            payload_specs,
            extract_columns,
            updated_at_ms: now_ms(),
        };
        save_fuzz_checkpoint(store.as_ref(), &checkpoint);
        let _ = events.send(NodeEvent::FuzzJobUpdated(saved_job.clone()));

        self.spawn_job_loop(
            store,
            events,
            saved_job.clone(),
            checkpoint,
            grep_re,
            req.attribution,
            HashSet::new(),
        );

        Ok(saved_job)
    }

    /// Resume a persisted `"interrupted"` or `"paused"` fuzz job from its durable checkpoint
    /// without re-sending already-recorded iterations. Refuses non-idempotent HTTP methods
    /// (`POST`/`PUT`/`PATCH`/`DELETE`) unless `allow_non_idempotent` is explicitly `true`.
    pub fn resume_interrupted_job(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        project_id: &str,
        job_id: &str,
        allow_non_idempotent: bool,
    ) -> Result<FuzzJobRecord, String> {
        if self.controls.lock().unwrap().contains_key(job_id) {
            return Err(format!("fuzz job {job_id} is already active in memory"));
        }
        let job = store
            .get_fuzz_job(project_id, job_id)
            .map_err(|e| e.to_string())?
            .ok_or_else(|| format!("fuzz job {job_id} not found"))?;

        if job.status != "interrupted" && job.status != "paused" {
            return Err(format!(
                "fuzz job {job_id} is in status '{}' and cannot be resumed from checkpoint",
                job.status
            ));
        }

        let (idempotent, method) = is_idempotent_template(&job.template_raw);
        if !idempotent && !allow_non_idempotent {
            return Err(format!(
                "refusing to resume non-idempotent {method} job {job_id} without allow_non_idempotent=true"
            ));
        }

        let grep_re = if job.grep_pattern.is_empty() {
            None
        } else {
            Some(
                Regex::new(&job.grep_pattern)
                    .map_err(|e| format!("invalid grep regex: {e}"))?,
            )
        };

        let existing_results = store
            .list_fuzz_results(project_id, job_id)
            .map_err(|e| e.to_string())?;
        let done_iters: HashSet<u64> = existing_results
            .iter()
            .filter_map(|r| u64::try_from(r.iteration).ok())
            .collect();

        let mut cp = load_fuzz_checkpoint(store.as_ref(), job_id).unwrap_or(FuzzCheckpoint {
            job_id: job.id.clone(),
            project_id: job.project_id.clone(),
            next_iteration: 0,
            completed_requests: done_iters.len() as u64,
            pool_id: None,
            session_id: None,
            require_in_scope: false,
            pause_reason: None,
            payload_specs: Vec::new(),
            extract_columns: Vec::new(),
            updated_at_ms: now_ms(),
        });
        cp.completed_requests = cp.completed_requests.max(done_iters.len() as u64);
        cp.pause_reason = None;
        cp.updated_at_ms = now_ms();
        save_fuzz_checkpoint(store.as_ref(), &cp);

        let _ = store.update_fuzz_job_progress(
            project_id,
            job_id,
            "running",
            cp.completed_requests as i64,
            None,
        );
        let updated_job = store
            .get_fuzz_job(project_id, job_id)
            .map_err(|e| e.to_string())?
            .unwrap_or(job);
        let _ = events.send(NodeEvent::FuzzJobUpdated(updated_job.clone()));

        let attribution = ActorAttribution {
            actor_name: updated_job.actor_name.clone(),
            actor_kind: updated_job.actor_kind.clone(),
            task_id: updated_job.task_id.clone(),
            // A resumed job does not persist how its launcher was identified.
            basis: spidertron_core::attribution::AttributionBasis::Unknown,
        };

        self.spawn_job_loop(
            store,
            events,
            updated_job.clone(),
            cp,
            grep_re,
            attribution,
            done_iters,
        );

        Ok(updated_job)
    }

    #[allow(clippy::too_many_arguments)]
    fn spawn_job_loop(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        job_meta: FuzzJobRecord,
        initial_cp: FuzzCheckpoint,
        grep_re: Option<Regex>,
        attribution: ActorAttribution,
        already_done: HashSet<u64>,
    ) {
        let (cancel_tx, mut cancel_rx) = watch::channel(false);
        let ctrl = Arc::new(JobControl {
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
            cancel_tx,
            pool_id: RwLock::new(initial_cp.pool_id.clone()),
        });
        {
            let mut guard = self.controls.lock().unwrap();
            guard.insert(job_meta.id.clone(), Arc::clone(&ctrl));
        }

        let runner = Arc::clone(self);
        let protected_fields = detect_fuzz_protected_fields(&job_meta.template_raw);
        let concurrency = job_meta.concurrency.clamp(1, 64) as usize;
        let delay_ms = job_meta.delay_ms;
        let session_id = initial_cp.session_id.clone();
        let require_in_scope = initial_cp.require_in_scope;
        let payload_specs = initial_cp.payload_specs.clone();
        let extract_columns = initial_cp.extract_columns.clone();
        let recursive_extractor: Option<(Regex, usize)> = payload_specs.iter().find_map(|s| {
            if let PayloadSource::RecursiveGrep {
                extractor_regex,
                group,
                ..
            } = &s.source
            {
                Regex::new(extractor_regex).ok().map(|re| (re, *group))
            } else {
                None
            }
        });
        // A payload source that cannot be read pauses the job. Counting it as zero cases
        // would end the job as completed with requests unsent.
        let (specs_total, specs_error) =
            match estimate_specs_cardinality(&job_meta.template_raw, job_meta.attack_mode, &payload_specs) {
                Ok((total, _)) => (total, None),
                Err(error) => (0, Some(format!("payload source failed: {error}"))),
            };

        tokio::spawn(async move {
            let mut iter = FuzzCaseIter::starting_at(
                &job_meta.template_raw,
                job_meta.attack_mode,
                job_meta.payload_sets.clone(),
                initial_cp.next_iteration as u128,
            );
            let mut spec_cursor: u128 = initial_cp.next_iteration as u128;
            let mut recursive_override: Option<Vec<u8>> = None;
            let mut analysis_rows: HashMap<u64, (HashMap<String, Option<String>>, bool)> =
                HashMap::new();
            let mut join_set: JoinSet<IterTaskOutcome> = JoinSet::new();
            let mut in_flight_iters: BTreeSet<u64> = BTreeSet::new();
            let mut completed_count = initial_cp.completed_requests;
            let mut next_dispatch = initial_cp.next_iteration;
            let mut policy_pause_reason: Option<String> = specs_error;
            let mut manual_paused_emitted = false;
            let mut exhausted = false;

            let persist_cp = |store_ref: &dyn ProjectStore,
                              next_iter: u64,
                              done: u64,
                              pool: Option<String>,
                              reason: Option<String>| {
                save_fuzz_checkpoint(
                    store_ref,
                    &FuzzCheckpoint {
                        job_id: job_meta.id.clone(),
                        project_id: job_meta.project_id.clone(),
                        next_iteration: next_iter,
                        completed_requests: done,
                        pool_id: pool,
                        session_id: session_id.clone(),
                        require_in_scope,
                        pause_reason: reason,
                        payload_specs: payload_specs.clone(),
                        extract_columns: extract_columns.clone(),
                        updated_at_ms: now_ms(),
                    },
                );
            };

            loop {
                if ctrl.cancelled.load(Ordering::SeqCst) {
                    join_set.abort_all();
                    break;
                }
                if policy_pause_reason.is_some() {
                    // Drain or abort remaining in-flight tasks before transitioning to paused
                    join_set.abort_all();
                    break;
                }

                // Handle manual operator pause without losing state
                if ctrl.paused.load(Ordering::SeqCst) {
                    if !manual_paused_emitted {
                        manual_paused_emitted = true;
                        let watermark =
                            in_flight_iters.first().copied().unwrap_or(next_dispatch);
                        let pool_now = ctrl.pool_id.read().unwrap().clone();
                        persist_cp(
                            store.as_ref(),
                            watermark,
                            completed_count,
                            pool_now,
                            Some("paused by operator".into()),
                        );
                        let _ = store.update_fuzz_job_progress(
                            &job_meta.project_id,
                            &job_meta.id,
                            "paused",
                            completed_count as i64,
                            None,
                        );
                        if let Ok(Some(u)) =
                            store.get_fuzz_job(&job_meta.project_id, &job_meta.id)
                        {
                            let _ = events.send(NodeEvent::FuzzJobUpdated(u));
                        }
                    }
                    tokio::select! {
                        _ = cancel_rx.changed() => {
                            if ctrl.cancelled.load(Ordering::SeqCst) {
                                join_set.abort_all();
                                break;
                            }
                        }
                        _ = tokio::time::sleep(std::time::Duration::from_millis(30)) => {}
                    }
                    continue;
                } else if manual_paused_emitted {
                    manual_paused_emitted = false;
                    let _ = store.update_fuzz_job_progress(
                        &job_meta.project_id,
                        &job_meta.id,
                        "running",
                        completed_count as i64,
                        None,
                    );
                    if let Ok(Some(u)) = store.get_fuzz_job(&job_meta.project_id, &job_meta.id) {
                        let _ = events.send(NodeEvent::FuzzJobUpdated(u));
                    }
                }

                // Fill up to bounded `concurrency` slots lazily from `PayloadSetSpec`s or `FuzzCaseIter`
                while !exhausted
                    && join_set.len() < concurrency
                    && !ctrl.paused.load(Ordering::SeqCst)
                    && !ctrl.cancelled.load(Ordering::SeqCst)
                {
                    let next_case = if !payload_specs.is_empty() {
                        let mut found = None;
                        while spec_cursor < specs_total {
                            let idx = spec_cursor;
                            spec_cursor += 1;
                            match synthesize_spec_case_at(
                                &job_meta.template_raw,
                                job_meta.attack_mode,
                                &payload_specs,
                                idx,
                                recursive_override.as_deref(),
                            ) {
                                Ok(Some(c)) => {
                                    found = Some(c);
                                    break;
                                }
                                Ok(None) => continue, // filtered by SkipIfRegex
                                Err(error) => {
                                    // Stop at this case so that a resumed job sends it.
                                    policy_pause_reason = Some(format!("payload source failed: {error}"));
                                    break;
                                }
                            }
                        }
                        found
                    } else {
                        iter.next()
                    };
                    let Some(case) = next_case else {
                        exhausted = true;
                        break;
                    };
                    let iter_idx = case.iteration as u64;
                    next_dispatch = iter_idx.saturating_add(1);
                    if already_done.contains(&iter_idx) {
                        continue;
                    }

                    if delay_ms > 0 {
                        tokio::select! {
                            _ = cancel_rx.changed() => {
                                if ctrl.cancelled.load(Ordering::SeqCst) {
                                    join_set.abort_all();
                                    break;
                                }
                            }
                            _ = tokio::time::sleep(std::time::Duration::from_millis(delay_ms)) => {}
                        }
                        if ctrl.cancelled.load(Ordering::SeqCst) {
                            join_set.abort_all();
                            break;
                        }
                    }

                    in_flight_iters.insert(iter_idx);

                    let store_c = Arc::clone(&store);
                    let events_c = events.clone();
                    let ctrl_c = Arc::clone(&ctrl);
                    let grep_c = grep_re.clone();
                    let ext_cols_c = extract_columns.clone();
                    let rec_ext_c = recursive_extractor.clone();
                    let pid = job_meta.project_id.clone();
                    let jid = job_meta.id.clone();
                    let host = job_meta.target_host.clone();
                    let port = job_meta.target_port;
                    let use_tls = job_meta.use_tls;
                    let auto_cl = job_meta.auto_content_length;
                    let attr_c = attribution.clone();
                    let sess_c = session_id.clone();
                    let prot_c = protected_fields.clone();

                    join_set.spawn(async move {
                        if ctrl_c.cancelled.load(Ordering::SeqCst) {
                            return IterTaskOutcome::Cancelled { iteration: iter_idx };
                        }
                        let scheme = if use_tls { "https" } else { "http" };
                        let req_path = parse_raw_request(&case.raw_request)
                            .map(|r| r.path)
                            .unwrap_or_else(|_| "/".to_string());
                        let active_pool_id = ctrl_c.pool_id.read().unwrap().clone();

                        let lease = match global_pool_manager()
                            .acquire_lease(
                                store_c.as_ref(),
                                &pid,
                                active_pool_id.as_deref(),
                                scheme,
                                &host,
                                port,
                                &req_path,
                                require_in_scope,
                            )
                            .await
                        {
                            Ok(lease) => lease,
                            Err(reason) => {
                                return IterTaskOutcome::Blocked {
                                    iteration: iter_idx,
                                    reason,
                                };
                            }
                        };

                        if ctrl_c.cancelled.load(Ordering::SeqCst) {
                            return IterTaskOutcome::Cancelled { iteration: iter_idx };
                        }

                        let outcome = send_raw_request(
                            Arc::clone(&store_c),
                            events_c.clone(),
                            ReplayRequestParams {
                                project_id: pid.clone(),
                                target_host: host,
                                target_port: port,
                                use_tls,
                                raw_request: case.raw_request,
                                auto_content_length: auto_cl,
                                source: TrafficSource::Automate,
                                attribution: attr_c,
                                parent_exchange_id: None,
                                run_passive: false,
                                connect_ip: None,
                                sni_override: None,
                                protocol: Default::default(),
                                raw_h2_headers: None,
                                session_id: sess_c,
                                protected_fields: prot_c,
                            },
                        )
                        .await;

                        let mut pause_trigger = None;
                        if let Some(ref l) = lease {
                            let timed_out = outcome.exchange.failure_stage.contains("timeout")
                                || outcome.error_text.to_ascii_lowercase().contains("timeout");
                            if let PoolOutcomeAction::PauseJob(msg) = global_pool_manager()
                                .record_outcome(
                                    store_c.as_ref(),
                                    &pid,
                                    &l.pool_id,
                                    outcome.exchange.status_code,
                                    timed_out,
                                )
                            {
                                pause_trigger = Some(msg);
                            }
                        }
                        if outcome.exchange.failure_stage == "session_recovery" {
                            pause_trigger = Some(format!(
                                "session recovery failure: {}",
                                outcome.exchange.error_text
                            ));
                        }

                        let resp_str = String::from_utf8_lossy(&outcome.raw_response);
                        let word_count = resp_str.split_whitespace().count() as i64;
                        let line_count = resp_str.lines().count() as i64;
                        let grep_matched = grep_c
                            .as_ref()
                            .map(|re| re.is_match(&resp_str))
                            .unwrap_or(false);
                        let payload_reflected = case
                            .payloads
                            .iter()
                            .any(|p| !p.is_empty() && resp_str.contains(p.as_str()));
                        let extracted: HashMap<String, Option<String>> =
                            extract_fuzz_columns(&resp_str, &ext_cols_c)
                                .into_iter()
                                .collect();
                        let next_recursive_value = rec_ext_c.as_ref().and_then(|(re, grp)| {
                            re.captures(&resp_str)
                                .and_then(|caps| caps.get(*grp).or_else(|| caps.get(0)))
                                .map(|m| m.as_str().as_bytes().to_vec())
                        });

                        let rec = FuzzResultRecord {
                            id: new_id(),
                            project_id: pid.clone(),
                            job_id: jid.clone(),
                            exchange_id: Some(outcome.exchange.id.clone()),
                            iteration: case.iteration as i64,
                            payloads: case.payloads,
                            status_code: outcome.exchange.status_code,
                            resp_len: outcome.raw_response.len() as i64,
                            word_count,
                            line_count,
                            duration_ms: outcome.exchange.duration_ms,
                            grep_matched,
                            error_text: outcome.error_text,
                            created_at_ms: now_ms(),
                        };

                        if let Ok(saved) = store_c.insert_fuzz_result(&rec) {
                            let _ = events_c.send(NodeEvent::FuzzResultRecorded(saved));
                        }

                        IterTaskOutcome::Done {
                            iteration: iter_idx,
                            pause_trigger,
                            next_recursive_value,
                            extracted,
                            payload_reflected,
                        }
                    });
                }

                if join_set.is_empty() {
                    if exhausted {
                        break;
                    }
                    continue;
                }

                // Await the next completion OR immediate cancellation signal
                let next_res = tokio::select! {
                    _ = cancel_rx.changed() => {
                        if ctrl.cancelled.load(Ordering::SeqCst) {
                            join_set.abort_all();
                            break;
                        }
                        continue;
                    }
                    res = join_set.join_next() => res,
                };

                let Some(joined) = next_res else {
                    if exhausted {
                        break;
                    }
                    continue;
                };

                match joined {
                    Ok(IterTaskOutcome::Done {
                        iteration,
                        pause_trigger,
                        next_recursive_value,
                        extracted,
                        payload_reflected,
                    }) => {
                        in_flight_iters.remove(&iteration);
                        completed_count += 1;
                        if let Some(next_val) = next_recursive_value {
                            recursive_override = Some(next_val);
                        }
                        if !extracted.is_empty() || payload_reflected {
                            analysis_rows.insert(iteration, (extracted, payload_reflected));
                            if let Ok(j) = serde_json::to_string(&analysis_rows) {
                                let _ = store.set_meta(
                                    &format!("fuzz_analysis:{}", job_meta.id),
                                    &j,
                                );
                            }
                        }
                        let watermark =
                            in_flight_iters.first().copied().unwrap_or(next_dispatch);
                        let pool_now = ctrl.pool_id.read().unwrap().clone();
                        let _ = store.update_fuzz_job_progress(
                            &job_meta.project_id,
                            &job_meta.id,
                            "running",
                            completed_count as i64,
                            None,
                        );
                        if let Some(reason) = pause_trigger {
                            policy_pause_reason = Some(reason.clone());
                            persist_cp(
                                store.as_ref(),
                                watermark,
                                completed_count,
                                pool_now,
                                Some(reason),
                            );
                        } else {
                            persist_cp(store.as_ref(), watermark, completed_count, pool_now, None);
                        }
                    }
                    Ok(IterTaskOutcome::Blocked { iteration, reason }) => {
                        // Leave watermark AT this unexecuted iteration so resume starts here!
                        let watermark = in_flight_iters
                            .first()
                            .copied()
                            .unwrap_or(iteration)
                            .min(iteration);
                        in_flight_iters.remove(&iteration);
                        let pool_now = ctrl.pool_id.read().unwrap().clone();
                        let reason_str = reason.to_string();
                        policy_pause_reason = Some(reason_str.clone());
                        persist_cp(
                            store.as_ref(),
                            watermark,
                            completed_count,
                            pool_now,
                            Some(reason_str),
                        );
                    }
                    Ok(IterTaskOutcome::Cancelled { iteration }) => {
                        in_flight_iters.remove(&iteration);
                    }
                    Err(_) => {
                        // Task aborted due to cancellation or policy stop
                    }
                }
            }

            let watermark = in_flight_iters.first().copied().unwrap_or(next_dispatch);
            let pool_now = ctrl.pool_id.read().unwrap().clone();
            let (final_status, finished_at) = if ctrl.cancelled.load(Ordering::SeqCst) {
                persist_cp(
                    store.as_ref(),
                    watermark,
                    completed_count,
                    pool_now,
                    Some("cancelled".into()),
                );
                ("cancelled", Some(now_ms()))
            } else if let Some(reason) = policy_pause_reason {
                persist_cp(
                    store.as_ref(),
                    watermark,
                    completed_count,
                    pool_now,
                    Some(reason),
                );
                ("paused", None)
            } else {
                persist_cp(store.as_ref(), next_dispatch, completed_count, pool_now, None);
                ("completed", Some(now_ms()))
            };

            let _ = store.update_fuzz_job_progress(
                &job_meta.project_id,
                &job_meta.id,
                final_status,
                completed_count as i64,
                finished_at,
            );
            if let Ok(Some(updated)) = store.get_fuzz_job(&job_meta.project_id, &job_meta.id) {
                let _ = events.send(NodeEvent::FuzzJobUpdated(updated));
            }
            if let Ok(mut guard) = runner.controls.lock() {
                guard.remove(&job_meta.id);
            }
        });
    }
}

impl Default for AutomateRunner {
    fn default() -> Self {
        Self::new()
    }
}
