use crate::events::NodeEvent;
use crate::replay::{send_raw_request, ReplayRequestParams};
use regex::Regex;
use serde::{Deserialize, Serialize};
use spidertron_core::attribution::{new_id, now_ms, ActorAttribution, TrafficSource};
use spidertron_core::fuzzer::{generate_cases, AttackMode};
use spidertron_core::sessions::detect_fuzz_protected_fields;
use spidertron_store::{FuzzJobRecord, FuzzResultRecord, ProjectStore};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, Semaphore};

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
}

struct JobControl {
    paused: AtomicBool,
    cancelled: AtomicBool,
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
        Ok(())
    }

    pub fn start_job(
        self: &Arc<Self>,
        store: Arc<dyn ProjectStore>,
        events: broadcast::Sender<NodeEvent>,
        req: StartFuzzRequest,
    ) -> Result<FuzzJobRecord, String> {
        let cases = generate_cases(&req.template_raw, req.attack_mode, &req.payload_sets);
        if cases.is_empty() {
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

        let concurrency = req.concurrency.clamp(1, 64);
        let job_id = new_id();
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
            total_requests: cases.len() as i64,
            completed_requests: 0,
            actor_name: req.attribution.actor_name.clone(),
            actor_kind: req.attribution.actor_kind.clone(),
            task_id: req.attribution.task_id.clone(),
            created_at_ms: now_ms(),
            finished_at_ms: None,
        };

        let saved_job = store.insert_fuzz_job(&job).map_err(|e| e.to_string())?;
        let _ = events.send(NodeEvent::FuzzJobUpdated(saved_job.clone()));

        let ctrl = Arc::new(JobControl {
            paused: AtomicBool::new(false),
            cancelled: AtomicBool::new(false),
        });
        {
            let mut guard = self.controls.lock().unwrap();
            guard.insert(job_id.clone(), Arc::clone(&ctrl));
        }

        let runner = Arc::clone(self);
        let job_meta = saved_job.clone();
        let attribution = req.attribution;
        let session_id = req.session_id.clone();
        let protected_fields = detect_fuzz_protected_fields(&req.template_raw);

        tokio::spawn(async move {
            let sem = Arc::new(Semaphore::new(concurrency as usize));
            let completed = Arc::new(AtomicUsize::new(0));
            let mut handles = Vec::with_capacity(cases.len());

            for case in cases {
                while ctrl.paused.load(Ordering::SeqCst) && !ctrl.cancelled.load(Ordering::SeqCst) {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                }
                if ctrl.cancelled.load(Ordering::SeqCst) {
                    break;
                }
                if req.delay_ms > 0 {
                    tokio::time::sleep(std::time::Duration::from_millis(req.delay_ms)).await;
                }
                let Ok(permit) = Arc::clone(&sem).acquire_owned().await else {
                    break;
                };
                if ctrl.cancelled.load(Ordering::SeqCst) {
                    drop(permit);
                    break;
                }

                let store_c = Arc::clone(&store);
                let events_c = events.clone();
                let ctrl_c = Arc::clone(&ctrl);
                let completed_c = Arc::clone(&completed);
                let grep_c = grep_re.clone();
                let pid = job_meta.project_id.clone();
                let jid = job_meta.id.clone();
                let host = job_meta.target_host.clone();
                let port = job_meta.target_port;
                let use_tls = job_meta.use_tls;
                let auto_cl = job_meta.auto_content_length;
                let attr_c = attribution.clone();
                let sess_c = session_id.clone();
                let prot_c = protected_fields.clone();

                let h = tokio::spawn(async move {
                    let _permit = permit;
                    if ctrl_c.cancelled.load(Ordering::SeqCst) {
                        return;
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
                    if outcome.exchange.failure_stage == "session_recovery" {
                        ctrl_c.paused.store(true, Ordering::SeqCst);
                    }

                    let resp_str = String::from_utf8_lossy(&outcome.raw_response);
                    let word_count = resp_str.split_whitespace().count() as i64;
                    let line_count = resp_str.lines().count() as i64;
                    let grep_matched = grep_c
                        .as_ref()
                        .map(|re| re.is_match(&resp_str))
                        .unwrap_or(false);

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
                    let done = completed_c.fetch_add(1, Ordering::SeqCst) + 1;
                    let _ = store_c.update_fuzz_job_progress(&pid, &jid, "running", done as i64, None);
                });
                handles.push(h);
            }

            for h in handles {
                let _ = h.await;
            }

            let final_status = if ctrl.cancelled.load(Ordering::SeqCst) {
                "cancelled"
            } else {
                "completed"
            };
            let done_total = completed.load(Ordering::SeqCst) as i64;
            let finished = now_ms();
            let _ = store.update_fuzz_job_progress(
                &job_meta.project_id,
                &job_meta.id,
                final_status,
                done_total,
                Some(finished),
            );
            if let Ok(Some(updated)) = store.get_fuzz_job(&job_meta.project_id, &job_meta.id) {
                let _ = events.send(NodeEvent::FuzzJobUpdated(updated));
            }
            if let Ok(mut guard) = runner.controls.lock() {
                guard.remove(&job_meta.id);
            }
        });

        Ok(saved_job)
    }
}

impl Default for AutomateRunner {
    fn default() -> Self {
        Self::new()
    }
}
