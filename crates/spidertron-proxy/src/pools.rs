use serde::{Deserialize, Serialize};
use spidertron_core::routing::host_glob_matches;
use spidertron_core::scope::is_in_scope;
use spidertron_store::ProjectStore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Spaces requests from one job across crawl and audit workers. Shared project
/// resource pools can impose a stricter limit independently.
pub struct RequestRateGate {
    interval: Duration,
    next_request: tokio::sync::Mutex<tokio::time::Instant>,
}

impl RequestRateGate {
    pub fn new(requests_per_second: f64) -> Self {
        Self {
            interval: Duration::from_secs_f64(1.0 / requests_per_second),
            next_request: tokio::sync::Mutex::new(tokio::time::Instant::now()),
        }
    }

    pub async fn wait(&self) {
        let mut next_request = self.next_request.lock().await;
        tokio::time::sleep_until(*next_request).await;
        *next_request = tokio::time::Instant::now() + self.interval;
    }
}

const META_POOLS_PREFIX: &str = "resource_pools:";

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DelayStrategy {
    Fixed {
        ms: u64,
    },
    Random {
        min_ms: u64,
        max_ms: u64,
    },
    Increasing {
        base_ms: u64,
        step_ms: u64,
        max_ms: u64,
    },
    Adaptive {
        base_ms: u64,
        backoff_multiplier: f64,
        max_ms: u64,
    },
}

impl Default for DelayStrategy {
    fn default() -> Self {
        DelayStrategy::Fixed { ms: 0 }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ResourcePoolConfig {
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
    /// Host glob matched when a job does not explicitly pin a `pool_id`.
    #[serde(default = "default_wildcard")]
    pub host_pattern: String,
    #[serde(default = "default_max_concurrency")]
    pub max_concurrency: u32,
    #[serde(default)]
    pub max_requests_per_second: Option<f64>,
    #[serde(default)]
    pub max_total_requests: Option<u64>,
    #[serde(default)]
    pub delay_strategy: DelayStrategy,
    /// HTTP status codes (e.g. `[429, 503]`) that trigger adaptive backoff and pause jobs using this pool.
    #[serde(default)]
    pub pause_on_status_codes: Vec<u16>,
    /// Re-verify live project scope rules before every single request dispatch.
    #[serde(default = "default_true")]
    pub enforce_live_scope: bool,
}

impl Default for ResourcePoolConfig {
    fn default() -> Self {
        Self {
            id: "default".into(),
            name: "Default Shared Pool".into(),
            enabled: true,
            host_pattern: "*".into(),
            max_concurrency: default_max_concurrency(),
            max_requests_per_second: None,
            max_total_requests: None,
            delay_strategy: DelayStrategy::default(),
            pause_on_status_codes: Vec::new(),
            enforce_live_scope: true,
        }
    }
}

impl ResourcePoolConfig {
    /// Bounded manual-traffic simulation profile: single-concurrency human-paced random jitter
    /// with live scope enforcement and adaptive backoff on 429/503.
    pub fn manual_traffic_simulation(
        id: impl Into<String>,
        host_pattern: impl Into<String>,
        max_total_requests: Option<u64>,
    ) -> Self {
        Self {
            id: id.into(),
            name: "Manual-Traffic Simulation".into(),
            enabled: true,
            host_pattern: host_pattern.into(),
            max_concurrency: 1,
            max_requests_per_second: Some(1.0),
            max_total_requests,
            delay_strategy: DelayStrategy::Random {
                min_ms: 800,
                max_ms: 2500,
            },
            pause_on_status_codes: vec![429, 503],
            enforce_live_scope: true,
        }
    }
}

fn default_true() -> bool {
    true
}
fn default_wildcard() -> String {
    "*".to_string()
}
fn default_max_concurrency() -> u32 {
    8
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PoolStats {
    pub pool_id: String,
    pub max_concurrency: u32,
    pub requests_dispatched: u64,
    pub current_in_flight: usize,
    pub peak_in_flight: usize,
    pub adaptive_delay_ms: u64,
    pub max_total_requests: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolBlockReason {
    ScopeRevoked(String),
    BudgetExhausted { pool_id: String, limit: u64 },
}

impl std::fmt::Display for PoolBlockReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PoolBlockReason::ScopeRevoked(t) => {
                write!(f, "live scope revoked for target '{t}'")
            }
            PoolBlockReason::BudgetExhausted { pool_id, limit } => {
                write!(f, "resource pool '{pool_id}' exhausted max_total_requests budget ({limit})")
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PoolOutcomeAction {
    Continue,
    PauseJob(String),
}

struct PoolRuntime {
    configured_concurrency: u32,
    sem: Arc<Semaphore>,
    next_slot: tokio::sync::Mutex<Instant>,
    dispatched: AtomicU64,
    current_in_flight: AtomicUsize,
    peak_in_flight: AtomicUsize,
    adaptive_delay_ms: AtomicU64,
    rng_state: AtomicU64,
}

impl PoolRuntime {
    fn new(cfg: &ResourcePoolConfig) -> Self {
        let base_delay = match cfg.delay_strategy {
            DelayStrategy::Fixed { ms } => ms,
            DelayStrategy::Random { min_ms, .. } => min_ms,
            DelayStrategy::Increasing { base_ms, .. } => base_ms,
            DelayStrategy::Adaptive { base_ms, .. } => base_ms,
        };
        Self {
            configured_concurrency: cfg.max_concurrency.clamp(1, 128),
            sem: Arc::new(Semaphore::new(cfg.max_concurrency.clamp(1, 128) as usize)),
            next_slot: tokio::sync::Mutex::new(Instant::now()),
            dispatched: AtomicU64::new(0),
            current_in_flight: AtomicUsize::new(0),
            peak_in_flight: AtomicUsize::new(0),
            adaptive_delay_ms: AtomicU64::new(base_delay),
            rng_state: AtomicU64::new(0x9e37_79b9_7f4a_7c15),
        }
    }

    fn next_rand(&self) -> u64 {
        let mut x = self.rng_state.fetch_add(0x9e37_79b9_7f4a_7c15, Ordering::Relaxed);
        x ^= x >> 12;
        x ^= x << 25;
        x ^= x >> 27;
        x.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
}

pub struct PoolLease {
    pub pool_id: String,
    _permit: OwnedSemaphorePermit,
    runtime: Arc<PoolRuntime>,
}

impl Drop for PoolLease {
    fn drop(&mut self) {
        self.runtime.current_in_flight.fetch_sub(1, Ordering::SeqCst);
    }
}

#[derive(Default)]
pub struct ResourcePoolManager {
    runtimes: Mutex<HashMap<(String, String), Arc<PoolRuntime>>>,
}

static GLOBAL_POOLS: OnceLock<Arc<ResourcePoolManager>> = OnceLock::new();

pub fn global_pool_manager() -> Arc<ResourcePoolManager> {
    Arc::clone(GLOBAL_POOLS.get_or_init(|| Arc::new(ResourcePoolManager::default())))
}

pub fn load_project_pools(store: &dyn ProjectStore, project_id: &str) -> Vec<ResourcePoolConfig> {
    let key = format!("{META_POOLS_PREFIX}{project_id}");
    store
        .get_meta(&key)
        .ok()
        .flatten()
        .and_then(|json| serde_json::from_str::<Vec<ResourcePoolConfig>>(&json).ok())
        .unwrap_or_default()
}

pub fn save_project_pools(
    store: &dyn ProjectStore,
    project_id: &str,
    pools: &[ResourcePoolConfig],
) -> Result<(), String> {
    for p in pools {
        if p.id.trim().is_empty() {
            return Err("resource pool id must not be empty".to_string());
        }
        if p.max_concurrency == 0 {
            return Err(format!("pool '{}' max_concurrency must be >= 1", p.id));
        }
        if let Some(rps) = p.max_requests_per_second {
            if !(rps.is_finite() && rps > 0.0) {
                return Err(format!(
                    "pool '{}' max_requests_per_second must be finite and > 0",
                    p.id
                ));
            }
        }
    }
    let key = format!("{META_POOLS_PREFIX}{project_id}");
    let json = serde_json::to_string(pools).map_err(|e| e.to_string())?;
    store.set_meta(&key, &json).map_err(|e| e.to_string())?;
    // Reset cached runtimes for this project so updated limits take effect immediately
    global_pool_manager().reset_project_runtimes(project_id);
    Ok(())
}

impl ResourcePoolManager {
    pub fn reset_project_runtimes(&self, project_id: &str) {
        let mut map = self.runtimes.lock().unwrap();
        map.retain(|(pid, _), _| pid != project_id);
    }

    pub fn select_pool_config(
        store: &dyn ProjectStore,
        project_id: &str,
        explicit_pool_id: Option<&str>,
        host: &str,
    ) -> Option<ResourcePoolConfig> {
        let pools = load_project_pools(store, project_id);
        if let Some(id) = explicit_pool_id.filter(|s| !s.trim().is_empty()) {
            if let Some(found) = pools.iter().find(|p| p.enabled && p.id == id) {
                return Some(found.clone());
            }
        }
        pools
            .into_iter()
            .find(|p| p.enabled && host_glob_matches(&p.host_pattern, host))
    }

    fn get_or_create_runtime(&self, project_id: &str, cfg: &ResourcePoolConfig) -> Arc<PoolRuntime> {
        let mut map = self.runtimes.lock().unwrap();
        let key = (project_id.to_string(), cfg.id.clone());
        if let Some(existing) = map.get(&key) {
            if existing.configured_concurrency == cfg.max_concurrency.clamp(1, 128) {
                return Arc::clone(existing);
            }
        }
        let rt = Arc::new(PoolRuntime::new(cfg));
        map.insert(key, Arc::clone(&rt));
        rt
    }

    /// Acquire a shared concurrency, rate-limit, delay, budget, and live-scope lease before
    /// dispatching an active tool request (Automate, Quickscan, Scanner).
    #[allow(clippy::too_many_arguments)]
    pub async fn acquire_lease(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        explicit_pool_id: Option<&str>,
        scheme: &str,
        host: &str,
        port: u16,
        path: &str,
        require_explicit_include_scope: bool,
    ) -> Result<Option<PoolLease>, PoolBlockReason> {
        let pool_cfg = Self::select_pool_config(store, project_id, explicit_pool_id, host);

        // Live scope check before EVERY dispatch when either requested or enabled on the pool!
        let check_scope = require_explicit_include_scope
            || pool_cfg.as_ref().map(|p| p.enforce_live_scope).unwrap_or(false);
        if check_scope {
            let live_rules = store.list_scope_rules(project_id).unwrap_or_default();
            // If project has any active scope rules (or strict include is required), enforce live scope!
            let has_any_rule = live_rules.iter().any(|r| r.enabled);
            if require_explicit_include_scope || has_any_rule {
                let default_if_empty = !require_explicit_include_scope;
                if !is_in_scope(&live_rules, scheme, host, port, path, default_if_empty) {
                    return Err(PoolBlockReason::ScopeRevoked(format!(
                        "{scheme}://{host}:{port}{path}"
                    )));
                }
            }
        }

        let Some(cfg) = pool_cfg else {
            return Ok(None);
        };
        let rt = self.get_or_create_runtime(project_id, &cfg);

        // Acquire shared concurrency semaphore permit FIRST so cancelled waiters do not consume budget.
        let permit = Arc::clone(&rt.sem)
            .acquire_owned()
            .await
            .map_err(|_| PoolBlockReason::BudgetExhausted {
                pool_id: cfg.id.clone(),
                limit: 0,
            })?;

        // Re-check live scope after potentially waiting in the concurrency queue!
        if check_scope {
            let live_rules = store.list_scope_rules(project_id).unwrap_or_default();
            let has_any_rule = live_rules.iter().any(|r| r.enabled);
            if require_explicit_include_scope || has_any_rule {
                let default_if_empty = !require_explicit_include_scope;
                if !is_in_scope(&live_rules, scheme, host, port, path, default_if_empty) {
                    return Err(PoolBlockReason::ScopeRevoked(format!(
                        "{scheme}://{host}:{port}{path}"
                    )));
                }
            }
        }

        // Enforce shared max_total_requests budget atomically
        if let Some(limit) = cfg.max_total_requests {
            let prev = rt.dispatched.fetch_add(1, Ordering::SeqCst);
            if prev >= limit {
                rt.dispatched.fetch_sub(1, Ordering::SeqCst);
                return Err(PoolBlockReason::BudgetExhausted {
                    pool_id: cfg.id.clone(),
                    limit,
                });
            }
        } else {
            rt.dispatched.fetch_add(1, Ordering::SeqCst);
        }

        // Track current & peak in-flight concurrency, wrapped IMMEDIATELY in `PoolLease`
        // so cancellation during pacing sleep still decrements `current_in_flight` on Drop!
        let now_in_flight = rt.current_in_flight.fetch_add(1, Ordering::SeqCst) + 1;
        let lease = PoolLease {
            pool_id: cfg.id.clone(),
            _permit: permit,
            runtime: Arc::clone(&rt),
        };
        let mut prev_peak = rt.peak_in_flight.load(Ordering::SeqCst);
        while now_in_flight > prev_peak {
            match rt.peak_in_flight.compare_exchange_weak(
                prev_peak,
                now_in_flight,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => break,
                Err(actual) => prev_peak = actual,
            }
        }

        // Compute required pacing interval (max of RPS spacing and delay strategy)
        let mut wait_dur = Duration::ZERO;
        let rps_interval = cfg
            .max_requests_per_second
            .map(|rps| Duration::from_secs_f64((1.0 / rps).max(0.0)))
            .unwrap_or(Duration::ZERO);
        let strategy_delay = match cfg.delay_strategy {
            DelayStrategy::Fixed { ms } => Duration::from_millis(ms),
            DelayStrategy::Random { min_ms, max_ms } => {
                let lo = min_ms.min(max_ms);
                let hi = min_ms.max(max_ms);
                let span = hi.saturating_sub(lo).saturating_add(1);
                let pick = lo.saturating_add(rt.next_rand() % span);
                Duration::from_millis(pick)
            }
            DelayStrategy::Increasing {
                base_ms,
                step_ms,
                max_ms,
            } => {
                let n = rt.dispatched.load(Ordering::Relaxed).saturating_sub(1);
                let ms = base_ms
                    .saturating_add(n.saturating_mul(step_ms))
                    .min(max_ms);
                Duration::from_millis(ms)
            }
            DelayStrategy::Adaptive { .. } => {
                Duration::from_millis(rt.adaptive_delay_ms.load(Ordering::Relaxed))
            }
        };
        let step_interval = rps_interval.max(strategy_delay);
        if !step_interval.is_zero() {
            let mut slot = rt.next_slot.lock().await;
            let now = Instant::now();
            if *slot > now {
                wait_dur = *slot - now;
                *slot += step_interval;
            } else {
                *slot = now + step_interval;
            }
        }
        if !wait_dur.is_zero() {
            tokio::time::sleep(wait_dur).await;
        }

        Ok(Some(lease))
    }

    /// Update adaptive throttling and check response-condition pause rules after a request completes.
    pub fn record_outcome(
        &self,
        store: &dyn ProjectStore,
        project_id: &str,
        pool_id: &str,
        status_code: Option<u16>,
        timed_out: bool,
    ) -> PoolOutcomeAction {
        let pools = load_project_pools(store, project_id);
        let Some(cfg) = pools.into_iter().find(|p| p.id == pool_id) else {
            return PoolOutcomeAction::Continue;
        };
        let rt = self.get_or_create_runtime(project_id, &cfg);

        if let DelayStrategy::Adaptive {
            base_ms,
            backoff_multiplier,
            max_ms,
        } = cfg.delay_strategy
        {
            let cur = rt.adaptive_delay_ms.load(Ordering::Relaxed);
            let throttle_hit = timed_out || matches!(status_code, Some(429) | Some(503));
            if throttle_hit {
                let mult = if backoff_multiplier.is_finite() && backoff_multiplier > 1.0 {
                    backoff_multiplier
                } else {
                    2.0
                };
                let next = (((cur.max(base_ms.max(10)) as f64) * mult) as u64).min(max_ms);
                rt.adaptive_delay_ms.store(next, Ordering::Relaxed);
            } else if matches!(status_code, Some(200..=399)) && cur > base_ms {
                let next = cur.saturating_sub(((cur - base_ms) / 4).max(1)).max(base_ms);
                rt.adaptive_delay_ms.store(next, Ordering::Relaxed);
            }
        }

        if let Some(code) = status_code {
            if cfg.pause_on_status_codes.contains(&code) {
                return PoolOutcomeAction::PauseJob(format!(
                    "pool '{}' pause trigger hit: HTTP {code}",
                    cfg.id
                ));
            }
        }
        PoolOutcomeAction::Continue
    }

    pub fn stats_for_project(&self, store: &dyn ProjectStore, project_id: &str) -> Vec<PoolStats> {
        let pools = load_project_pools(store, project_id);
        let map = self.runtimes.lock().unwrap();
        pools
            .into_iter()
            .map(|cfg| {
                if let Some(rt) = map.get(&(project_id.to_string(), cfg.id.clone())) {
                    PoolStats {
                        pool_id: cfg.id,
                        max_concurrency: rt.configured_concurrency,
                        requests_dispatched: rt.dispatched.load(Ordering::Relaxed),
                        current_in_flight: rt.current_in_flight.load(Ordering::Relaxed),
                        peak_in_flight: rt.peak_in_flight.load(Ordering::Relaxed),
                        adaptive_delay_ms: rt.adaptive_delay_ms.load(Ordering::Relaxed),
                        max_total_requests: cfg.max_total_requests,
                    }
                } else {
                    PoolStats {
                        pool_id: cfg.id,
                        max_concurrency: cfg.max_concurrency,
                        requests_dispatched: 0,
                        current_in_flight: 0,
                        peak_in_flight: 0,
                        adaptive_delay_ms: 0,
                        max_total_requests: cfg.max_total_requests,
                    }
                }
            })
            .collect()
    }
}
