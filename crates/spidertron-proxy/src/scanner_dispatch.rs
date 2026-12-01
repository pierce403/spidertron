//! Shared, scope-checked dispatch for bounded active-check probes.

use crate::events::NodeEvent;
use crate::pools::{global_pool_manager, PoolOutcomeAction, RequestRateGate};
use crate::replay::{send_raw_request, ReplayRequestParams, ReplaySendOutcome};
use crate::scanner::ActiveScanRequest;
use crate::scanner_registry::CheckCoverageStatus;
use spidertron_core::attribution::TrafficSource;
use spidertron_core::scope::is_in_scope;
use spidertron_store::{ExchangeDetail, ProjectStore};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use tokio::sync::broadcast;

pub(crate) enum ProbeDispatch {
    Sent(ReplaySendOutcome),
    Stopped {
        status: CheckCoverageStatus,
        reason: String,
        outcome: Option<ReplaySendOutcome>,
    },
}

pub(crate) struct ActiveProbeDispatcher<'a> {
    pub store: Arc<dyn ProjectStore>,
    pub events: broadcast::Sender<NodeEvent>,
    pub request: &'a ActiveScanRequest,
    pub baseline: &'a ExchangeDetail,
    pub rate_gate: Option<&'a RequestRateGate>,
    pub cancelled: Option<&'a AtomicBool>,
}

impl ActiveProbeDispatcher<'_> {
    pub async fn send(&self, raw_request: Vec<u8>) -> Result<ProbeDispatch, String> {
        self.send_with_content_length(raw_request, false).await
    }

    /// Recorded URL-encoded POST values can change length when mutated. Replay
    /// updates the one validated Content-Length without rebuilding other bytes.
    pub async fn send_with_content_length(
        &self,
        raw_request: Vec<u8>,
        auto_content_length: bool,
    ) -> Result<ProbeDispatch, String> {
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(ProbeDispatch::Stopped {
                status: CheckCoverageStatus::Incomplete,
                reason: "cancelled".into(),
                outcome: None,
            });
        }
        let pool_manager = global_pool_manager();
        let acquire = pool_manager.acquire_lease(
            self.store.as_ref(),
            &self.request.project_id,
            None,
            &self.baseline.summary.scheme,
            &self.baseline.summary.host,
            self.baseline.summary.port,
            &self.baseline.summary.path,
            true,
        );
        let admission = if let Some(flag) = self.cancelled {
            tokio::select! {
                result = acquire => Some(result),
                _ = async {
                    while !flag.load(Ordering::SeqCst) {
                        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    }
                } => None,
            }
        } else {
            Some(acquire.await)
        };
        let Some(admission) = admission else {
            return Ok(ProbeDispatch::Stopped {
                status: CheckCoverageStatus::Incomplete,
                reason: "cancelled".into(),
                outcome: None,
            });
        };
        let lease = match admission {
            Ok(lease) => lease,
            Err(reason) => {
                return Ok(ProbeDispatch::Stopped {
                    status: CheckCoverageStatus::Incomplete,
                    reason: reason.to_string(),
                    outcome: None,
                });
            }
        };
        if let Some(gate) = self.rate_gate {
            if let Some(flag) = self.cancelled {
                tokio::select! {
                    _ = gate.wait() => {},
                    _ = async {
                        while !flag.load(Ordering::SeqCst) {
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    } => {
                        return Ok(ProbeDispatch::Stopped {
                            status: CheckCoverageStatus::Incomplete,
                            reason: "cancelled during rate wait".into(),
                            outcome: None,
                        });
                    },
                }
            } else {
                gate.wait().await;
            }
        }
        if self
            .cancelled
            .is_some_and(|flag| flag.load(Ordering::SeqCst))
        {
            return Ok(ProbeDispatch::Stopped {
                status: CheckCoverageStatus::Incomplete,
                reason: "cancelled".into(),
                outcome: None,
            });
        }
        let rules = self
            .store
            .list_scope_rules(&self.request.project_id)
            .map_err(|error| error.to_string())?;
        if !is_in_scope(
            &rules,
            &self.baseline.summary.scheme,
            &self.baseline.summary.host,
            self.baseline.summary.port,
            &self.baseline.summary.path,
            false,
        ) {
            return Ok(ProbeDispatch::Stopped {
                status: CheckCoverageStatus::Incomplete,
                reason: "scope revoked".into(),
                outcome: None,
            });
        }
        let outcome = send_raw_request(
            Arc::clone(&self.store),
            self.events.clone(),
            ReplayRequestParams {
                project_id: self.request.project_id.clone(),
                target_host: self.baseline.summary.host.clone(),
                target_port: self.baseline.summary.port,
                use_tls: self.baseline.summary.scheme == "https",
                raw_request,
                auto_content_length,
                source: TrafficSource::Scanner,
                attribution: self.request.attribution.clone(),
                parent_exchange_id: Some(self.baseline.summary.id.clone()),
                run_passive: false,
                connect_ip: None,
                sni_override: None,
                protocol: Default::default(),
                raw_h2_headers: None,
                session_id: None,
                protected_fields: Vec::new(),
            },
        )
        .await;
        if let Some(ref lease) = lease {
            let timed_out = outcome.exchange.failure_stage.contains("timeout")
                || outcome.error_text.to_ascii_lowercase().contains("timeout");
            if matches!(
                pool_manager.record_outcome(
                    self.store.as_ref(),
                    &self.request.project_id,
                    &lease.pool_id,
                    outcome.exchange.status_code,
                    timed_out,
                ),
                PoolOutcomeAction::PauseJob(_)
            ) {
                return Ok(ProbeDispatch::Stopped {
                    status: CheckCoverageStatus::Incomplete,
                    reason: "resource pool paused".into(),
                    outcome: Some(outcome),
                });
            }
        }
        if outcome.raw_response.is_empty() {
            return Ok(ProbeDispatch::Stopped {
                status: CheckCoverageStatus::Error,
                reason: "probe returned no response".into(),
                outcome: Some(outcome),
            });
        }
        Ok(ProbeDispatch::Sent(outcome))
    }
}
