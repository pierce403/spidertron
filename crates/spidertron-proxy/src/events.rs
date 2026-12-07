use crate::intercept::PendingInterceptView;
use crate::quickscan::QuickScanJobRecord;
use serde::{Deserialize, Serialize};
use spidertron_core::pairing::PairingRequestView;
use spidertron_core::updater::UpdateStatusSnapshot;
use spidertron_store::{
    ActionRecord, ExchangeSummary, FindingRecord, FuzzJobRecord, FuzzResultRecord, WsFrameRecord,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", content = "data", rename_all = "snake_case")]
pub enum NodeEvent {
    ExchangeRecorded(ExchangeSummary),
    WsFrameRecorded(WsFrameRecord),
    InterceptQueued(PendingInterceptView),
    InterceptResolved {
        id: String,
        action: String,
    },
    InterceptStateChanged {
        enabled: bool,
    },
    FuzzJobUpdated(FuzzJobRecord),
    FuzzResultRecorded(FuzzResultRecord),
    QuickScanUpdated(QuickScanJobRecord),
    FindingRecorded(FindingRecord),
    ActionRecorded(ActionRecord),
    UpdateStatusChanged(UpdateStatusSnapshot),
    /// An agent asked to pair, or a request was decided, collected or expired. Carries no secret.
    PairingUpdated(PairingRequestView),
    StreamChunk {
        exchange_id: String,
        project_id: String,
        seq: u64,
        bytes_received: usize,
        chunk_preview: String,
        done: bool,
        truncated: bool,
    },
}
