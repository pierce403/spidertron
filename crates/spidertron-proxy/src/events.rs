use crate::intercept::PendingInterceptView;
use serde::{Deserialize, Serialize};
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
    FindingRecorded(FindingRecord),
    ActionRecorded(ActionRecord),
}
