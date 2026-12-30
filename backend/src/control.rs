use std::collections::HashMap;

use serde::{Deserialize, Serialize};

use crate::logring::Entry as LogEntry;

pub const PATH_ENROLL: &str = "/api/control/enroll";
pub const PATH_PULL: &str = "/api/control/pull";
pub const PATH_EVENTS: &str = "/api/control/events";

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub token: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct EnrollResponse {
    #[serde(default)]
    pub credential: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PullRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub credential: String,
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TrafficBytesPayload {
    #[serde(default)]
    pub up: u64,
    #[serde(default)]
    pub down: u64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct EventsRequest {
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub credential: String,
    #[serde(default)]
    pub applied_revision: i64,
    #[serde(default)]
    pub error: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub software_version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub software_commit: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub traffic: Option<HashMap<String, TrafficBytesPayload>>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub traffic_epoch: String,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub traffic_seq: u64,
    #[serde(default)]
    pub logs: Vec<LogEntry>,
    /// Mapping ids whose listener could not be bound on this node (isolated failures).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub failed_mappings: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_facts: Option<crate::sysmetrics::HostFacts>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_metrics: Option<crate::sysmetrics::HostMetrics>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct EventsResponse {
    #[serde(default)]
    pub revision: i64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub refresh: bool,
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub report_interval_ms: u64,
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

fn is_false(v: &bool) -> bool {
    !*v
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_wire_schema_omits_default_telemetry_and_tolerates_unknown_fields() {
        let req = EventsRequest {
            node_id: "node-1".to_string(),
            credential: "cred-1".to_string(),
            applied_revision: 7,
            ..Default::default()
        };
        let req_json = serde_json::to_string(&req).unwrap();
        assert!(!req_json.contains("host_facts"));
        assert!(!req_json.contains("host_metrics"));

        let future_req: EventsRequest = serde_json::from_str(
            r#"{"node_id":"node-1","credential":"cred-1","applied_revision":7,"future_field":123}"#,
        )
        .unwrap();
        assert_eq!(future_req.node_id, "node-1");
        assert_eq!(future_req.applied_revision, 7);

        let resp_zero = EventsResponse {
            revision: 7,
            refresh: false,
            report_interval_ms: 0,
        };
        let resp_zero_json = serde_json::to_string(&resp_zero).unwrap();
        assert!(!resp_zero_json.contains("report_interval_ms"));

        let future_resp: EventsResponse = serde_json::from_str(
            r#"{"revision":9,"refresh":true,"report_interval_ms":3000,"future_hint":"ok"}"#,
        )
        .unwrap();
        assert_eq!(future_resp.revision, 9);
        assert!(future_resp.refresh);
        assert_eq!(future_resp.report_interval_ms, 3000);
    }
}
