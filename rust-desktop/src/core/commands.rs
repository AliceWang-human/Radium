//! Wire policy for the macOS desktop. A private call can be issued by its
//! native owner only. The desktop handler still verifies the window, parameters,
//! user-visible authorization and the restricted smoke-test theme override.
use std::time::Duration;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Access {
    Smoke,       // also available to the isolated test window
    Interactive, // Lab and network desktops, outside smoke tests
    Network,     // privileged operations in the network edition only
    Private,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Effect {
    Read,
    Control, // channel-local subscription, cancellation or lifecycle signal
    Change,
    Tracked, // retained by the core, recover by id on the same instance
}

pub(super) struct Policy {
    access: Access,
    effect: Effect,
    pub(super) deadline: Duration,
    trial: bool,
}

impl Policy {
    pub(super) fn changes_state(&self) -> bool {
        matches!(self.effect, Effect::Change | Effect::Tracked)
    }

    // Use only after submission. Admission errors (including a full queue)
    // are conclusive. A dropped acknowledgement is not evidence of a rollback.
    pub(super) fn lost_reply(&self, fallback: &'static str) -> &'static str {
        if self.changes_state() {
            "operation_outcome_unknown"
        } else {
            fallback
        }
    }
}

pub fn allowed(method: &str, test: bool) -> bool {
    match lookup(method).access {
        Access::Smoke => true,
        Access::Interactive => !test,
        Access::Network => cfg!(feature = "network") && !test,
        Access::Private => false,
    }
}

pub fn during_trial(method: &str) -> bool {
    lookup(method).trial
}

pub(super) fn lookup(method: &str) -> Policy {
    use Access::*;
    use Effect::*;
    const STOP: u64 = if cfg!(feature = "network") { 65 } else { 35 };
    // Access, side effects, wait budget in seconds, allowed during a trial boot.
    let (access, effect, seconds, trial) = match method {
        "apps/bundles" => (Interactive, Read, 35, false),
        "apps/installed" => (Interactive, Read, 35, false),
        "apps/running" => (Interactive, Read, 35, false),
        "apps/syncLocalTool" => (Interactive, Change, 35, false),
        "auth" => (Private, Control, 6, false),
        "dashboard/open" => (Private, Read, 12, false),
        "backup/export" => (Private, Read, 35, false),
        "backup/import" => (Private, Tracked, 100, false),
        "backup/preview" => (Private, Read, 35, false),
        "config/undo" => (Smoke, Change, 35, false),
        "connections/close" => (Interactive, Change, 35, false),
        "connections/closeAll" => (Interactive, Change, 35, false),
        "connections/list" => (Smoke, Read, 35, true),
        "core/cancelBackground" => (Private, Control, 6, false),
        "core/checkConfig" => (Smoke, Read, 35, false),
        "core/exitBackground" => (Private, Control, STOP, false),
        "core/freezeWrites" => (Private, Control, 35, false),
        "core/powerEvent" => (Private, Control, 35, false),
        "core/prepareBackground" => (Private, Control, 6, false),
        "core/previewConfig" => (Smoke, Read, 35, false),
        "core/reclaimSystemProxy" => (Interactive, Change, 35, false),
        "core/resetNetwork" => (Interactive, Change, 12, false),
        "core/reload" => (Interactive, Change, 35, false),
        "core/start" => (Interactive, Change, 35, false),
        "core/stop" => (Interactive, Change, STOP, false),
        "core/thawWrites" => (Private, Control, 35, false),
        "egress/inspect" => (Interactive, Read, 35, false),
        "group/activate" => (Smoke, Change, 35, false),
        "group/delete" => (Smoke, Change, 35, false),
        "group/edit" => (Smoke, Change, 35, false),
        "group/save" => (Smoke, Change, 35, false),
        "import/text" => (Interactive, Change, 35, false),
        "localPort/check" => (Interactive, Read, 35, false),
        "localPort/forgetTool" => (Interactive, Change, 35, false),
        "localPort/suggest" => (Interactive, Read, 35, false),
        "localPort/tools" => (Smoke, Read, 35, true),
        "logs/clear" => (Smoke, Change, 35, false),
        "logs/recent" => (Smoke, Read, 35, true),
        "logs/setStream" => (Smoke, Control, 35, true),
        "operation/ack" => (Interactive, Control, 35, true),
        "operation/cancel" => (Interactive, Control, 35, false),
        "operation/get" => (Interactive, Read, 35, true),
        "operation/list" => (Interactive, Read, 35, true),
        "ping" => (Private, Read, 10, false),
        "policy/applyTemplate" => (Smoke, Change, 35, false),
        "policy/delete" => (Smoke, Change, 35, false),
        "policy/list" => (Smoke, Read, 35, true),
        "policy/reorder" => (Smoke, Change, 35, false),
        "policy/runtimeGroups" => (Smoke, Read, 35, true),
        "policy/save" => (Smoke, Change, 35, false),
        "policy/select" => (Smoke, Change, 35, false),
        "policy/testGroup" => (Interactive, Change, 100, false),
        "privilege/install" => (Network, Change, 150, false),
        "privilege/status" => (Smoke, Read, 35, true),
        "privilege/uninstall" => (Network, Change, 150, false),
        "profile/delete" => (Smoke, Change, 35, false),
        "profile/exportLink" => (Smoke, Read, 35, false),
        "profile/save" => (Smoke, Change, 35, false),
        "profile/select" => (Smoke, Change, 35, false),
        "profiles/clearLatencies" => (Smoke, Change, 35, false),
        "profiles/deduplicate" => (Smoke, Change, 35, false),
        "profiles/deleteTimedOut" => (Smoke, Change, 35, false),
        "profiles/exportLinks" => (Smoke, Read, 35, false),
        "profiles/resetTraffic" => (Smoke, Change, 35, false),
        "routingProfile/delete" => (Smoke, Change, 35, false),
        "routingProfile/duplicate" => (Smoke, Change, 35, false),
        "routingProfile/save" => (Smoke, Change, 35, false),
        "routingProfile/select" => (Smoke, Change, 35, false),
        "rule/delete" => (Smoke, Change, 35, false),
        "rule/resetDefaults" => (Smoke, Change, 35, false),
        "rule/save" => (Smoke, Change, 35, false),
        "rule/explain" => (Smoke, Read, 35, false),
        "rule/swapOrder" => (Smoke, Change, 35, false),
        "ruleset/delete" => (Interactive, Change, 35, false),
        "ruleset/list" => (Smoke, Read, 35, true),
        "ruleset/save" => (Interactive, Change, 100, false),
        "ruleset/update" => (Interactive, Change, 100, false),
        "ruleset/updateAll" => (Interactive, Tracked, 100, false),
        "settings/preview" => (Smoke, Read, 12, false),
        "config/activity" => (Smoke, Read, 12, false),
        "settings/update" => (Interactive, Change, 35, false),
        "state/get" => (Smoke, Read, 35, true),
        "subscription/add" => (Interactive, Change, 100, false),
        "subscription/importRaw" => (Interactive, Change, 35, false),
        "subscription/refresh" => (Interactive, Change, 100, false),
        "subscription/refreshAll" => (Interactive, Tracked, 100, false),
        "sync/inspect" => (Interactive, Read, 100, false),
        "sync/pull" => (Interactive, Tracked, 100, false),
        "sync/push" => (Interactive, Tracked, 100, false),
        "sync/test" => (Interactive, Change, 100, false),
        "tailscale/logout" => (Interactive, Change, 35, false),
        "tailscale/ping" => (Interactive, Read, 35, false),
        "tailscale/setExitNode" => (Interactive, Change, 35, false),
        "tailscale/status" => (Smoke, Read, 35, true),
        "traffic/reset" => (Smoke, Change, 35, false),
        "traffic/stats" => (Smoke, Read, 35, true),
        "urltest/batch" => (Interactive, Change, 100, false),
        "urltest/cancel" => (Smoke, Control, 35, false),
        _ => (Private, Control, 35, false),
    };
    Policy {
        access,
        effect,
        deadline: Duration::from_secs(seconds),
        trial,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_submitted_changes_report_uncertain_results() {
        for cmd in [
            "profile/select",
            "ruleset/delete",
            "settings/update",
            "sync/test",
            "sync/push",
            "sync/pull",
            "subscription/refreshAll",
            "core/start",
            "backup/import",
        ] {
            assert_eq!(
                lookup(cmd).lost_reply("timeout"),
                "operation_outcome_unknown"
            );
            assert!(!during_trial(cmd));
        }
        for cmd in [
            "state/get",
            "operation/get",
            "logs/setStream",
            "connections/list",
        ] {
            assert_eq!(lookup(cmd).lost_reply("timeout"), "timeout");
            assert!(during_trial(cmd));
        }
        for cmd in [
            "absent",
            "dashboard/open",
            "network",
            "core/freezeWrites",
            "core/thawWrites",
            "backup/import",
            "operation/start",
        ] {
            assert!(!allowed(cmd, false) && !allowed(cmd, true) && !during_trial(cmd));
        }
        assert_eq!(lookup("sync/push").deadline.as_secs(), 100);
        assert_eq!(
            lookup("core/stop").deadline.as_secs(),
            if cfg!(feature = "network") { 65 } else { 35 }
        );
        assert_eq!(lookup("state/get").deadline.as_secs(), 35);
    }
}
