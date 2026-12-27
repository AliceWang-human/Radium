//! One automatic idle inspection per application launch and confirmed stop.
//! This object survives both the renderer and individual core sessions.
use super::*;
#[derive(Default)]
struct State {
    sent: bool,
    live: bool,
    safe: bool,
}
#[derive(Default)]
pub struct IdleChecks(Mutex<State>);
impl IdleChecks {
    pub(super) fn observe(&self, status: &Value) {
        let mut s = self.0.lock().unwrap();
        s.safe = status["state"] == "STOPPED"
            && status["macNetwork"]["edition"] == "release"
            && status["systemProxyActive"] == false
            && status["tunActive"] == false
            && status["systemProxyWaiting"] != true
            && status["coreCleanupPending"] != true
            && status["macStopDeferred"] != true
            && status["proxyRecoveryPending"] != true
            && !restart_required(status);
        if status["state"] == "RUNNING" {
            s.live = true;
        }
        if s.live && s.safe {
            s.live = false;
            s.sent = false;
        }
    }
    pub(super) fn reserve(&self) -> Result<Permit<'_>, String> {
        let s = self.0.lock().unwrap();
        if !s.safe || s.sent {
            return Err("mac_probe_cancelled".into());
        }
        Ok(Permit(s))
    }
}
pub(super) struct Permit<'a>(std::sync::MutexGuard<'a, State>);
impl Permit<'_> {
    pub(super) fn submitted(mut self) {
        self.0.sent = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn one_launch_and_one_verified_stop_survive_renderer_rebuilds() {
        let gate = IdleChecks::default();
        let mut snapshot = json!({"state":"STOPPED","macNetwork":{"edition":"release"},
            "systemProxyActive":false,"tunActive":false});
        gate.observe(&snapshot);
        drop(gate.reserve().unwrap()); // pre-send cancellation
        gate.reserve().unwrap().submitted();
        for _ in 0..3 {
            gate.observe(&snapshot);
            assert!(gate.reserve().is_err());
        }
        gate.observe(&json!({"state":"STARTING"}));
        gate.observe(&snapshot);
        assert!(gate.reserve().is_err());
        gate.observe(&json!({"state":"RUNNING"}));
        snapshot["proxyRecoveryPending"] = json!(true);
        gate.observe(&snapshot);
        assert!(gate.reserve().is_err());
        snapshot["proxyRecoveryPending"] = json!(false);
        gate.observe(&snapshot);
        gate.reserve().unwrap().submitted();
        assert!(gate.reserve().is_err());
    }
}
