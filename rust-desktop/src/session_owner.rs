//! Workers take the session out of the slot before any blocking call. Window
//! callbacks only read the last published view, including during a transition.
use super::{Client, Session};
use std::sync::{Condvar, Mutex};

#[derive(Clone)]
pub(super) struct Published {
    pub client: Client,
    pub generation: u64,
    pub background: bool,
    pub pid: u32,
}

impl Published {
    pub fn info(&self) -> serde_json::Value {
        serde_json::json!({"sessionGeneration": self.generation,
            "mode": if self.background {"background"} else {"stdio"}})
    }
}

#[derive(Default)]
struct Slot {
    live: Option<Session>,
    view: Option<Published>,
    generation: u64,
    ticket: u64,
    owned: bool,
    retired: bool,
    connected_once: bool,
}

#[derive(Default)]
pub(super) struct Owner {
    slot: Mutex<Slot>,
    available: Condvar,
}

pub(super) struct Lease<'a> {
    owner: &'a Owner,
    ticket: u64,
    pub live: Option<Session>,
    pub generation: u64,
    #[cfg(feature = "network")]
    pub connected_once: bool,
}

impl Owner {
    pub fn view(&self) -> Option<Published> {
        self.slot.lock().unwrap().view.clone()
    }
    pub fn is_current(&self, generation: u64) -> bool {
        let slot = self.slot.lock().unwrap();
        !slot.retired && slot.generation == generation
    }
    // Only workers may wait here. An uncontended startup acquires the first lease.
    pub fn acquire(&self) -> Result<Lease<'_>, String> {
        let slot = self.slot.lock().unwrap();
        let mut slot = self
            .available
            .wait_while(slot, |s| s.owned && !s.retired)
            .unwrap();
        if slot.retired {
            return Err("core_session_closed".into());
        }
        slot.owned = true;
        slot.ticket += 1;
        Ok(Lease {
            owner: self,
            ticket: slot.ticket,
            generation: slot.generation,
            live: slot.live.take(),
            #[cfg(feature = "network")]
            connected_once: slot.connected_once,
        })
    }
    pub fn retire(&self) -> Option<Session> {
        let mut slot = self.slot.lock().unwrap();
        slot.retired = true;
        slot.view = None;
        slot.ticket += 1;
        self.available.notify_all();
        slot.live.take()
    }
}
impl Lease<'_> {
    pub fn replace(&mut self) -> u64 {
        self.generation += 1;
        // The old reader must stop publishing before Drop joins its workers.
        self.owner.slot.lock().unwrap().generation = self.generation;
        drop(self.live.take());
        self.generation
    }
}
impl Drop for Lease<'_> {
    fn drop(&mut self) {
        let mut slot = self.owner.slot.lock().unwrap();
        if slot.retired || slot.ticket != self.ticket {
            return;
        }
        slot.view = self.live.as_ref().map(|s| Published {
            client: s.client.clone(),
            pid: s.pid,
            generation: self.generation,
            #[cfg(feature = "network")]
            background: s.background(),
            #[cfg(not(feature = "network"))]
            background: false,
        });
        slot.connected_once |= self.live.is_some();
        slot.live = self.live.take();
        slot.owned = false;
        self.owner.available.notify_one();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reads_do_not_wait_for_work_and_retirement_discards_late_results() {
        let owner = Owner::default();
        let mut lease = owner.acquire().unwrap();
        let old = lease.generation;
        let next = lease.replace();
        assert!(owner.view().is_none());
        assert!(!owner.is_current(old) && owner.is_current(next));
        assert!(owner.retire().is_none());
        drop(lease);
        assert!(!owner.is_current(next));
        assert!(owner.acquire().is_err());
    }
}
