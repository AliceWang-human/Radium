//! Exactly one teardown owner for both halves of a session. Never join workers here.
use super::*;

impl State {
    pub(super) fn close(&self) {
        self.finish(false);
    }

    pub(super) fn transport_lost(&self) {
        self.finish(true);
    }

    fn finish(&self, lost: bool) {
        if self.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        if let Some(writer) = &self.wake_writer {
            // A full queue already wakes the writer. It rechecks closed before writing.
            let _ = writer.try_send(Vec::new());
        }
        let event = {
            let mut emit = self.disconnect.lock().unwrap();
            if lost && self.draining.load(Ordering::Acquire) {
                None
            } else {
                emit.take()
            }
        };
        #[cfg(feature = "network")]
        if let Some(stream) = &self.shutdown_stream {
            // Wake a reader blocked on a separately cloned descriptor.
            let _ = stream.shutdown(std::net::Shutdown::Both);
        }
        let pending = std::mem::take(&mut *self.pending.lock().unwrap());
        for (_, w) in pending {
            let code = if lost {
                commands::lookup(&w.method).lost_reply(CLOSED)
            } else {
                CLOSED
            };
            let _ = w.response.send(Err(code.into()));
        }
        #[cfg(feature = "network")]
        self.mcp.stop();
        if lost && let Some(emit) = event {
            emit("event/coreDisconnected", json!({"message":CLOSED}));
        }
    }

    // A transport failure can race a handoff. Only the failure path resumes
    // the session, so a deliberate detach never schedules a reconnect.
    #[cfg(feature = "network")]
    pub(super) fn resume_after_failure(&self) {
        let event = {
            let mut emit = self.disconnect.lock().unwrap();
            self.draining.store(false, Ordering::Release);
            if self.closed.load(Ordering::Acquire) {
                emit.take()
            } else {
                None
            }
        };
        if let Some(emit) = event {
            emit("event/coreDisconnected", json!({"message":CLOSED}));
        }
    }

    pub(super) fn write_loop(&self, mut input: impl Write, rx: mpsc::Receiver<Vec<u8>>) {
        while let Ok(bytes) = rx.recv() {
            if self.closed.load(Ordering::Acquire) {
                return;
            }
            if input.write_all(&bytes).is_err() {
                self.transport_lost();
                return;
            }
        }
        self.transport_lost();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;
    #[test]
    fn closing_wakes_an_idle_writer_even_with_clients_alive() {
        let (tx, rx) = mpsc::sync_channel(1);
        let state = Arc::new(State {
            wake_writer: Some(tx.clone()),
            ..Default::default()
        });
        let writer = state.clone();
        let (done, wait) = mpsc::channel();
        let handle = thread::spawn(move || {
            writer.write_loop(io::sink(), rx);
            done.send(()).unwrap();
        });
        state.close();
        wait.recv_timeout(Duration::from_secs(2)).unwrap();
        handle.join().unwrap();
        assert!(tx.try_send(vec![1]).is_err());
    }

    struct Broken;
    impl Write for Broken {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_failure_without_eof_finishes_pending_and_notifies_once() {
        let shared = Arc::new(State::default());
        let (events, notified) = mpsc::channel();
        *shared.disconnect.lock().unwrap() = Some(Arc::new(move |name, _| {
            events.send(name.to_owned()).unwrap();
        }));
        let (response, result) = mpsc::channel();
        shared.pending.lock().unwrap().insert(
            8,
            Waiting {
                method: "sync/push".into(),
                response,
            },
        );
        let (send, rx) = mpsc::sync_channel(1);
        send.send(vec![1]).unwrap();
        shared.write_loop(Broken, rx);
        shared.transport_lost();
        assert_eq!(
            result.try_recv().unwrap().unwrap_err().legacy(),
            "operation_outcome_unknown"
        );
        assert_eq!(notified.try_recv().unwrap(), "event/coreDisconnected");
        assert!(notified.try_recv().is_err());
        assert!(shared.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn reader_and_writer_loss_settle_every_caller_exactly_once() {
        let shared = Arc::new(State::default());
        let (events, notified) = mpsc::channel();
        *shared.disconnect.lock().unwrap() = Some(Arc::new(move |name, _| {
            events.send(name.to_owned()).unwrap();
        }));
        let mut results = Vec::new();
        for (index, method) in [
            "profile/select",
            "policy/select",
            "ruleset/save",
            "subscription/refresh",
            "sync/push",
            "settings/update",
            "state/get",
        ]
        .into_iter()
        .enumerate()
        {
            let (response, result) = mpsc::channel();
            shared.pending.lock().unwrap().insert(
                index as u64,
                Waiting {
                    method: method.into(),
                    response,
                },
            );
            results.push((method, result));
        }
        let start = std::sync::Barrier::new(2);
        std::thread::scope(|scope| {
            scope.spawn(|| {
                start.wait();
                shared.transport_lost();
            });
            scope.spawn(|| {
                start.wait();
                shared.transport_lost();
            });
        });
        for (method, result) in results {
            let expected = if method == "state/get" {
                CLOSED
            } else {
                "operation_outcome_unknown"
            };
            assert_eq!(
                result.try_recv().unwrap().unwrap_err().legacy(),
                expected,
                "{method}"
            );
            assert!(matches!(
                result.try_recv(),
                Err(mpsc::TryRecvError::Disconnected)
            ));
        }
        assert_eq!(notified.try_recv().unwrap(), "event/coreDisconnected");
        assert!(notified.try_recv().is_err());
        assert!(shared.pending.lock().unwrap().is_empty());
    }

    #[test]
    fn full_is_recoverable_but_receiver_loss_is_terminal() {
        let shared = Arc::new(State::default());
        let (send, rx) = mpsc::sync_channel(1);
        send.send(Vec::new()).unwrap();
        let c = Client { shared, send };
        assert_eq!(
            c.request("state/get", json!({})).unwrap_err(),
            "core_queue_full"
        );
        assert_eq!(
            c.request("settings/update", json!({})).unwrap_err(),
            "core_queue_full"
        );
        assert_eq!(c.shared.work_version.load(Ordering::Acquire), 0);
        assert!(!c.closed());
        drop(rx);
        assert_eq!(c.request("state/get", json!({})).unwrap_err(), CLOSED);
        assert!(c.closed());
    }
}
