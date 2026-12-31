//! Background workers: jobs that run on their own thread, on an interval, beside the database.

mod backup;
mod backup_files;
mod drill;
mod health;
mod keys;
mod lineage;
mod memory;
mod restore;
mod signers;
mod verifier;

pub use backup::{BACKUP_EXT, Backup};
pub use backup_files::backups;
pub use drill::{DEFAULT_ROUNDS, TamperDrill};
pub use health::Health;
pub use keys::KeyKeeper;
pub use restore::RestoreTester;
pub use signers::SignerWatch;
pub use verifier::Verifier;

use std::panic::{self, AssertUnwindSafe};
use std::sync::mpsc::{self, Receiver, RecvTimeoutError, Sender};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::VathiDbError;

/// One background job. `run` does one pass and says what it found.
pub trait Worker: Send + 'static {
    /// Short name shown in reports.
    fn name(&self) -> &'static str;
    /// Do one pass; `Err` means something is wrong with the database, not with the worker.
    fn run(&mut self) -> Result<String, VathiDbError>;
}

/// The outcome of one pass of one worker.
#[derive(Debug)]
pub struct Report {
    /// Which worker ran.
    pub worker: &'static str,
    /// What it found, or what is wrong.
    pub result: Result<String, String>,
}

/// A running worker; dropping it stops the worker and waits for its thread.
pub struct Handle {
    stop: Option<Sender<()>>,
    thread: Option<JoinHandle<()>>,
    /// One report per pass.
    pub reports: Receiver<Report>,
}

/// Run `worker` now and then every `interval`, until the handle is stopped or dropped.
pub fn spawn(mut worker: impl Worker, interval: Duration) -> Handle {
    let (stop_tx, stop_rx) = mpsc::channel();
    let (report_tx, reports) = mpsc::channel();
    let thread = thread::spawn(move || {
        loop {
            // A panicking worker reports it and stops, instead of its thread dying silently.
            let pass = panic::catch_unwind(AssertUnwindSafe(|| worker.run()));
            let crashed = pass.is_err();
            let result = match pass {
                Ok(r) => r.map_err(|e| e.to_string()),
                Err(_) => Err("worker panicked and stopped".into()),
            };
            if report_tx
                .send(Report {
                    worker: worker.name(),
                    result,
                })
                .is_err()
                || crashed
            {
                return;
            }
            match stop_rx.recv_timeout(interval) {
                Err(RecvTimeoutError::Timeout) => continue,
                _ => return,
            }
        }
    });
    Handle {
        stop: Some(stop_tx),
        thread: Some(thread),
        reports,
    }
}

impl Handle {
    /// Stop the worker after its current pass and wait for it.
    pub fn stop(mut self) {
        self.shutdown();
    }

    fn shutdown(&mut self) {
        drop(self.stop.take());
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        self.shutdown();
    }
}
