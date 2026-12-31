//! Background workers: the verifier catches tampering without the password.

mod common;

use std::time::Duration;

use common::log::edit_entries;
use common::{PASSWORD, two_records};
use vathidb::signing::Identity;
use vathidb::workers::{self, Verifier, Worker};

#[test]
fn the_verifier_reports_new_records_and_signers() {
    let path = two_records("worker-ok");
    let mut v = Verifier::new(&path);
    assert_eq!(v.run().unwrap(), "ok: 2 records verified, 2 new");
    let mut s = common::open(&path, PASSWORD).unwrap();
    s.trust(&Identity::generate().public()).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"from Pooja").unwrap();
    assert_eq!(
        v.run().unwrap(),
        "ok: 3 records verified, 1 new, 1 new signer(s) added"
    );
}

#[test]
fn the_verifier_catches_a_rollback_and_a_rewrite() {
    let path = two_records("worker-tamper");
    let old = std::fs::read(&path).unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    let pooja = s.owner_identity();
    s.put(&pooja, b"third").unwrap();
    let mut v = Verifier::new(&path);
    v.run().unwrap();

    std::fs::write(&path, &old).unwrap();
    assert!(v.run().unwrap_err().to_string().contains("rollback"));

    let mut v = Verifier::new(&path);
    v.run().unwrap();
    edit_entries(&path, |e| {
        let i = common::log::nth_of(e, "record", 1);
        e[i]["ciphertext"] = "00".into();
    });
    assert!(v.run().is_err());
}

#[test]
fn a_spawned_worker_reports_and_stops() {
    let path = two_records("worker-spawn");
    let handle = workers::spawn(Verifier::new(&path), Duration::from_millis(10));
    let first = handle
        .reports
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    assert_eq!(first.worker, "verifier");
    assert!(first.result.unwrap().starts_with("ok: 2 records"));
    let second = handle
        .reports
        .recv_timeout(Duration::from_secs(10))
        .unwrap();
    assert_eq!(second.result.unwrap(), "ok: 2 records verified, 0 new");
    handle.stop();
}

/// A worker scripted to fail, then succeed, or to panic.
struct Scripted {
    passes: u32,
    panic_on: Option<u32>,
}

impl Worker for Scripted {
    fn name(&self) -> &'static str {
        "scripted"
    }

    fn run(&mut self) -> Result<String, vathidb::VathiDbError> {
        self.passes += 1;
        if self.panic_on == Some(self.passes) {
            panic!("scripted panic for Pooja");
        }
        match self.passes {
            1 => Err(std::io::Error::other("first pass fails").into()),
            n => Ok(format!("pass {n}")),
        }
    }
}

fn next(handle: &workers::Handle) -> Result<String, String> {
    handle
        .reports
        .recv_timeout(Duration::from_secs(10))
        .unwrap()
        .result
}

#[test]
fn a_failed_pass_is_reported_and_the_worker_keeps_running() {
    let w = Scripted {
        passes: 0,
        panic_on: None,
    };
    let handle = workers::spawn(w, Duration::from_millis(5));
    assert!(next(&handle).unwrap_err().contains("first pass fails"));
    assert_eq!(next(&handle).unwrap(), "pass 2");
    handle.stop();
}

#[test]
fn a_panicking_worker_reports_it_and_stops() {
    let w = Scripted {
        passes: 0,
        panic_on: Some(2),
    };
    let handle = workers::spawn(w, Duration::from_millis(5));
    assert!(next(&handle).is_err());
    assert_eq!(next(&handle).unwrap_err(), "worker panicked and stopped");
    assert!(
        handle
            .reports
            .recv_timeout(Duration::from_secs(10))
            .is_err()
    );
    handle.stop();
}

#[test]
fn stopping_does_not_wait_for_the_interval() {
    let w = Scripted {
        passes: 1,
        panic_on: None,
    };
    let handle = workers::spawn(w, Duration::from_secs(3600));
    next(&handle).unwrap();
    let started = std::time::Instant::now();
    handle.stop();
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[test]
fn the_verifier_names_a_signer_that_disappeared() {
    let path = two_records("worker-signer-gone");
    let old = std::fs::read(&path).unwrap();
    let mut v = Verifier::new(&path);
    v.run().unwrap();
    let mut s = common::open(&path, PASSWORD).unwrap();
    let gosika = Identity::generate().public();
    s.trust(&gosika).unwrap();
    drop(s);
    v.run().unwrap();
    std::fs::write(&path, &old).unwrap();
    let msg = v.run().unwrap_err().to_string();
    assert!(msg.contains("disappeared"), "{msg}");
    assert!(
        !msg.contains("anchor") && !msg.contains("record 0"),
        "{msg}"
    );
}
