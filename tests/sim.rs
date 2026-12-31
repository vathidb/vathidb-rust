//! Seeded crash simulation: random workloads on a disk that fails, then a reopen that must show
//! exactly the last acknowledged commit, or an in-flight one, or fail with an explicit error.
//! Rerun one seed with `VATHIDB_SIM_SEED=<n>`; run more with `VATHIDB_SIM_SEEDS=<count>`.

mod common;

use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

use common::sim::{Fault, MemAnchor, SimDisk};
use common::{PASSWORD, tmp};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};
use vathidb::signing::Identity;
use vathidb::{KdfParams, Store, VathiDbError};

const DEFAULT_SEEDS: u64 = 500;
const COLLECTION: &str = "people";

/// What the database should hold.
#[derive(Clone, Debug)]
struct Model {
    password: Vec<u8>,
    puts: Vec<(u64, Vec<u8>)>,
    docs: BTreeMap<String, Vec<u8>>,
    count: u64,
}

impl Model {
    fn new() -> Self {
        Model {
            password: PASSWORD.to_vec(),
            puts: Vec::new(),
            docs: BTreeMap::new(),
            count: 0,
        }
    }

    fn matches(&self, s: &Store) -> bool {
        s.len() as u64 == self.count
            && self
                .puts
                .iter()
                .all(|(id, data)| s.get(*id).is_ok_and(|d| *d == *data))
            && s.keys(COLLECTION) == self.docs.keys().cloned().collect::<Vec<_>>()
            && self
                .docs
                .iter()
                .all(|(k, v)| s.get_doc(COLLECTION, k).is_ok_and(|d| *d == *v))
    }
}

struct Sim {
    disk: SimDisk,
    anchor: MemAnchor,
    path: PathBuf,
}

impl Sim {
    fn open(&self, password: &[u8]) -> Result<Store, VathiDbError> {
        Store::options()
            .kdf(KdfParams::MINIMUM)
            .anchor(self.anchor.clone())
            .storage(self.disk.clone())
            .open(&self.path, password)
    }
}

/// One random change, applied to the store and to a copy of the model.
fn random_op(
    s: &mut Store,
    me: &Identity,
    m: &Model,
    rng: &mut StdRng,
    n: usize,
) -> (Result<(), VathiDbError>, Model) {
    let mut next = m.clone();
    let body = format!("Pooja Gosika {n}").into_bytes();
    let existing = m
        .docs
        .keys()
        .nth(rng.random_range(0..m.docs.len().max(1)))
        .cloned();
    // The model changes even when the store fails, since a failed write may still be on disk.
    let result = match (rng.random_range(0..10), existing) {
        (0..4, _) => {
            next.puts.push((m.count, body.clone()));
            s.put(me, &body).map(drop)
        }
        (4..6, Some(key)) => {
            next.docs.insert(key.clone(), body.clone());
            s.update(me, COLLECTION, &key, &body).map(drop)
        }
        (4..9, _) => {
            let key = format!("pooja-{n}");
            next.docs.insert(key.clone(), body.clone());
            s.insert(me, COLLECTION, &key, &body).map(drop)
        }
        _ => {
            next.password = [PASSWORD, format!("-{n}").as_bytes()].concat();
            return (s.change_password(&next.password), next);
        }
    };
    next.count += 1;
    (result, next)
}

/// The last acknowledged state, and the state of the first failed change if it might be on disk.
fn workload(sim: &Sim, rng: &mut StdRng) -> Result<(Model, Option<Model>), String> {
    let mut acked = Model::new();
    let mut maybe = None;
    let mut s = sim
        .open(&acked.password)
        .map_err(|e| format!("create: {e}"))?;
    let me = s.owner_identity();
    // What the open store holds: a record that reached the file before a failed sync stays.
    let mut current = acked.clone();
    for n in 0..rng.random_range(1..=6) {
        match random_op(&mut s, &me, &current, rng, n) {
            (Ok(()), next) => (acked, current, maybe) = (next.clone(), next, None),
            (Err(_), next) => {
                if s.len() as u64 == next.count && next.count > current.count {
                    current = next.clone();
                }
                maybe.get_or_insert(next);
            }
        }
    }
    Ok((acked, maybe))
}

/// After a match, the next write must repair any torn tail and survive a clean reopen.
fn recovers(sim: &Sim, mut s: Store, m: &Model) -> Result<(), String> {
    let me = s.owner_identity();
    s.put(&me, b"Pooja after the crash")
        .map_err(|e| format!("write after crash: {e}"))?;
    drop(s);
    let s = sim
        .open(&m.password)
        .map_err(|e| format!("reopen after repair: {e}"))?;
    let mut grown = m.clone();
    grown.count += 1;
    if grown.matches(&s) {
        Ok(())
    } else {
        Err("write after crash was lost".into())
    }
}

fn check(sim: &Sim, acked: &Model, maybe: Option<&Model>, flipped: bool) -> Result<(), String> {
    let candidates: Vec<&Model> = std::iter::once(acked).chain(maybe).collect();
    let mut error = None;
    for c in &candidates {
        match sim.open(&c.password) {
            Ok(s) => {
                let same = |m: &&&Model| m.password == c.password && m.matches(&s);
                return match candidates.iter().find(same) {
                    Some(m) => recovers(sim, s, m),
                    None => Err(format!("opened to different data: {} records", s.len())),
                };
            }
            Err(e) => error = Some(e),
        }
    }
    match error {
        Some(VathiDbError::Io(e)) => Err(format!("io error on reopen: {e}")),
        Some(_) if flipped => Ok(()),
        e => Err(format!("reopen failed without damage: {e:?}")),
    }
}

fn run_seed(seed: u64, path: &Path) -> Result<(), String> {
    let mut rng = StdRng::seed_from_u64(seed);
    let sim = Sim {
        disk: SimDisk::default(),
        anchor: MemAnchor::default(),
        path: path.to_path_buf(),
    };
    let fault = if rng.random_bool(0.3) {
        Fault::FailedSync
    } else {
        Fault::PowerLoss
    };
    sim.disk.inject(rng.random_range(1..=20), fault);
    let (acked, maybe) = workload(&sim, &mut rng)?;
    sim.disk.crash(&mut rng);
    let flipped = rng.random_bool(0.1) && sim.disk.flip_bit(path, &mut rng);
    check(&sim, &acked, maybe.as_ref(), flipped).map_err(|e| {
        format!(
            "{e} ({fault:?}, flipped: {flipped}, steps: {})",
            sim.disk.steps()
        )
    })
}

fn env_u64(name: &str) -> Option<u64> {
    std::env::var(name).ok().and_then(|v| v.parse().ok())
}

#[test]
fn every_seed_reopens_to_an_acknowledged_state_or_an_explicit_error() {
    let seeds: Vec<u64> = match env_u64("VATHIDB_SIM_SEED") {
        Some(seed) => vec![seed],
        None => (0..env_u64("VATHIDB_SIM_SEEDS").unwrap_or(DEFAULT_SEEDS)).collect(),
    };
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let failures: Vec<String> = std::thread::scope(|scope| {
        let workers: Vec<_> = (0..threads)
            .map(|t| {
                let mine: Vec<u64> = seeds.iter().copied().skip(t).step_by(threads).collect();
                scope.spawn(move || {
                    // The lock file is real, so each thread gets its own database path.
                    let path = tmp(&format!("sim-{t}"));
                    mine.into_iter()
                        .filter_map(|seed| {
                            let r = catch_unwind(AssertUnwindSafe(|| run_seed(seed, &path)));
                            let r = r.unwrap_or_else(|_| Err("panicked".into()));
                            r.err().map(|e| format!("seed {seed}: {e}"))
                        })
                        .collect::<Vec<_>>()
                })
            })
            .collect();
        workers
            .into_iter()
            .flat_map(|w| w.join().unwrap())
            .collect()
    });
    assert!(
        failures.is_empty(),
        "{} failing seeds:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
