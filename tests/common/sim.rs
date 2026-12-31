//! A simulated disk that loses, tears and damages writes on demand, driven by a seeded generator.

use std::collections::HashMap;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use rand::RngExt;
use rand::rngs::StdRng;
use vathidb::store::Storage;
use vathidb::{Anchor, VathiDbError};

/// What goes wrong at the chosen step.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Fault {
    /// That operation and every later one fails until the crash.
    PowerLoss,
    /// The first sync at or after that step fails; nothing it covered becomes durable.
    FailedSync,
}

#[derive(Clone)]
enum Change {
    At(u64, Vec<u8>),
    Len(u64),
}

#[derive(Default)]
struct File {
    synced: Vec<u8>,
    data: Vec<u8>,
    pending: Vec<Change>,
}

#[derive(Default)]
struct State {
    files: Vec<File>,
    names: HashMap<PathBuf, usize>,
    synced_names: HashMap<PathBuf, usize>,
    step: u64,
    fault: Option<(u64, Fault)>,
    dead: bool,
}

/// Tracks written versus synced bytes for every file and directory entry.
#[derive(Clone, Default)]
pub struct SimDisk(Arc<Mutex<State>>);

fn sim_error(what: &str) -> io::Error {
    io::Error::other(format!("simulated {what}"))
}

fn apply(data: &mut Vec<u8>, change: &Change) {
    match change {
        Change::At(offset, bytes) => {
            let start = *offset as usize;
            if data.len() < start + bytes.len() {
                data.resize(start + bytes.len(), 0);
            }
            data[start..start + bytes.len()].copy_from_slice(bytes);
        }
        Change::Len(len) => data.resize(*len as usize, 0),
    }
}

impl State {
    /// Count one mutating operation and decide whether it fails.
    fn tick(&mut self, is_sync: bool) -> io::Result<()> {
        self.step += 1;
        if self.dead {
            return Err(sim_error("power loss"));
        }
        match self.fault {
            Some((at, Fault::PowerLoss)) if self.step >= at => {
                self.dead = true;
                Err(sim_error("power loss"))
            }
            Some((at, Fault::FailedSync)) if is_sync && self.step >= at => {
                self.fault = None;
                Err(sim_error("failed sync"))
            }
            _ => Ok(()),
        }
    }

    fn file(&mut self, path: &Path) -> io::Result<&mut File> {
        let id = *self.names.get(path).ok_or(io::ErrorKind::NotFound)?;
        Ok(&mut self.files[id])
    }

    fn change(&mut self, path: &Path, change: Change) -> io::Result<()> {
        self.tick(false)?;
        let f = self.file(path)?;
        apply(&mut f.data, &change);
        f.pending.push(change);
        Ok(())
    }
}

impl SimDisk {
    /// Make the operation at `step` (counted from 1) fail this way.
    pub fn inject(&self, step: u64, fault: Fault) {
        self.0.lock().unwrap().fault = Some((step, fault));
    }

    /// Mutating operations so far.
    pub fn steps(&self) -> u64 {
        self.0.lock().unwrap().step
    }

    /// Lose power: renames since the last directory sync are undone, and each file keeps its
    /// synced bytes plus a random prefix of its unsynced writes, the last one possibly torn.
    pub fn crash(&self, rng: &mut StdRng) {
        let mut s = self.0.lock().unwrap();
        s.names = s.synced_names.clone();
        for f in &mut s.files {
            let keep = rng.random_range(0..=f.pending.len());
            let mut data = std::mem::take(&mut f.synced);
            for (i, change) in f.pending.drain(..keep).enumerate() {
                match change {
                    Change::At(at, bytes) if i + 1 == keep && rng.random_bool(0.5) => {
                        let torn = rng.random_range(0..=bytes.len());
                        apply(&mut data, &Change::At(at, bytes[..torn].to_vec()));
                    }
                    change => apply(&mut data, &change),
                }
            }
            f.pending.clear();
            f.synced = data.clone();
            f.data = data;
        }
        s.fault = None;
        s.dead = false;
    }

    /// Flip one random bit in the synced contents of the file at `path`, if it has any.
    pub fn flip_bit(&self, path: &Path, rng: &mut StdRng) -> bool {
        let mut s = self.0.lock().unwrap();
        let Ok(f) = s.file(path) else { return false };
        if f.synced.is_empty() {
            return false;
        }
        let at = rng.random_range(0..f.synced.len());
        f.synced[at] ^= 1 << rng.random_range(0..8);
        f.data = f.synced.clone();
        true
    }
}

impl Storage for SimDisk {
    fn read(&self, path: &Path) -> io::Result<Vec<u8>> {
        Ok(self.0.lock().unwrap().file(path)?.data.clone())
    }

    fn size(&self, path: &Path) -> io::Result<Option<u64>> {
        Ok(self.read(path).ok().map(|d| d.len() as u64))
    }

    fn write_at(&self, path: &Path, offset: u64, bytes: &[u8]) -> io::Result<()> {
        self.0
            .lock()
            .unwrap()
            .change(path, Change::At(offset, bytes.to_vec()))
    }

    fn set_len(&self, path: &Path, len: u64) -> io::Result<()> {
        self.0.lock().unwrap().change(path, Change::Len(len))
    }

    fn sync_data(&self, path: &Path) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.tick(true)?;
        let f = s.file(path)?;
        f.synced = f.data.clone();
        f.pending.clear();
        Ok(())
    }

    fn create(&self, path: &Path, bytes: &[u8]) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.tick(true)?;
        s.files.push(File {
            synced: bytes.to_vec(),
            data: bytes.to_vec(),
            pending: Vec::new(),
        });
        let id = s.files.len() - 1;
        s.names.insert(path.to_path_buf(), id);
        Ok(())
    }

    fn sync_parent(&self, _: &Path) -> io::Result<()> {
        let mut s = self.0.lock().unwrap();
        s.tick(false)?;
        s.synced_names = s.names.clone();
        Ok(())
    }
}

/// Anchors kept in memory, which survive simulated crashes.
#[derive(Clone, Default)]
pub struct MemAnchor(Arc<Mutex<HashMap<Vec<u8>, String>>>);

impl Anchor for MemAnchor {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        Ok(self.0.lock().unwrap().get(salt).cloned())
    }

    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        self.0
            .lock()
            .unwrap()
            .insert(salt.to_vec(), data.to_string());
        Ok(())
    }
}

/// How many of the next calls of one kind fail.
#[derive(Clone, Default)]
pub struct Fails(Arc<AtomicU32>);

impl Fails {
    pub fn next(&self, n: u32) {
        self.0.store(n, Ordering::SeqCst);
    }
    pub fn check(&self) -> io::Result<()> {
        let left = self.0.load(Ordering::SeqCst);
        if left == 0 {
            return Ok(());
        }
        self.0.store(left - 1, Ordering::SeqCst);
        Err(io::Error::other("injected"))
    }
}
