//! Crafted page files and proofs: shared nodes and deep nesting are refused, not followed.

use std::collections::BTreeMap;
use std::ops::Bound;
use std::time::Instant;

use sha2::{Digest, Sha256};
use vathidb::btree::{BTree, DiskTree, Proof};

fn leaf_hash(keys: &[Vec<u8>], vals: &[u64]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([0]);
    h.update((keys.len() as u32).to_be_bytes());
    for (k, v) in keys.iter().zip(vals) {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
        h.update(v.to_be_bytes());
    }
    h.finalize().into()
}

fn internal_hash(keys: &[Vec<u8>], kids: &[[u8; 32]]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1]);
    h.update((keys.len() as u32).to_be_bytes());
    for k in keys {
        h.update((k.len() as u32).to_be_bytes());
        h.update(k);
    }
    for c in kids {
        h.update(c);
    }
    h.finalize().into()
}

struct Pages(Vec<u8>);

impl Pages {
    fn node(&mut self, body: Vec<u8>, hash: [u8; 32]) -> (u64, [u8; 32]) {
        let at = self.0.len() as u64;
        self.0.extend((body.len() as u32).to_be_bytes());
        self.0.extend(body);
        (at, hash)
    }
    fn leaf(&mut self, key: &[u8], val: u64) -> (u64, [u8; 32]) {
        let mut b = vec![0];
        b.extend(1u32.to_be_bytes());
        b.extend((key.len() as u32).to_be_bytes());
        b.extend(key);
        b.extend(val.to_be_bytes());
        self.node(b, leaf_hash(&[key.to_vec()], &[val]))
    }
    fn inner(&mut self, kids: [(u64, [u8; 32]); 2]) -> (u64, [u8; 32]) {
        let mut b = vec![1];
        b.extend(1u32.to_be_bytes());
        b.extend(1u32.to_be_bytes());
        b.push(b'm');
        for (at, h) in kids {
            b.extend(at.to_be_bytes());
            b.extend(h);
        }
        self.node(b, internal_hash(&[b"m".to_vec()], &[kids[0].1, kids[1].1]))
    }
    fn finish(mut self, root: (u64, [u8; 32]), name: &str) -> (DiskTree, usize) {
        self.0.extend(root.0.to_be_bytes());
        self.0.extend(root.1);
        self.0.extend(0u64.to_be_bytes());
        let size = self.0.len() as u64 + 16;
        self.0.extend(size.to_be_bytes());
        self.0.extend(b"VATHIEND");
        let path = std::env::temp_dir().join(format!("{name}-{}", std::process::id()));
        std::fs::write(&path, &self.0).unwrap();
        let tree = DiskTree::open(&path).unwrap();
        let _ = std::fs::remove_file(path);
        (tree, self.0.len())
    }
}

/// A page file of `levels` levels where both children of every inner node are the same pair.
fn shared(levels: usize) -> (DiskTree, usize) {
    let mut p = Pages(b"VATHIBT2".to_vec());
    let mut level = [p.leaf(b"a", 1), p.leaf(b"z", 2)];
    for _ in 0..levels {
        level = [p.inner(level), p.inner(level)];
    }
    let root = p.inner(level);
    p.finish(root, &format!("pooja-shared-{levels}"))
}

#[test]
fn range_on_a_crafted_file_with_shared_nodes_takes_time_exponential_in_its_size() {
    let mut times = Vec::new();
    for levels in [12, 14, 16, 18] {
        let (tree, size) = shared(levels);
        let t = Instant::now();
        let r = tree.range(Bound::Unbounded, Bound::Unbounded);
        let ms = t.elapsed().as_millis();
        println!(
            "levels {levels}: file {size} bytes, range took {ms} ms, result ok={}",
            r.is_ok()
        );
        times.push((size, ms));
    }
    let (size, ms) = times[times.len() - 1];
    // A 40-level file is about 4 KB; at 4x per 2 levels it would take years.
    assert!(
        ms < 50,
        "a {size}-byte file took {ms} ms to answer one range"
    );
}

/// Builds a proof nested `depth` levels deep, then checks it.
fn deep_proof(depth: usize) -> bool {
    let mut p = Proof::Leaf {
        keys: vec![b"Pooja".to_vec()],
        vals: vec![1],
    };
    for _ in 0..depth {
        p = Proof::Internal {
            keys: vec![b"m".to_vec()],
            children: vec![p, Proof::Hash([0; 32])],
        };
    }
    let r = p.verify(&[0; 32], Bound::Unbounded, Bound::Unbounded);
    std::mem::forget(p);
    r.is_ok()
}

#[test]
fn a_deep_proof_crashes_its_verifier_instead_of_being_refused() {
    if std::env::var("VATHIDB_DEEP_PROOF").is_ok() {
        deep_proof(1_000_000);
        return;
    }
    let me = std::env::current_exe().unwrap();
    let out = std::process::Command::new(me)
        .args([
            "--exact",
            "a_deep_proof_crashes_its_verifier_instead_of_being_refused",
            "--nocapture",
        ])
        .env("VATHIDB_DEEP_PROOF", "1")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    println!(
        "child status {:?}; stderr has overflow: {}",
        out.status,
        err.contains("overflow")
    );
    assert!(
        out.status.success(),
        "verifying a deep proof killed the process: {err}"
    );
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn bound(r: &mut Rng, k: Vec<u8>) -> Bound<Vec<u8>> {
    match r.next() % 3 {
        0 => Bound::Unbounded,
        1 => Bound::Included(k),
        _ => Bound::Excluded(k),
    }
}

fn as_ref(b: &Bound<Vec<u8>>) -> Bound<&[u8]> {
    b.as_ref().map(Vec::as_slice)
}

fn in_range(k: &[u8], s: &Bound<Vec<u8>>, e: &Bound<Vec<u8>>) -> bool {
    (match s {
        Bound::Included(x) => k >= x.as_slice(),
        Bound::Excluded(x) => k > x.as_slice(),
        Bound::Unbounded => true,
    }) && match e {
        Bound::Included(x) => k <= x.as_slice(),
        Bound::Excluded(x) => k < x.as_slice(),
        Bound::Unbounded => true,
    }
}

#[test]
fn random_operations_match_a_reference_map() {
    let dir = std::env::temp_dir().join(format!("pooja-btree-diff-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    for (seed, order) in [(1u64, 3usize), (2, 4), (3, 5), (4, 7), (5, 64)] {
        let mut r = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let mut t = BTree::new(order);
        let mut m = BTreeMap::new();
        for step in 0..6000 {
            let k: Vec<u8> = (0..(r.next() % 3)).map(|_| (r.next() % 6) as u8).collect();
            if r.next().is_multiple_of(3) {
                assert_eq!(
                    t.remove(&k),
                    m.remove(&k),
                    "remove {k:?} order {order} step {step}"
                );
            } else {
                let v = r.next();
                assert_eq!(t.insert(&k, v), m.insert(k.clone(), v));
            }
            t.check_invariants().unwrap();
            assert_eq!(t.len(), m.len());
            if step % 50 == 0 {
                let n = r.next() % 3;
                let kb: Vec<u8> = (0..n).map(|_| (r.next() % 6) as u8).collect();
                let s = bound(&mut r, kb);
                let n = r.next() % 3;
                let kb: Vec<u8> = (0..n).map(|_| (r.next() % 6) as u8).collect();
                let e = bound(&mut r, kb);
                let want: Vec<_> = m
                    .iter()
                    .filter(|(k, _)| in_range(k, &s, &e))
                    .map(|(k, v)| (k.clone(), *v))
                    .collect();
                let got: Vec<_> = t
                    .range(as_ref(&s), as_ref(&e))
                    .map(|(k, v)| (k.to_vec(), v))
                    .collect();
                assert_eq!(got, want, "range {s:?}..{e:?} order {order}");
                let root = t.root_hash();
                let proven = t
                    .prove(as_ref(&s), as_ref(&e))
                    .verify(&root, as_ref(&s), as_ref(&e))
                    .unwrap();
                assert_eq!(proven, want);
                let path = dir.join("pages");
                let w = t.write_pages(&path).unwrap();
                assert_eq!(w, root);
                let d = DiskTree::open_expecting(&path, &root).unwrap();
                assert_eq!(d.len().unwrap() as usize, m.len());
                assert_eq!(d.range(as_ref(&s), as_ref(&e)).unwrap(), want);
                assert_eq!(d.get(&k).unwrap(), m.get(&k).copied());
                assert_eq!(d.is_empty().unwrap(), m.is_empty());
            }
        }
    }
    let _ = std::fs::remove_dir_all(dir);
}
