use super::*;

fn records(n: usize) -> Vec<[u8; 32]> {
    (0..n)
        .map(|i| hash(&[b"Pooja", &i.to_le_bytes()]))
        .collect()
}

fn leaves(records: &[[u8; 32]]) -> Vec<[u8; 32]> {
    records.iter().map(leaf).collect()
}

#[test]
fn the_frontier_root_matches_the_full_root() {
    let recs = records(70);
    let mut f = Frontier::default();
    assert_eq!(f.root(), root(&[]));
    for n in 1..=recs.len() {
        f.push(&recs[n - 1]);
        assert_eq!(f.root(), root(&leaves(&recs[..n])), "size {n}");
        let again = Frontier::from_peaks(f.count(), f.peaks().to_vec(), f.last()).unwrap();
        assert_eq!(again, f);
    }
}

#[test]
fn every_inclusion_proof_verifies_and_a_wrong_one_does_not() {
    for n in 1..40 {
        let recs = records(n);
        let l = leaves(&recs);
        let r = root(&l);
        for i in 0..n {
            let p = prove_inclusion(&l, i).unwrap();
            let at = (i as u64, n as u64);
            assert!(verify_inclusion(&recs[i], &p, at, &r), "size {n} index {i}");
            assert!(!verify_inclusion(&recs[(i + 1) % n], &p, at, &r) || n == 1);
            let mut moved = p.clone();
            moved.index = (moved.index + 1) % moved.size;
            assert!(!verify_inclusion(&recs[i], &moved, at, &r) || n == 1);
            let to = (moved.index, moved.size);
            assert!(!verify_inclusion(&recs[i], &moved, to, &r) || n == 1);
            if let Some(first) = p.path.first() {
                let mut bad = p.clone();
                bad.path[0] = node(first, first);
                assert!(!verify_inclusion(&recs[i], &bad, at, &r));
            }
        }
        assert!(prove_inclusion(&l, n).is_none());
    }
}

#[test]
fn every_consistency_proof_verifies_and_a_rewrite_does_not() {
    for n in 1..34 {
        let recs = records(n);
        let l = leaves(&recs);
        let new_root = root(&l);
        for m in 0..=n {
            let p = prove_consistency(&l, m).unwrap();
            let old_root = root(&l[..m]);
            let (m64, n64) = (m as u64, n as u64);
            assert!(
                verify_consistency(&p, (m64, &old_root), (n64, &new_root)),
                "{m} -> {n}"
            );
            if m > 0 && m < n {
                let mut changed = l[..m].to_vec();
                changed[0] = leaf(&hash(&[b"Gosika"]));
                assert!(!verify_consistency(
                    &p,
                    (m64, &root(&changed)),
                    (n64, &new_root)
                ));
                assert!(!verify_consistency(
                    &p,
                    (m64, &old_root),
                    (n64, &root(&l[..n - 1]))
                ));
            }
        }
    }
}

#[test]
fn a_leaf_cannot_pass_as_a_node() {
    let l = leaves(&records(2));
    assert_ne!(leaf(&node(&l[0], &l[1])), node(&l[0], &l[1]));
}

#[test]
fn a_proof_is_checked_against_the_sizes_the_caller_knows() {
    let l = leaves(&records(5));
    let five = root(&l);
    let forged = [0xAA; 32];
    let empty = ConsistencyProof {
        old_size: 0,
        new_size: 7,
        path: Vec::new(),
    };
    assert!(!verify_consistency(&empty, (0, &five), (7, &forged)));
    assert!(!verify_consistency(&empty, (5, &five), (7, &forged)));
    assert!(verify_consistency(&empty, (0, &root(&[])), (7, &forged)));
    let p = prove_consistency(&l, 3).unwrap();
    assert!(verify_consistency(&p, (3, &root(&l[..3])), (5, &five)));
    assert!(!verify_consistency(&p, (2, &root(&l[..3])), (5, &five)));
    assert!(!verify_consistency(&p, (3, &root(&l[..3])), (6, &five)));
}

#[test]
fn equal_sizes_need_an_empty_proof_and_the_same_root() {
    let l = leaves(&records(4));
    let r = root(&l);
    let padded = ConsistencyProof {
        old_size: 4,
        new_size: 4,
        path: vec![r],
    };
    assert!(!verify_consistency(&padded, (4, &r), (4, &r)));
    let mut longer = prove_consistency(&l, 3).unwrap();
    longer.path.push(r);
    assert!(!verify_consistency(&longer, (3, &root(&l[..3])), (4, &r)));
}

#[test]
fn saved_peaks_must_fit_the_count() {
    let mut f = Frontier::default();
    assert_eq!(Frontier::from_peaks(0, Vec::new(), None), Some(f.clone()));
    assert_eq!(Frontier::from_peaks(0, Vec::new(), Some([1; 32])), None);
    f.push(&[2; 32]);
    let peaks = f.peaks().to_vec();
    assert_eq!(Frontier::from_peaks(1, peaks.clone(), None), None);
    assert_eq!(Frontier::from_peaks(3, peaks.clone(), f.last()), None);
    assert!(Frontier::from_peaks(1, peaks, f.last()).is_some());
}
