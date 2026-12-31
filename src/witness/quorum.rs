//! Several witnesses as one anchor: reads and writes succeed once `need` of them agree, and
//! any two quorums overlap, so a rolled-back copy can't hide behind a different majority.
//! Every witness is asked at once under one time limit, so a slow one never holds up the rest.

use std::sync::Arc;
use std::sync::mpsc::{self, Sender};
use std::time::{Duration, Instant};

use super::book::seen;
use crate::VathiDbError;
use crate::store::{Anchor, Prove, Valid};

/// A witness the quorum can ask from another thread.
pub type Witness = Box<dyn Anchor + Send + Sync>;

/// How long the quorum waits for answers; each exchange has its own shorter limit.
const WAIT: Duration = Duration::from_secs(12);

/// How long a load still waits for the rest once enough witnesses answered.
const GRACE: Duration = Duration::from_millis(500);

/// Anchors kept by `n` witnesses, of which `need` (more than half) must answer.
pub struct QuorumAnchor {
    witnesses: Vec<Arc<dyn Anchor + Send + Sync>>,
    need: usize,
}

type Proof = Result<Vec<[u8; 32]>, VathiDbError>;

/// A witness thread's message: it needs a consistency proof, or it is done.
enum Msg<T> {
    Need(u64, Sender<Proof>),
    Done(Result<T, VathiDbError>),
}

type Job<T> = Arc<dyn Fn(&dyn Anchor, Prove<'_>) -> Result<T, VathiDbError> + Send + Sync>;

impl QuorumAnchor {
    /// Use `witnesses`, requiring `need` of them; `need` must be more than half, and no witness may be listed twice.
    pub fn new(witnesses: Vec<Witness>, need: usize) -> Result<Self, VathiDbError> {
        let n = witnesses.len();
        if need == 0 || need > n || 2 * need <= n {
            return Err(VathiDbError::Witness(format!(
                "a quorum of {need} out of {n} witnesses must be more than half"
            )));
        }
        // One witness listed twice would let a single operator make up a majority.
        let mut names: Vec<String> = witnesses.iter().flat_map(|w| w.names()).collect();
        let all = names.len();
        names.sort();
        names.dedup();
        if names.len() < all {
            return Err(VathiDbError::Witness(
                "a witness is listed more than once".into(),
            ));
        }
        let witnesses = witnesses.into_iter().map(Arc::from).collect();
        Ok(QuorumAnchor { witnesses, need })
    }

    /// Ask every witness at once; proofs are made here, as witnesses ask for them. With `early`,
    /// stop once `need` succeeded; otherwise wait for all, until the time limit.
    fn ask<T: Send + 'static>(
        &self,
        job: Job<T>,
        prove: Option<Prove<'_>>,
        early: bool,
    ) -> Vec<Result<T, VathiDbError>> {
        let (tx, rx) = mpsc::channel();
        for w in &self.witnesses {
            let (w, tx, job) = (Arc::clone(w), tx.clone(), Arc::clone(&job));
            std::thread::spawn(move || {
                let need_proof = |old: u64| -> Proof {
                    let (reply, answer) = mpsc::channel();
                    tx.send(Msg::Need(old, reply)).map_err(|_| late())?;
                    answer.recv().map_err(|_| late())?
                };
                let _ = tx.send(Msg::Done(job(w.as_ref(), &need_proof)));
            });
        }
        drop(tx);
        let mut until = Instant::now() + WAIT;
        let mut out: Vec<Result<T, VathiDbError>> = Vec::new();
        while out.len() < self.witnesses.len() {
            if out.iter().filter(|r| r.is_ok()).count() >= self.need {
                if early {
                    break;
                }
                // Enough answered: the rest get a short grace time, not the full limit.
                until = until.min(Instant::now() + GRACE);
            }
            match rx.recv_timeout(until.saturating_duration_since(Instant::now())) {
                Ok(Msg::Need(old, reply)) => {
                    let _ = reply.send(prove.map_or_else(|| Err(late()), |p| p(old)));
                }
                Ok(Msg::Done(r)) => out.push(r),
                Err(_) => break,
            }
        }
        out
    }

    /// Fail unless at least `need` witnesses answered; name the reasons the others gave.
    fn enough<T>(&self, answers: Vec<Result<T, VathiDbError>>) -> Result<Vec<T>, VathiDbError> {
        let (ok, failed): (Vec<_>, Vec<_>) = answers.into_iter().partition(Result::is_ok);
        if ok.len() >= self.need {
            return Ok(ok.into_iter().flatten().collect());
        }
        let mut why: Vec<String> = failed
            .into_iter()
            .filter_map(|r| r.err())
            .map(|e| match e {
                VathiDbError::Witness(why) => why,
                e => e.to_string(),
            })
            .collect();
        let refused = why.len();
        let silent = self.witnesses.len() - ok.len() - refused;
        if silent > 0 {
            why.push(format!("{silent} gave no answer in time"));
        }
        Err(VathiDbError::Witness(format!(
            "{} of {} witnesses agreed, {} needed ({refused} refused): {}",
            ok.len(),
            self.witnesses.len(),
            self.need,
            why.join("; ")
        )))
    }

    fn save_all(
        &self,
        salt: &[u8],
        data: &str,
        prove: Option<Prove<'_>>,
    ) -> Result<(), VathiDbError> {
        let (salt, data) = (salt.to_vec(), data.to_owned());
        let job: Job<()> = Arc::new(move |w, p| w.save_proven(&salt, &data, p));
        self.enough(self.ask(job, prove, true)).map(drop)
    }
}

fn late() -> VathiDbError {
    VathiDbError::Witness("the quorum stopped waiting".into())
}

impl Anchor for QuorumAnchor {
    fn load(&self, salt: &[u8]) -> Result<Option<String>, VathiDbError> {
        self.load_valid(salt, &|_| true)
    }

    /// The newest anchor among the answers `valid` accepts; one that fails counts as no answer.
    fn load_valid(&self, salt: &[u8], valid: Valid<'_>) -> Result<Option<String>, VathiDbError> {
        let owned = salt.to_vec();
        let job: Job<Option<String>> = Arc::new(move |w, _| w.load(&owned));
        let checked = self.ask(job, None, false).into_iter().map(|r| match r {
            Ok(Some(d)) if !valid(&d) || seen(salt, &d).is_err() => Err(VathiDbError::Witness(
                "a witness holds an anchor that does not check out".into(),
            )),
            other => other,
        });
        let found = self.enough(checked.collect())?;
        let newest = found
            .into_iter()
            .flatten()
            // On equal counts the one that saw most keys wins, as a key change adds no record.
            .max_by_key(|d| {
                seen(salt, d).map_or((0, 0), |s| (s.count, s.keys.iter().sum::<u64>()))
            });
        Ok(newest)
    }

    fn save(&self, salt: &[u8], data: &str) -> Result<(), VathiDbError> {
        self.save_all(salt, data, None)
    }

    fn save_proven(&self, salt: &[u8], data: &str, prove: Prove<'_>) -> Result<(), VathiDbError> {
        self.save_all(salt, data, Some(prove))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::store::FileAnchor;

    struct Down;
    impl Anchor for Down {
        fn load(&self, _: &[u8]) -> Result<Option<String>, VathiDbError> {
            Err(VathiDbError::Witness("down".into()))
        }
        fn save(&self, _: &[u8], _: &str) -> Result<(), VathiDbError> {
            Err(VathiDbError::Witness("down".into()))
        }
    }

    fn folder(name: &str) -> Witness {
        let dir =
            std::env::temp_dir().join(format!("vathidb-quorum-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        Box::new(FileAnchor::new(dir))
    }

    #[test]
    fn a_quorum_must_be_more_than_half() {
        assert!(QuorumAnchor::new(vec![folder("h1"), folder("h2")], 1).is_err());
        assert!(QuorumAnchor::new(vec![folder("h3")], 0).is_err());
        assert!(QuorumAnchor::new(vec![folder("h4"), folder("h5"), folder("h6")], 2).is_ok());
    }

    #[test]
    fn one_witness_down_is_survived_and_two_are_not() {
        let anchor = |name: &str| r#"{"count":N,"head":"aa","tag":"00"}"#.replace("N", name);
        let q = QuorumAnchor::new(vec![folder("a"), folder("b"), Box::new(Down)], 2).unwrap();
        q.save(b"pooja", &anchor("3")).unwrap();
        assert_eq!(q.load(b"pooja").unwrap(), Some(anchor("3")));
        let q = QuorumAnchor::new(vec![folder("c"), Box::new(Down), Box::new(Down)], 2).unwrap();
        assert!(
            q.save(b"pooja", &anchor("3"))
                .unwrap_err()
                .to_string()
                .contains("1 of 3")
        );
    }

    #[test]
    fn load_takes_the_newest_anchor() {
        let (a, b) = (folder("new"), folder("old"));
        a.save(b"pooja", r#"{"count":7,"head":"bb","tag":"00"}"#)
            .unwrap();
        b.save(b"pooja", r#"{"count":2,"head":"aa","tag":"00"}"#)
            .unwrap();
        let q = QuorumAnchor::new(vec![b, a, folder("none")], 2).unwrap();
        assert!(q.load(b"pooja").unwrap().unwrap().contains("\"count\":7"));
    }

    struct Silent;
    impl Anchor for Silent {
        fn load(&self, _: &[u8]) -> Result<Option<String>, VathiDbError> {
            std::thread::sleep(Duration::from_secs(60));
            Ok(None)
        }
        fn save(&self, _: &[u8], _: &str) -> Result<(), VathiDbError> {
            std::thread::sleep(Duration::from_secs(60));
            Ok(())
        }
    }

    #[test]
    fn a_silent_witness_holds_up_neither_loads_nor_saves() {
        let q = QuorumAnchor::new(vec![folder("s1"), folder("s2"), Box::new(Silent)], 2).unwrap();
        let start = Instant::now();
        q.save(b"pooja", r#"{"count":1,"head":"aa","tag":"00"}"#)
            .unwrap();
        assert!(q.load(b"pooja").unwrap().is_some());
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{:?}",
            start.elapsed()
        );
    }

    #[test]
    fn an_anchor_that_does_not_check_out_counts_as_no_answer() {
        let (a, b, c) = (folder("v1"), folder("v2"), folder("v3"));
        a.save(b"pooja", r#"{"count":2,"head":"aa","tag":"00"}"#)
            .unwrap();
        b.save(b"pooja", r#"{"count":2,"head":"aa","tag":"00"}"#)
            .unwrap();
        c.save(b"pooja", r#"{"count":9,"head":"ff","tag":"bad"}"#)
            .unwrap();
        let q = QuorumAnchor::new(vec![a, b, c], 2).unwrap();
        let found = q.load_valid(b"pooja", &|d| !d.contains("bad")).unwrap();
        assert!(found.unwrap().contains("\"count\":2"));
    }
}
