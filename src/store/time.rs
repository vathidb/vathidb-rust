//! Signed times: each record carries when its author wrote it, and times never go backwards,
//! so time ranges map to ranges of record ids.

use std::sync::Arc;

use std::time::{SystemTime, UNIX_EPOCH};

use super::{Snapshot, Store};
use crate::VathiDbError;
use crate::chain::Record;

/// A record's time for ordering; records from before signed times count as time 0.
fn time(r: &Record) -> u64 {
    r.time.unwrap_or(0)
}

/// Times must not go backwards, and once records carry a time or a database, every later one
/// must, under the layout its signatures cover.
pub fn check(records: &[Arc<Record>], from: usize) -> Result<(), VathiDbError> {
    let before = &records[..from.min(records.len())];
    let mut last = before.iter().rev().find_map(|r| r.time);
    // Records in the oldest layout sign neither the database nor a cipher, so none may follow a newer one.
    let mut has_db = before.iter().any(|r| r.db.is_some());
    for r in records.iter().skip(from) {
        if has_db && r.db.is_none() {
            return Err(VathiDbError::BrokenChain(r.id));
        }
        has_db |= r.db.is_some();
        let signed = r.db.is_some() && r.cipher.is_some();
        let backwards = match (last, r.time) {
            (Some(_), None) => true,
            (Some(before), Some(now)) => now < before,
            (None, Some(_)) => !signed,
            (None, None) => false,
        };
        if backwards {
            return Err(VathiDbError::BrokenChain(r.id));
        }
        last = r.time.or(last);
    }
    Ok(())
}

/// Check the time rules over a whole chain, for readers verifying records on their own.
pub fn check_times(records: &[Record]) -> Result<(), VathiDbError> {
    let records: Vec<_> = records.iter().cloned().map(Arc::new).collect();
    check(&records, 0)
}

/// How far the last record's time may run ahead of the clock before writes are refused.
pub const MAX_AHEAD_MS: u64 = 10 * 60 * 1000;

/// The time for a new record: `now`, or `last` if the clock is a little behind it. A `last`
/// far in the future is refused, so one bad time can't pin every later record to it.
fn pick_time(now: u64, last: u64) -> Result<u64, VathiDbError> {
    match last.checked_sub(now) {
        Some(ahead) if ahead > MAX_AHEAD_MS => Err(VathiDbError::TimeAhead(ahead)),
        _ => Ok(now.max(last)),
    }
}

/// The clock, in milliseconds since 1970 UTC.
pub(super) fn now_ms() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| d.as_millis() as u64)
}

impl Store {
    /// The time for a new record, from the clock and the last record's time.
    pub(super) fn next_time(&self) -> Result<u64, VathiDbError> {
        pick_time(now_ms(), self.records.last().map_or(0, |r| time(r)))
    }

    /// When record `id` was written, in milliseconds since 1970 UTC, as its author signed it.
    pub fn time_of(&self, id: u64) -> Option<u64> {
        self.records.get(usize::try_from(id).ok()?)?.time
    }

    /// The ids of the records written from `start` up to, not including, `end` (milliseconds
    /// since 1970 UTC).
    pub fn between(&self, start: u64, end: u64) -> std::ops::Range<u64> {
        let at = |t: u64| self.records.partition_point(|r| time(r) < t) as u64;
        let (first, last) = (at(start), at(end));
        first..last.max(first)
    }

    /// The store as it stood at time `t`: every record written before it.
    pub fn as_of_time(&self, t: u64) -> Result<Snapshot<'_>, VathiDbError> {
        self.as_of(self.between(0, t).end)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_far_future_time_is_refused_instead_of_pinning_later_records() {
        assert_eq!(pick_time(1_000, 0).unwrap(), 1_000);
        assert_eq!(pick_time(1_000, 1_500).unwrap(), 1_500);
        assert_eq!(pick_time(0, MAX_AHEAD_MS).unwrap(), MAX_AHEAD_MS);
        let err = pick_time(0, MAX_AHEAD_MS + 1).unwrap_err();
        assert!(matches!(err, VathiDbError::TimeAhead(ms) if ms == MAX_AHEAD_MS + 1));
        assert!(pick_time(5, u64::MAX).is_err());
    }
}

#[cfg(test)]
#[path = "time_tests.rs"]
mod rule_tests;

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    /// For every clock and last time: the new time never goes backwards and never runs more
    /// than the allowed margin ahead of the clock, or the write is refused.
    #[kani::proof]
    fn a_picked_time_never_goes_back_or_far_ahead() {
        let (now, last): (u64, u64) = (kani::any(), kani::any());
        let picked = pick_time(now, last);
        match &picked {
            Ok(t) => assert!(*t >= now && *t >= last && *t - now <= MAX_AHEAD_MS),
            Err(_) => assert!(last > now && last - now > MAX_AHEAD_MS),
        }
        // Skips the error's drop code, whose I/O error branch the prover can't finish exploring.
        std::mem::forget(picked);
    }
}
