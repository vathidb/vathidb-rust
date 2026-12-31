---- MODULE Commit ----
\* How vathidb writes a batch and recovers after a crash. The log is a sequence of entries;
\* a batch is its records followed by one commit. A crash keeps everything synced and any
\* prefix of what was not, possibly ending in a torn entry. Checked with TLC: see Commit.cfg.
EXTENDS Naturals, Sequences, FiniteSets

CONSTANTS MaxRecords, MaxBatch

VARIABLES disk, synced, anchor, acked, pc
vars == <<disk, synced, anchor, acked, pc>>

Max(S) == CHOOSE x \in S : \A y \in S : y <= x
Commits(d) == {i \in 1..Len(d) : d[i] = "commit"}
\* Records before the last commit: what open keeps.
Committed(d) == IF Commits(d) = {} THEN 0
                ELSE Cardinality({j \in 1..Max(Commits(d)) : d[j] = "rec"})
Records(d) == Cardinality({j \in 1..Len(d) : d[j] = "rec"})
Prefixes(d, from) == {SubSeq(d, 1, n) : n \in from..Len(d)}

Init == /\ disk = <<>>
        /\ synced = 0
        /\ anchor = 0
        /\ acked = 0
        /\ pc = "idle"

\* Append a batch of k records and its commit; nothing is synced yet.
Write == /\ pc = "idle"
         /\ \E k \in 1..MaxBatch :
              /\ Records(disk) + k <= MaxRecords
              /\ disk' = disk \o [i \in 1..k |-> "rec"] \o <<"commit">>
         /\ pc' = "written"
         /\ UNCHANGED <<synced, anchor, acked>>

Sync == /\ pc = "written"
        /\ synced' = Len(disk)
        /\ pc' = "synced"
        /\ UNCHANGED <<disk, anchor, acked>>

\* The anchor moves only after the sync, and the write returns only after the anchor.
Anchor == /\ pc = "synced"
          /\ anchor' = Committed(disk)
          /\ acked' = Committed(disk)
          /\ pc' = "idle"
          /\ UNCHANGED <<disk, synced>>

Crash == /\ pc /= "down"
         /\ \E d \in Prefixes(disk, synced) \cup {p \o <<"torn">> : p \in Prefixes(disk, synced)} :
              disk' = d
         /\ pc' = "down"
         /\ UNCHANGED <<synced, anchor, acked>>

\* Open keeps the state at the last commit; the next write cuts off the tail after it.
Recover == /\ pc = "down"
           /\ LET keep == IF Commits(disk) = {} THEN 0 ELSE Max(Commits(disk))
              IN /\ disk' = SubSeq(disk, 1, keep)
                 /\ synced' = keep
           /\ pc' = IF Committed(disk) >= anchor THEN "idle" ELSE "rollback"
           /\ UNCHANGED <<anchor, acked>>

Next == Write \/ Sync \/ Anchor \/ Crash \/ Recover
Spec == Init /\ [][Next]_vars

\* A crash never looks like a rollback to the anchor.
NoFalseRollback == pc /= "rollback"
\* Every acknowledged record survives any crash.
Durable == pc = "idle" => Committed(disk) >= acked
\* After recovery the log ends at a commit: a batch is kept whole or not at all.
Atomic == pc = "idle" => (Len(disk) = 0 \/ disk[Len(disk)] = "commit")
\* The anchor is never ahead of what is safely on disk.
AnchorBehind == anchor <= Committed(SubSeq(disk, 1, synced))
====
