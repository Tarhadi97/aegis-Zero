----------------------------- MODULE RecordLayer -----------------------------
(***************************************************************************)
(* One direction of the AEGIS-ZERO record layer.                           *)
(*                                                                         *)
(* The network belongs to the attacker: it keeps every record ever sent    *)
(* and may deliver any of them, in any order, any number of times.          *)
(* Cryptography is taken to be perfect: it cannot alter or forge a record, *)
(* and a record opens only under the number it was sealed with.             *)
(*                                                                         *)
(* One hardware fault may overwrite the sender's stored counter.           *)
(***************************************************************************)
EXTENDS Naturals, Sequences

CONSTANTS
    MaxRecords,  \* 2^24 in the code
    Guarded      \* TRUE: the counter is stored twice and compared, as in the code

VARIABLES
    value, copy,  \* the sender's counter and its redundant copy
    faults,       \* faults so far
    sentClose,
    sent,         \* every record ever sealed, in order
    recvNext,     \* the receiver's counter
    accepted,     \* positions in `sent` that the receiver accepted, in order
    peerClosed

vars == <<value, copy, faults, sentClose, sent, recvNext, accepted, peerClosed>>

Init ==
    /\ value = 0 /\ copy = 0 /\ faults = 0
    /\ sentClose = FALSE /\ sent = <<>>
    /\ recvNext = 0 /\ accepted = <<>> /\ peerClosed = FALSE

Intact == Guarded => value = copy

Advance == value' = value + 1 /\ copy' = value + 1

Seal(kind, limit) ==
    /\ ~sentClose /\ Intact /\ value < limit
    /\ Advance
    /\ sent' = Append(sent, [num |-> value, kind |-> kind])
    /\ sentClose' = (kind = "close")
    /\ UNCHANGED <<faults, recvNext, accepted, peerClosed>>

\* Encryption failed after the number was used up.
SealFails ==
    /\ ~sentClose /\ Intact /\ value < MaxRecords - 1
    /\ Advance
    /\ UNCHANGED <<faults, sentClose, sent, recvNext, accepted, peerClosed>>

Fault ==
    /\ faults = 0 /\ faults' = 1
    /\ \E x \in 0..MaxRecords : x # value /\ value' = x
    /\ UNCHANGED <<copy, sentClose, sent, recvNext, accepted, peerClosed>>

Deliver(i) ==
    /\ ~peerClosed /\ recvNext < MaxRecords
    /\ sent[i].num = recvNext
    /\ sent[i].kind = "data" => recvNext < MaxRecords - 1  \* kept for closing
    /\ accepted' = Append(accepted, i)
    /\ recvNext' = recvNext + 1
    /\ peerClosed' = (sent[i].kind = "close")
    /\ UNCHANGED <<value, copy, faults, sentClose, sent>>

Next ==
    \/ Seal("data", MaxRecords - 1)
    \/ Seal("close", MaxRecords)   \* the last number is kept for closing
    \/ SealFails
    \/ Fault
    \/ \E i \in 1..Len(sent) : Deliver(i)

Spec == Init /\ [][Next]_vars

\* An unguarded counter can be thrown back and count up again; stop there.
Bounded == Len(sent) <= MaxRecords + 1

-----------------------------------------------------------------------------
NoNonceReuse == \A i, j \in 1..Len(sent) : sent[i].num = sent[j].num => i = j

\* The receiver gets the first records sent: none skipped, repeated or moved.
InOrderExactlyOnce == \A k \in 1..Len(accepted) : accepted[k] = k

\* When the receiver learns that the stream ended, it has all of it.
CloseMeansComplete == peerClosed => Len(accepted) = Len(sent)

CountersInRange == recvNext <= MaxRecords /\ (faults = 0 => value <= MaxRecords)
=============================================================================
