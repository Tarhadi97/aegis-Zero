---------------- MODULE SESSION_STATE ----------------
EXTENDS Naturals

CONSTANTS MaxRecords, MaxBytes

ASSUME /\ MaxRecords \in Nat
       /\ MaxRecords > 0
       /\ MaxBytes \in Nat
       /\ MaxBytes > 0

VARIABLES sendNext, recvNext, sendBytes, recvBytes

vars == <<sendNext, recvNext, sendBytes, recvBytes>>

Init ==
    /\ sendNext = 0
    /\ recvNext = 0
    /\ sendBytes = 0
    /\ recvBytes = 0

Seal(n) ==
    /\ n \in Nat
    /\ sendNext < MaxRecords
    /\ sendBytes + n <= MaxBytes
    /\ sendNext' = sendNext + 1
    /\ sendBytes' = sendBytes + n
    /\ UNCHANGED <<recvNext, recvBytes>>

OpenAccepted(n) ==
    /\ n \in Nat
    /\ recvNext < MaxRecords
    /\ recvBytes + n <= MaxBytes
    /\ recvNext' = recvNext + 1
    /\ recvBytes' = recvBytes + n
    /\ UNCHANGED <<sendNext, sendBytes>>

RejectedInput ==
    UNCHANGED vars

Next ==
    \/ \E n \in 0..MaxBytes : Seal(n)
    \/ \E n \in 0..MaxBytes : OpenAccepted(n)
    \/ RejectedInput

Spec == Init /\ [][Next]_vars

TypeOK ==
    /\ sendNext \in Nat
    /\ recvNext \in Nat
    /\ sendBytes \in Nat
    /\ recvBytes \in Nat

Bounds ==
    /\ sendNext <= MaxRecords
    /\ recvNext <= MaxRecords
    /\ sendBytes <= MaxBytes
    /\ recvBytes <= MaxBytes

THEOREM Spec => []TypeOK
THEOREM Spec => []Bounds

======================================================
