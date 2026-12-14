--------------------------- MODULE Ss2022Replay ---------------------------
(*
 * Formal model of EasyTier SIP022 (Shadowsocks 2022) replay protection and
 * per-session AEAD nonce monotonicity:
 *   - Multi-user EIH salt replay admission filter (no duplicate salt accepted)
 *   - Per-session strictly monotonic AEAD nonce counter (no reuse / no wrap)
 *   - Authenticated chunk length bounded by MaxChunkLen (0x3FFF in Rust)
 *   - Half-close / EOF stream termination
 *
 * Pinned HEAD revision: d2df88dd
 * Modeled Rust source ranges:
 *   - easytier-proxy/src/protocol/ss2022.rs:42
 *       (MAX_CHUNK_LEN = 0x3FFF)
 *   - easytier-proxy/src/protocol/ss2022.rs:128-200
 *       (derive_session_subkey, derive_identity_subkey, EIH block encrypt/decrypt)
 *   - easytier-proxy/src/protocol/ss2022.rs:231-325
 *       (salt replay window & checked AEAD 12-byte LE nonce counter exhaustion guard)
 *
 * Historical / mutation controls:
 *   - Ss2022Replay_pass.cfg            (replay filter + nonce wrap guard -> MUST PASS)
 *   - Ss2022Replay_neg_replay.cfg      (replay filter disabled -> MUST FAIL NoReplayAccepted)
 *   - Ss2022Replay_neg_nonce_reuse.cfg (nonce counter wraps -> MUST FAIL NoNonceReuse)
 *)
EXTENDS Naturals, FiniteSets

CONSTANTS
    Salts,                   \* Set of candidate session salts (e.g. {"s1","s2","s3"})
    MaxNonce,                \* Session nonce ceiling before rekey/close (e.g. 3)
    MaxChunkLen,             \* Abstract chunk length bound (models 0x3FFF)
    EnforceReplayFilter,     \* TRUE: reject previously seen EIH/session salts
    PreventNonceWrap         \* TRUE: refuse sealing once nonceCounter reaches MaxNonce

VARIABLES
    seenSalts,               \* Ground-truth set of salts accepted across all sessions
    replayAccepted,          \* Ground-truth flag: TRUE iff a seen salt was re-accepted
    sessionActive,           \* TRUE while an authenticated session is open
    nonceCounter,            \* Next AEAD nonce to issue in current session (0..MaxNonce)
    usedNonces,              \* Ground-truth set of nonces already sealed in current session
    nonceReused,             \* Ground-truth flag: TRUE iff a nonce was sealed twice
    lastChunkLen,            \* Length of most recently authenticated chunk
    halfClosed               \* TRUE after EOF / half-close on active session

vars == <<seenSalts, replayAccepted, sessionActive, nonceCounter,
          usedNonces, nonceReused, lastChunkLen, halfClosed>>

TypeOK ==
    /\ seenSalts \subseteq Salts
    /\ replayAccepted \in BOOLEAN
    /\ sessionActive \in BOOLEAN
    /\ nonceCounter \in 0..MaxNonce
    /\ usedNonces \subseteq 0..MaxNonce
    /\ nonceReused \in BOOLEAN
    /\ lastChunkLen \in 0..MaxChunkLen
    /\ halfClosed \in BOOLEAN

Init ==
    /\ seenSalts = {}
    /\ replayAccepted = FALSE
    /\ sessionActive = FALSE
    /\ nonceCounter = 0
    /\ usedNonces = {}
    /\ nonceReused = FALSE
    /\ lastChunkLen = 0
    /\ halfClosed = FALSE

\* Accept a new SIP022 session handshake carrying salt s (and multi-user EIH).
AcceptHandshake(s) ==
    /\ ~sessionActive
    /\ ~(EnforceReplayFilter /\ s \in seenSalts)
    /\ sessionActive' = TRUE
    /\ seenSalts' = seenSalts \cup {s}
    /\ replayAccepted' = (replayAccepted \/ (s \in seenSalts))
    /\ nonceCounter' = 0
    /\ usedNonces' = {}
    /\ halfClosed' = FALSE
    /\ UNCHANGED <<nonceReused, lastChunkLen>>

\* Seal and authenticate a data chunk of length len <= MaxChunkLen.
SealChunk(len) ==
    /\ sessionActive
    /\ ~halfClosed
    /\ len \in 1..MaxChunkLen
    /\ IF PreventNonceWrap THEN nonceCounter < MaxNonce ELSE TRUE
    /\ LET curN  == nonceCounter
           nextN == IF PreventNonceWrap
                    THEN curN + 1
                    ELSE (curN + 1) % MaxNonce
       IN
       /\ nonceReused' = (nonceReused \/ (curN \in usedNonces))
       /\ usedNonces' = usedNonces \cup {curN}
       /\ nonceCounter' = nextN
       /\ lastChunkLen' = len
    /\ UNCHANGED <<seenSalts, replayAccepted, sessionActive, halfClosed>>

\* Half-close / EOF: no more chunks may be sealed on this session.
HalfClose ==
    /\ sessionActive
    /\ ~halfClosed
    /\ halfClosed' = TRUE
    /\ UNCHANGED <<seenSalts, replayAccepted, sessionActive, nonceCounter,
                   usedNonces, nonceReused, lastChunkLen>>

\* Tear down the active session (preserving seenSalts in the replay filter).
CloseSession ==
    /\ sessionActive
    /\ sessionActive' = FALSE
    /\ halfClosed' = FALSE
    /\ nonceCounter' = 0
    /\ usedNonces' = {}
    /\ UNCHANGED <<seenSalts, replayAccepted, nonceReused, lastChunkLen>>

\* Reject a replayed handshake whose salt is already in the replay filter.
RejectReplay(s) ==
    /\ ~sessionActive
    /\ EnforceReplayFilter
    /\ s \in seenSalts
    /\ UNCHANGED vars

Next ==
    \/ \E s \in Salts : AcceptHandshake(s) \/ RejectReplay(s)
    \/ \E len \in 1..MaxChunkLen : SealChunk(len)
    \/ HalfClose
    \/ CloseSession

Spec == Init /\ [][Next]_vars

\* --- Security Invariants ---

\* No previously seen session salt may ever be accepted a second time.
NoReplayAccepted ==
    ~replayAccepted

\* No AEAD nonce may ever be reused under the same session subkey.
NoNonceReuse ==
    ~nonceReused

\* Every authenticated chunk length respects the SIP022 frame ceiling.
ChunkLenBounded ==
    lastChunkLen <= MaxChunkLen

=============================================================================
