--------------------------- MODULE HandshakePolicy ---------------------------
(*
 * Formal model of EasyTier handshake security policy derivation:
 *   - Untrusted proxy link classification (tunnel type + remote/resolved URL)
 *   - Effective global + per-link PQC policy escalation
 *   - Inner encryption enforcement over untrusted proxy links
 *   - Legacy (non-Noise) handshake rejection under strict PQC policy
 *   - Both initiator and responder ML-KEM-768 PQC downgrade rejection
 *   - Protected-session (encrypted-root-v1 / protected_session) non-downgrade (#2982)
 *
 * Pinned HEAD revision: wave1b-sec-2982-2995
 * Modeled Rust source ranges:
 *   - easytier-core/src/config/security.rs:76-107
 *       (is_untrusted_proxy_tunnel)
 *   - easytier-core/src/tunnel/pqc.rs:105-128
 *       (PqcPolicy::resolve_for_link, effective_for_link)
 *   - easytier-core/src/peers/conn/peer_conn.rs:615-627
 *       (PeerConn::is_untrusted_proxy_link)
 *   - easytier-core/src/peers/conn/peer_conn.rs:637-643
 *       (PeerConn::pqc_policy)
 *   - easytier-core/src/peers/conn/peer_conn.rs:651-690
 *       (enforce_proxy_encryption_policy, reject_legacy_handshake_if_strict)
 *   - easytier-core/src/peers/conn/peer_conn.rs:1281-1290,1962-1975,2090-2095
 *       (PeerSessionStore::reject_downgrade on unprotected Noise & legacy HandShake)
 *   - easytier-core/src/peers/conn/peer_session.rs:195-245
 *       (PeerSessionStore::reject_downgrade, check_attempt protected non-downgrade)
 *
 * Historical / mutation controls:
 *   - HandshakePolicy_pass.cfg                    (HEAD: all classification & enforcement branches active)
 *   - HandshakePolicy_neg_downgrade.cfg           (drops proxy PQC escalation ->
 *                                                  MUST FAIL NoClassicalOverUntrustedProxy)
 *   - HandshakePolicy_neg_missing_query.cfg       (drops ?proxy= query classification ->
 *                                                  MUST FAIL NoClassicalOverUntrustedProxy)
 *   - HandshakePolicy_neg_protected_downgrade.cfg (drops protected-to-legacy downgrade check ->
 *                                                  MUST FAIL NoProtectedSessionDowngrade)
 *)
EXTENDS Naturals

CONSTANTS
    EnforceResponderPqc,          \* TRUE on HEAD (peer_conn.rs)
    EnforceProxyEscalation,       \* TRUE on HEAD (pqc.rs:111)
    EnforceLegacyReject,          \* TRUE on HEAD (peer_conn.rs:671-690)
    CheckProxyQuery,              \* TRUE on HEAD (security.rs:93-103: ?proxy=<domain> classification)
    CheckResolvedAddr,            \* TRUE on HEAD (peer_conn.rs:620-625: resolved_remote_addr check)
    EnforceProtectedNoDowngrade   \* TRUE on HEAD (#2982: peer_session.rs reject_downgrade / check_attempt)

VARIABLES
    phase,                   \* "init" | "evaluated"
    role,                    \* "initiator" | "responder"
    tunnelType,              \* "tcp" | "udp" | "tcp+proxy" | "ss2022" | "vless"
    remoteHasProxyQuery,     \* BOOLEAN (?proxy=<domain> on remote_addr URL)
    resolvedHasProxy,        \* BOOLEAN (proxy scheme or ?proxy= on resolved_remote_addr)
    globalPqcPolicy,         \* "off" | "prefer" | "strict"
    globalRequirePqc,        \* BOOLEAN (ET_REQUIRE_PQC env override)
    requirePqcOverProxy,     \* BOOLEAN ([security] require_pqc_over_proxy)
    requireEncOverProxy,     \* BOOLEAN ([security] require_encryption_over_proxy)
    secureMode,              \* BOOLEAN ([secure_mode] active)
    enableEncryption,        \* BOOLEAN (flags().enable_encryption)
    handshakeKind,           \* "legacy" | "noise_classical" | "noise_pqc"
    existingProtected,       \* BOOLEAN (PeerSessionStore already has protected=TRUE session)
    offerProtected,          \* BOOLEAN (peer handshake advertises encrypted-root-v1 / protected_session)
    outcome                  \* "pending" | "accepted_pqc" | "accepted_classical" | "rejected"

vars == <<phase, role, tunnelType, remoteHasProxyQuery, resolvedHasProxy,
          globalPqcPolicy, globalRequirePqc, requirePqcOverProxy,
          requireEncOverProxy, secureMode, enableEncryption, handshakeKind,
          existingProtected, offerProtected, outcome>>

Roles == {"initiator", "responder"}
TunnelTypes == {"tcp", "udp", "tcp+proxy", "ss2022", "vless"}
PqcPolicies == {"off", "prefer", "strict"}
HandshakeKinds == {"legacy", "noise_classical", "noise_pqc"}
Outcomes == {"pending", "accepted_pqc", "accepted_classical", "rejected"}

\* --- Ground-truth security oracle (independent of implementation classification flags) ---

TrulyUntrustedProxy(tt, hasProxyQ, hasResolvedProxy) ==
    (tt \in {"tcp+proxy", "ss2022", "vless"}) \/ hasProxyQ \/ hasResolvedProxy

\* --- Implementation classifier under test (security.rs:76-107 + peer_conn.rs:615-627) ---

ClassifiedAsUntrustedProxy(tt, hasProxyQ, hasResolvedProxy) ==
    \/ (tt \in {"tcp+proxy", "ss2022", "vless"})
    \/ (CheckProxyQuery /\ hasProxyQ)
    \/ (CheckResolvedAddr /\ hasResolvedProxy)

\* pqc.rs:105-113 (resolve_for_link)
EffectivePqcPolicy(raw, globReq, isProxy, reqOverProxy) ==
    IF globReq \/ (EnforceProxyEscalation /\ isProxy /\ reqOverProxy)
    THEN "strict"
    ELSE raw

\* peer_conn.rs:651-667 (enforce_proxy_encryption_policy)
EncryptionAllowed(isProxy, reqEnc, secMode, encFlag) ==
    ~(isProxy /\ reqEnc /\ ~secMode /\ ~encFlag)

\* Derived handshake decision from all policy inputs (uses implementation classifier)
EvaluateHandshake(r, tt, hasProxyQ, hasResolvedProxy, rawPqc, globReq,
                  reqPqcProxy, reqEncProxy, secMode, encFlag, hsKind,
                  existingProt, offerProt) ==
    LET isProxy == ClassifiedAsUntrustedProxy(tt, hasProxyQ, hasResolvedProxy)
        effPqc  == EffectivePqcPolicy(rawPqc, globReq, isProxy, reqPqcProxy)
        encOk   == EncryptionAllowed(isProxy, reqEncProxy, secMode, encFlag)
    IN
    IF ~encOk THEN
        "rejected"
    ELSE IF EnforceProtectedNoDowngrade /\ existingProt /\ ~offerProt THEN
        \* #2982: PeerSessionStore::reject_downgrade & check_attempt
        "rejected"
    ELSE IF hsKind = "legacy" THEN
        \* peer_conn.rs:671-690
        IF EnforceLegacyReject /\ effPqc = "strict" THEN "rejected" ELSE "accepted_classical"
    ELSE IF hsKind = "noise_pqc" THEN
        \* peer_conn.rs:1378-1382 (initiator) / 1597 (responder ignores ek when off -> classical)
        IF effPqc = "off" THEN
            IF r = "initiator" THEN "rejected" ELSE "accepted_classical"
        ELSE
            "accepted_pqc"
    ELSE \* hsKind = "noise_classical"
        IF r = "initiator" THEN
            \* peer_conn.rs:1383-1401
            IF effPqc = "strict" THEN "rejected" ELSE "accepted_classical"
        ELSE \* r = "responder"
            \* peer_conn.rs:1603-1621
            IF EnforceResponderPqc /\ effPqc = "strict" THEN "rejected" ELSE "accepted_classical"

TypeOK ==
    /\ phase \in {"init", "evaluated"}
    /\ role \in Roles
    /\ tunnelType \in TunnelTypes
    /\ remoteHasProxyQuery \in BOOLEAN
    /\ resolvedHasProxy \in BOOLEAN
    /\ globalPqcPolicy \in PqcPolicies
    /\ globalRequirePqc \in BOOLEAN
    /\ requirePqcOverProxy \in BOOLEAN
    /\ requireEncOverProxy \in BOOLEAN
    /\ secureMode \in BOOLEAN
    /\ enableEncryption \in BOOLEAN
    /\ handshakeKind \in HandshakeKinds
    /\ existingProtected \in BOOLEAN
    /\ offerProtected \in BOOLEAN
    /\ outcome \in Outcomes

Init ==
    /\ phase = "init"
    /\ role = "initiator"
    /\ tunnelType = "tcp"
    /\ remoteHasProxyQuery = FALSE
    /\ resolvedHasProxy = FALSE
    /\ globalPqcPolicy = "prefer"
    /\ globalRequirePqc = FALSE
    /\ requirePqcOverProxy = TRUE
    /\ requireEncOverProxy = TRUE
    /\ secureMode = TRUE
    /\ enableEncryption = TRUE
    /\ handshakeKind = "noise_pqc"
    /\ existingProtected = FALSE
    /\ offerProtected = TRUE
    /\ outcome = "pending"

\* Exhaustively explore every combination of role, link type, config, session protection, and peer offer.
RunHandshake ==
    /\ phase = "init"
    /\ \E r \in Roles,
          tt \in TunnelTypes,
          hasProxyQ \in BOOLEAN,
          hasResolvedProxy \in BOOLEAN,
          rawPqc \in PqcPolicies,
          globReq \in BOOLEAN,
          reqPqcProxy \in BOOLEAN,
          reqEncProxy \in BOOLEAN,
          secMode \in BOOLEAN,
          encFlag \in BOOLEAN,
          hsKind \in HandshakeKinds,
          existingProt \in BOOLEAN,
          offerProt \in BOOLEAN :
        /\ (hsKind = "legacy" => offerProt = FALSE)
        /\ phase' = "evaluated"
        /\ role' = r
        /\ tunnelType' = tt
        /\ remoteHasProxyQuery' = hasProxyQ
        /\ resolvedHasProxy' = hasResolvedProxy
        /\ globalPqcPolicy' = rawPqc
        /\ globalRequirePqc' = globReq
        /\ requirePqcOverProxy' = reqPqcProxy
        /\ requireEncOverProxy' = reqEncProxy
        /\ secureMode' = secMode
        /\ enableEncryption' = encFlag
        /\ handshakeKind' = hsKind
        /\ existingProtected' = existingProt
        /\ offerProtected' = offerProt
        /\ outcome' = EvaluateHandshake(r, tt, hasProxyQ, hasResolvedProxy, rawPqc, globReq,
                                        reqPqcProxy, reqEncProxy, secMode, encFlag, hsKind,
                                        existingProt, offerProt)

Quiescent ==
    /\ phase = "evaluated"
    /\ UNCHANGED vars

Next == RunHandshake \/ Quiescent

Spec == Init /\ [][Next]_vars

\* --- Independent Security Invariants (stated over ground-truth inputs & outcome) ---

\* No classical-only handshake may ever succeed over a truly untrusted proxy link when
\* require_pqc_over_proxy is enabled, regardless of role (initiator or responder),
\* global pqc_policy ("off"/"prefer"/"strict"), or legacy vs Noise handshake.
NoClassicalOverUntrustedProxy ==
    (outcome = "accepted_classical") =>
        ~(TrulyUntrustedProxy(tunnelType, remoteHasProxyQuery, resolvedHasProxy)
          /\ requirePqcOverProxy)

\* No handshake may succeed over a truly untrusted proxy link without inner encryption
\* or [secure_mode] when require_encryption_over_proxy is enabled.
NoPlaintextOverUntrustedProxy ==
    (outcome \in {"accepted_classical", "accepted_pqc"}) =>
        ~(TrulyUntrustedProxy(tunnelType, remoteHasProxyQuery, resolvedHasProxy)
          /\ requireEncOverProxy /\ ~secureMode /\ ~enableEncryption)

\* Legacy (non-Noise) handshakes must never succeed when strict PQC is required
\* globally or via untrusted proxy policy.
NoLegacyUnderStrictPqc ==
    (outcome \in {"accepted_classical", "accepted_pqc"} /\ handshakeKind = "legacy") =>
        ~(globalPqcPolicy = "strict"
          \/ globalRequirePqc
          \/ (TrulyUntrustedProxy(tunnelType, remoteHasProxyQuery, resolvedHasProxy)
              /\ requirePqcOverProxy))

\* Classical-only handshakes must never succeed when strict PQC is required globally.
NoClassicalUnderStrictGlobal ==
    (outcome = "accepted_classical") =>
        ~(globalPqcPolicy = "strict" \/ globalRequirePqc)

\* #2982: Once a peer has an active protected session (encrypted-root-v1 / protected_session),
\* no unprotected handshake (legacy or un-upgraded Noise) may ever be accepted.
NoProtectedSessionDowngrade ==
    (outcome \in {"accepted_classical", "accepted_pqc"}) =>
        ~(existingProtected /\ ~offerProtected)

=============================================================================
