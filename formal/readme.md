# Formal analysis of Double Sign in Tamarin

Symbolic (Dolev-Yao) models of the Double Sign protocol (`docs/protocol.md`), proved with the
Tamarin prover. All proofs are automatic: no oracles, no source lemmas, no hand-guided steps,
default heuristic. One exception: `x509_rotation` uses three `[reuse]` helper lemmas, a search tactic for
one of them, and solve-last marks on some premises. These change the search, not what is proved.

| File | Protocol part |
|---|---|
| `tls_binding.spthy` | Trust chain (§2) and the TLS 1.3 frame binding (§2.6, §3, §4) |
| `tls_ea_binding.spthy` | X.509 anchoring (§7.1) with the RFC 9261 Exported Authenticator carriage of the TLS binding (§7.6) |
| `http_binding.spthy` | HTTP binding with a client nonce (§9) |
| `agent_delegation.spthy` | Delegated agents, root → node → agent, mutual authentication (§6) |
| `peer_binding.spthy` | Peer (mutual node-to-node) binding (§14) |
| `message_binding.spthy` | Message binding with replay cache (§15) |
| `scoped_anchors.spthy` | Scoped trust anchors (§16.1) on top of §3 |
| `x509_rotation.spthy` | Rotation of an X.509 root with a recovery key (§7.7, §20.3, §20.5) |
| `x509_anchor_offer.spthy` | First use of a rotating X.509 anchor, the signed anchor offer and its successor chain (§7.8) |
| `run.sh` | Proves every model and variant; writes `results/<run>.summary` (full `.log` is git-ignored) |

## Reproduce

- Tamarin prover **1.12.0** (release binary `tamarin-prover-1.12.0-linux64-ubuntu.tar.gz`, git
  revision 82780bbaf332)
- Maude **3.4** (Debian 13 package `maude 3.4-1`)
- Graphviz is needed only for `tamarin-prover test` and the GUI.

```sh
cd formal
./run.sh                                        # every model and variant (about 45 min sequential, 4 cores)
./run.sh tls_binding.spthy:WEAKTLS,NO_CERTHASH  # one variant
# or directly:
LC_ALL=C.UTF-8 tamarin-prover --derivcheck-timeout=600 --prove [-D=FLAG ...] tls_binding.spthy
```

`run.sh` runs one prover at a time under a 2.5 GB memory limit (`MEM`), because a diverging search can
exhaust the machine's memory. It needs a systemd user session. `model.spthy:FLAG@lemma` proves one lemma;
`@each` proves every lemma in its own process, which `x509_rotation` needs to stay under the limit.

`LC_ALL=C.UTF-8` is needed because Tamarin prints Unicode. `--derivcheck-timeout=600` only gives
the well-formedness derivation check enough time (the default 5 s times out on these models and
prints a spurious warning); it does not change any proof. Times are Tamarin's processing time for
all lemmas of one run on a 4-core VPS, two runs in parallel.

## What is modelled

**Trust chain.** Root key → root document naming the epoch-role key → epoch document listing an
authority and its key → node credential (`serial, authority, nodeId, nodeKey, service name`)
signed by the authority. Thresholds (k-of-n root, epoch role, authority) are abstracted to one
signature per role: compromising "the role" means compromising a threshold of its keys. Clients
pin a root public key. Every key can be revealed (`Reveal_*` rules). Each security lemma assumes
non-compromise only of the keys on the chain the verifier actually checked (that root, epoch key,
authority key and node or agent key). Other nodes, other authorities, other epoch keys and other
roots may all be compromised.

**Web PKI is fully compromised.** The attacker can terminate any client's TLS session under a
certificate for *any* name, with a key it generated; the client's Web PKI check always passes. It
may also learn the genuine node's own TLS private key (`Reveal_TLS_Key`). Lemmas without an
`_if_tlskey(s)_secret` suffix hold even then.

**TLS 1.3** is abstracted to what the bindings use: each handshake has a fresh secret known
exactly to its two endpoints, and the exporter for a label is a hash of label and secret; the
client sees the certificate of whoever completed the handshake, and presenting a certificate
needs its private key (CertificateVerify). SNI is part of the handshake. Attestation frames travel
on the public channel, so the attacker may also drop, reorder, replay and swap frames inside
honest sessions (an over-approximation).

`WEAKTLS` replaces this with an exporter that is *not* bound to the transcript (TLS 1.2 without
Extended Master Secret, the triple-handshake setting of RFC 7627 and RFC 9266 §4.2): a man in the
middle can make its session with the client and its session with the server share one exporter.

**Field-necessity variants** replace one signed field by a constant (equivalent to removing it):
`NO_EKM`, `NO_CERTHASH`, `NO_SNI`, `NO_SERIAL`, `NO_NONCE`, `NO_ROLE`, `NO_PEERNAME`,
`NO_AUDIENCE`, `NO_CONTENT`. Others remove a check or a separation: `NO_SCOPE_CHECK` (agent ID in
the delegation's scope), `NO_SEP` (peer client proof encoded like the server proof),
`NO_TYPESEP` with `HTTP_ENDPOINT` (the §9 endpoint on the same node key, encoded like §3),
`UNSHARED_CACHE` / `NO_CACHE` (message replay cache), `TRY_ALL` (scoped anchors not used).

### Abstractions, and why

| Abstraction | Why it is sound for these properties, or what it loses |
|---|---|
| Thresholds as one signature | Authentication only needs "a threshold of the role signed"; threshold arithmetic and key distinctness are tested by vectors. Loses: partial compromise below threshold. |
| Name matching is equality (no wildcards, no domain/network constraints, no ports, no addresses) | Constraints only shrink what is accepted; matching code is covered by vectors. Loses: bugs in matching. |
| No time: no timestamps, `maxAge`, validity windows, epoch numbers, grace periods | Tamarin has no clocks; freshness comes from EKM, nonce and message ID. Loses: staleness, freeze and expiry properties. |
| No revocation, rollback or equivocation state (§2.2, §2.3, §6.4) | Revocation is modelled as "key not compromised"; rollback/watermark logic is local state best covered by vectors (`trust.test.ts`). |
| Canonical JSON as tagged tuples | Field names and `_type` become positional tags; `NO_TYPESEP` shows what is lost without them. |
| TLS as fresh shared secret per handshake | Standard for TLS 1.3 full (EC)DHE handshakes. Loses: PSK-only resumption, 0-RTT. |
| Enrollment (§6.3) and issuance evidence as one honest rule | `authorize()` and the authority's evidence check are outside the protocol. |
| Messages (§15): unbounded replay cache | Stands for "cache entries live as long as the message could pass the timestamp check". |

## Results

Legend: *verified* = holds for unboundedly many sessions; *falsified* = Tamarin found an attack
trace (for an `exists-trace` lemma, *verified* means the trace exists, as intended).

### Main results (spec as written)

| Model | Property | Result |
|---|---|---|
| §3 TLS | executability; EKM secrecy (sanity) | verified |
| §3 TLS | server authentication: client's TLS peer is an honest node credentialed for N under the checked chain — **even with the node's own TLS key leaked** | verified |
| §3 TLS | injective agreement on (node, key, serial, name, EKM, cert hash) | verified |
| §3 TLS | no relay: nothing is accepted in an attacker-terminated session | verified |
| §3 TLS | certificate binding: the certificate the client saw is the attesting node's own | verified |
| §3 TLS | conditions are needed: with the chain's node key or authority key stolen, impersonation exists | attack found (intended) |
| §7.6 EA (X.509) | the same lemmas as §3 with the root → node certificate chain: server authentication **even with the node's TLS key leaked**, injective agreement on (node, key, serial, name, Handshake Context, cert hash), no relay, certificate binding — although the authenticator signs no name, serial or certificate hash | verified |
| §7.6 EA (X.509) | conditions are needed: with the node key or the root key stolen, impersonation exists | attack found (intended) |
| §3 + §9 on one node key | all §3 properties still hold when the same node key also answers the §9 endpoint | verified |
| §9 HTTP | injective agreement on the nonce; certificate binding | verified |
| §9 HTTP | server authentication **if the TLS key of the vouched certificate is secret** | verified |
| §9 HTTP | server authentication with that TLS key leaked (node key, authority, root all honest) | **falsified** (see Findings 1) |
| §6 agents | mutual authentication, client→server and server→client, injective, any agent TLS key may leak | verified |
| §6 agents | delegation containment: a rogue node (delegation key stolen) cannot get an agent accepted outside its delegated scope or under another node | verified |
| §14 peer | server→client and client→server injective agreement, any TLS key may leak; no reflection; no relay to another server or session | verified |
| §15 message | authenticity (sender, audience, content); audience binding; injectivity per receiver deployment with the shared replay cache | verified |
| §15 message | two *different* deployments with the same audience name each accept the same message once | trace exists (see Findings 4) |
| §16 scoped | a fully compromised partner root cannot make the client accept a name scoped to another root | verified |

### Field and check necessity

| Variant | What fails | Attack |
|---|---|---|
| §3 `NO_EKM` | server authentication (with TLS key leaked), injective agreement (always) | With the node's TLS key, the attacker relays an attestation from its own session with the node into the client's session. Without the key, an old attestation is replayed into a later honest session (only the timestamp window, not modelled, bounds this). |
| §3 `NO_CERTHASH` | nothing under TLS 1.3 | Redundant given a transcript-bound exporter. |
| §3 `WEAKTLS` (all fields) | server authentication only if the TLS key leaks | Synchronised exporter plus the genuine certificate's key. |
| §3 `WEAKTLS,NO_CERTHASH` | server authentication, no relay, cert binding — **without any key compromise** | Triple-handshake-style relay with the attacker's own certificate: the certificate hash is what stops it when the exporter is weak (defence in depth). |
| §3 `NO_SNI` (with or without `WEAKTLS`) | nothing beyond what the same TLS setting already loses | `serverName` is redundant for authentication in this model: the EKM and the credential's service name already bind it. It remains useful against misconfiguration and for logging. |
| §3 `NO_SERIAL` | agreement on the serial only | A node key holding two credentials: the attacker swaps which credential is presented. The peer is still the right node; matters only if credentials of one key differ in scope or revocation. |
| §3 `HTTP_ENDPOINT,NO_TYPESEP` | server authentication with TLS key leaked | Cross-binding oracle: the attacker terminates the client's §3 session with the stolen TLS key, asks the node's §9 endpoint to sign "nonce" = that session's EKM, and presents the result as a §3 attestation. Distinct `_type` (and the distinct `ekm`/`nonce` field names of canonical JSON) prevent it; any non-JSON encoding must keep both. |
| §7.6 `WEAKTLS` | server authentication, agreement, no relay, cert binding — **without any key compromise** | The authenticator has no explicit certificate hash, so a synchronised exporter alone lets the attacker relay it (as §3 `WEAKTLS,NO_CERTHASH`). RFC 9261 §5 forbids EAs on TLS 1.2 without Extended Master Secret; §3 forbids TLS 1.2 altogether. |
| §7.6 `NO_HC` | everything, without any key compromise | CertificateVerify over the Certificate message alone is a replayable signature: the attacker, who knows its own session's Finished key, recomputes Finished. The Handshake Context is what binds the proof. |
| §7.6 `NO_FINISHED` | nothing | The Finished MAC adds no authentication over the CertificateVerify signature on the Handshake Context; it is kept because RFC 9261 requires it and it confirms both exporters. |
| §9 `NO_CERTHASH` | everything, without any key compromise | Classic relay: the attacker forwards the client's nonce to the genuine node. |
| §9 `NO_NONCE` | injective agreement (replay) | Peer authentication still holds while the TLS key is secret. |
| §9 `NO_SNI` | nothing | Redundant, as in §3. |
| §6 `NO_ROLE` | mutual authentication when an agent TLS key leaks | Reflection: the attacker presents agent X's own certificate as server certificate and sends X's client proof back to X, which then believes it talks to itself. |
| §6 `NO_EKM` | mutual authentication; server-side **even with all TLS keys secret** | A client that presents no certificate signs `certificateSha256 = ''`; its proof from an earlier session is replayed by an attacker client that also presents none. Only the EKM binds such a proof. |
| §6 `NO_CERTHASH` | nothing under TLS 1.3 | Redundant, as in §3. |
| §6 `NO_SCOPE_CHECK` | delegation containment | A rogue node mints an agent credential outside its delegated scope. |
| §14 `NO_SEP` | client authentication and no-reflection, even with TLS keys secret | The server's own §3 proof is accepted as its client's proof when the client is the same node identity (self-connection, replicas sharing a credential: Tamarin's trace). By the same reflection, an attacker holding a server's TLS key could present the server's certificate as its client certificate and return the server's proof (argued, not separately checked). |
| §14 `NO_PEERNAME` | nothing under TLS 1.3 | Redundant given the peer exporter. |
| §14 `WEAKTLS` (all fields) | client authentication, if a node holding a credential for the server's **own name** is compromised and the client presents no certificate | Relay between two servers of the same name with a synchronised exporter. |
| §14 `WEAKTLS,NO_PEERNAME` | the same relay from a compromised node of **any other name** | `peerName` is what limits the weak-exporter relay to same-name servers (lemma `client_auth_if_no_compromised_node_for_server_name`). |
| §15 `NO_AUDIENCE` | authenticity, audience binding | A message for one recipient is accepted by another. |
| §15 `NO_CONTENT` | authenticity | Content substitution. |
| §15 `UNSHARED_CACHE`, `NO_CACHE` | injectivity | Replay to a second process of the same recipient (the spec's "MUST share the cache" is necessary). |
| §16 `TRY_ALL` | scoped server authentication | A compromised partner root issues a credential for the operator's name. |

### Root rotation (§7.7, `x509_rotation`)

The attacker controls the network, delivers every document, makes its own keys and may steal any
generation's root or recovery key. There is no clock: the hold-down is "accepted at some later step than
it became pending". That the owner sees a forged successor and its veto is applied by the client in time
is an explicit assumption (`Monitored`), used only where a recovery-key thief is considered.

| Property | Result |
|---|---|
| `rotation_authentic`: an accepted successor was made by the operator, or both current keys were stolen, or the recovery key was stolen and the owner's veto did not reach the client in time | verified |
| The root key alone never suffices; the recovery key alone does not while the owner's veto gets through | verified |
| A root thief cannot cancel a planned successor, nor (once the root is revoked) a lost-root one; the owner recovers from a stolen root | verified |
| A cancelled successor is never accepted; no planned successor after a revocation; scope never grows | verified |
| Generations are never skipped, repeated or reversed | verified (flag `CHAIN`) |
| Residual attacks exist: both keys stolen; recovery key stolen and the veto kept from the client | trace found (intended) |

`CHAIN` drops every restriction and proves only the generation lemmas. Restrictions only remove traces, so
an all-traces lemma proved without them holds with them. In the full model, induction adds each restriction
to the induction hypothesis and the proof runs out of memory.

| Rule removed | Attack |
|---|---|
| `NO_RECOVERY_SIG` | a thief of the root key alone rotates |
| `NO_VETO_RULE` (root-key vetoes count against planned successors) | no trace is left in which a planned rotation succeeds after a root thief's veto |
| `NO_REVOKE_FINAL` | a revoked root's veto still cancels the owner's recovery |
| `NO_CANCEL_PERM` | a vetoed successor is delivered again and accepted |
| `NO_GENERATION` | a generation is skipped |
| `NO_SCOPE` | the new root claims more names |
| `NO_PREV` | none: redundant in the model, where the operator never reuses a key across generations |

Read a variant only from the lemma `run.sh` names for it. Tamarin assumes `[reuse]` lemmas in later proofs,
and some are false in a variant, so other lemmas can come out "verified" there without meaning anything.

Not modelled: key-distinctness rules, lifetimes and the overlap period, the limits of 4 pending and 64/68
cancelled entries, revocation of the previous root, reuse of a recovery key. Vectors cover these.

### First use (§7.8, `x509_anchor_offer`)

The client takes the whole file from the attacker's network; any generation's keys may be stolen.

| Property | Result |
|---|---|
| `offer_binds_recovery`: a genuine generation-0 root is offered only with the operator's recovery key, unless that root key was stolen | verified |
| `anchor_id_authentic`: every anchor derived under an operator's `anchorId`, at any generation, is one the operator made, unless one of its keys was stolen | verified |
| `fingerprint_authenticates`: comparing the anchor fingerprint authenticates the anchor, whatever was stolen | verified |
| Residual attacks exist: an anchor entirely the attacker's; a stolen root key; a stolen recovery key (`residual_…`) | trace found (intended) |
| `NO_ROOT_SIG` (only the recovery key signs, as good as unsigned) | the genuine root is offered with the attacker's recovery key |
| `NO_CHAIN` (a later generation is accepted without its successors) | another operator's `anchorId` is claimed |

Not modelled: scope, lifetimes, limits, the proof the client verifies before asking, and revocations in
`root-rotation.json`. That comparing the fingerprint is sound follows directly from the hash; the lemma records it.

### Findings

1. **§9 rests on the TLS private key; §3 does not.** The HTTP binding authenticates "a party
   holding the private key of a certificate the node vouches for", not the node. Anyone with
   that key (a TLS-terminating proxy, CDN or load balancer, another host sharing a wildcard or
   SAN certificate, or a thief of the Web PKI key) can relay a fresh attestation from the genuine
   node: lemma `http_relay_with_tls_key_only` finds the attack with node key, authority, epoch
   and root all honest. The §3 binding resists the same attacker (`server_auth_peer` holds with
   `Reveal_TLS_Key`). §9.3 already says a TLS-terminating proxy "looks exactly like this attack",
   but `createAttestHandler` signs a *configured* `certificateDer`, so an operator who configures
   the proxy's certificate makes verification pass while moving trust to the proxy. Suggested
   text: state that the TLS private key is in the trusted base for §9, and prefer §3 where the
   TLS stack exposes exporters.
2. **Type and label separation are load-bearing**, not cosmetic: without them the §9 endpoint is
   a signing oracle for §3 proofs (given a leaked TLS key), and a §14 server proof reflects as a
   client proof. Canonical JSON's field names already separate §3 from §9, so a non-JSON encoding
   would have to keep `_type` and distinct field names.
3. **Clients without certificates rely on the exporter alone** (§6 agents, §14 peers). Under TLS
   1.3 this is sufficient, but any weakening of the exporter (TLS 1.2 without EMS, an
   implementation that lets the exporter be chosen) removes the second barrier. Presenting even a
   self-signed client certificate restores it. The TLS-1.3-only rule (§3) is therefore essential,
   not a preference.
4. **The message replay guarantee is per receiver deployment.** `audience` names a *name*, not a
   deployment: two independent deployments named the same (two consumers of one topic, staging
   and production with one name) each accept the same message once, so an attacker can deliver a
   message meant for one to the other. Within one deployment, sharing the cache is necessary, as
   §15.3 requires.
5. **Redundant fields.** `serverName` (§3, §9), `certificateSha256` (§3, §6) and `peerName` (§14)
   are not needed for authentication when the exporter is transcript-bound; the certificate hash
   and `peerName` become necessary when it is not. `credentialSerial` only fixes *which*
   credential of a node key was used.
6. **The RFC 9261 carriage (§7.6) drops the explicit fields safely, under TLS 1.3.** Its
   CertificateVerify signs only the Handshake Context exporter and the Certificate message, yet
   `tls_ea_binding` proves the same properties as `tls_binding`, as Finding 5 predicts. The cost is
   the defence in depth against a weak exporter: under `WEAKTLS` the authenticator is relayed
   without any key compromise, where the DSG1 frame's certificate hash still stopped it. The
   carriage is therefore only sound on TLS 1.3 (or TLS 1.2 with Extended Master Secret, which DCA
   does not use).

Code observations outside the models (not protocol flaws): `MessageVerifier`'s
`replayWindowSeconds` (default 600) is independent of the node verifier's
`maxAttestationAgeSeconds`, so raising the latter for queues without the former would let a
message be replayed after its cache entry expires (the comment says it must be at least
maxAge + skew, but it is not enforced); `createPeerServer`'s `allow` is optional and admits every
verified client by default, while §14.4 says the server MUST decide.

## Limitations

- Symbolic model: perfect cryptography (EUF-CMA signatures, random-oracle hash), no ML-DSA or
  Ed25519 specifics, no side channels, no computational bounds.
- TLS is abstract. The results assume the transcript-bound exporter of a full TLS 1.3
  (EC)DHE handshake; resumption, 0-RTT and QUIC/DTLS carriage are not modelled.
- No time (see table above): freshness windows, expiry, epochs, grace periods, the freeze attack
  and revocation latency are not analysed. Revocation and rollback are modelled as state only in `x509_rotation`.
- Single-name credentials and certificates; constraints, wildcards, ports and address matching
  are not modelled. Credentials' issuance evidence and `authorize()` are trusted.
- The models check the specification, not the TypeScript code; agreement between the two rests
  on code review and the conformance vectors.
- §7 (X.509 anchoring) is modelled as "root signs node key for names" (`tls_ea_binding` with the
  §7.6 carriage; the DSG1 carriage of §7.2 is `tls_binding` with a one-level chain). The
  authenticator's time and the certificate profile are not modelled; §8 (web binding) is not
  modelled.

## Per-run results

Generated from `results/*.summary`.

**`tls_binding`** (27.84s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (27 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (27 steps) |
| `attestation_injective_agreement` (all-traces) | verified (31 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (31 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (27 steps) |
| `attack_with_node_key` (exists-trace) | verified (17 steps) |
| `attack_with_authority_key` (exists-trace) | verified (18 steps) |

**`tls_binding+WEAKTLS`** (41.25s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (12 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (32 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (17 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (64 steps) |
| `no_relay` (all-traces) | falsified - found trace (13 steps) |
| `certificate_binding` (all-traces) | verified (30 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_authority_key` (exists-trace) | verified (15 steps) |

**`tls_binding+NO_EKM`** (24.19s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (13 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (32 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (13 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | falsified - found trace (13 steps) |
| `no_relay` (all-traces) | falsified - found trace (14 steps) |
| `certificate_binding` (all-traces) | verified (30 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_authority_key` (exists-trace) | verified (16 steps) |

**`tls_binding+NO_CERTHASH`** (18.21s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (27 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (27 steps) |
| `attestation_injective_agreement` (all-traces) | verified (31 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (31 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (27 steps) |
| `attack_with_node_key` (exists-trace) | verified (14 steps) |
| `attack_with_authority_key` (exists-trace) | verified (14 steps) |

**`tls_binding+NO_SNI`** (30.89s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (27 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (27 steps) |
| `attestation_injective_agreement` (all-traces) | verified (31 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (31 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (27 steps) |
| `attack_with_node_key` (exists-trace) | verified (17 steps) |
| `attack_with_authority_key` (exists-trace) | verified (18 steps) |

**`tls_binding+NO_SERIAL`** (30.12s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (27 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (27 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (12 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | falsified - found trace (12 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (27 steps) |
| `attack_with_node_key` (exists-trace) | verified (17 steps) |
| `attack_with_authority_key` (exists-trace) | verified (18 steps) |

**`tls_binding+WEAKTLS+NO_CERTHASH`** (19.88s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (11 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | falsified - found trace (11 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (11 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | falsified - found trace (11 steps) |
| `no_relay` (all-traces) | falsified - found trace (12 steps) |
| `certificate_binding` (all-traces) | falsified - found trace (11 steps) |
| `attack_with_node_key` (exists-trace) | verified (13 steps) |
| `attack_with_authority_key` (exists-trace) | verified (14 steps) |

**`tls_binding+WEAKTLS+NO_SNI`** (45.60s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (12 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (32 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (17 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (64 steps) |
| `no_relay` (all-traces) | falsified - found trace (13 steps) |
| `certificate_binding` (all-traces) | verified (30 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_authority_key` (exists-trace) | verified (15 steps) |

**`tls_binding+HTTP_ENDPOINT`** (36.64s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (27 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (27 steps) |
| `attestation_injective_agreement` (all-traces) | verified (31 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (31 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (27 steps) |
| `attack_with_node_key` (exists-trace) | verified (17 steps) |
| `attack_with_authority_key` (exists-trace) | verified (18 steps) |

**`tls_binding+HTTP_ENDPOINT+NO_TYPESEP`** (28.47s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `ekm_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (13 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (30 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (13 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (34 steps) |
| `no_relay` (all-traces) | falsified - found trace (14 steps) |
| `certificate_binding` (all-traces) | verified (29 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_authority_key` (exists-trace) | verified (16 steps) |

**`tls_ea_binding`** (15.43s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (10 steps) |
| `ems_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (29 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (29 steps) |
| `attestation_injective_agreement` (all-traces) | verified (41 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (41 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (29 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_root_key` (exists-trace) | verified (16 steps) |

**`tls_ea_binding+WEAKTLS`** (33.58s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (10 steps) |
| `ems_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (9 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | falsified - found trace (9 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (9 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | falsified - found trace (9 steps) |
| `no_relay` (all-traces) | falsified - found trace (10 steps) |
| `certificate_binding` (all-traces) | falsified - found trace (9 steps) |
| `attack_with_node_key` (exists-trace) | verified (12 steps) |
| `attack_with_root_key` (exists-trace) | verified (12 steps) |

**`tls_ea_binding+NO_FINISHED`** (13.20s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (9 steps) |
| `ems_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | verified (29 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | verified (29 steps) |
| `attestation_injective_agreement` (all-traces) | verified (41 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | verified (41 steps) |
| `no_relay` (all-traces) | verified (16 steps) |
| `certificate_binding` (all-traces) | verified (29 steps) |
| `attack_with_node_key` (exists-trace) | verified (14 steps) |
| `attack_with_root_key` (exists-trace) | verified (14 steps) |

**`tls_ea_binding+NO_HC`** (31.60s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (10 steps) |
| `ems_secrecy` (all-traces) | verified (4 steps) |
| `server_auth_peer` (all-traces) | falsified - found trace (14 steps) |
| `server_auth_peer_if_tlskey_secret` (all-traces) | falsified - found trace (14 steps) |
| `attestation_injective_agreement` (all-traces) | falsified - found trace (14 steps) |
| `attestation_injective_agreement_if_tlskey_secret` (all-traces) | falsified - found trace (14 steps) |
| `no_relay` (all-traces) | falsified - found trace (15 steps) |
| `certificate_binding` (all-traces) | falsified - found trace (14 steps) |
| `attack_with_node_key` (exists-trace) | verified (16 steps) |
| `attack_with_root_key` (exists-trace) | verified (16 steps) |

**`http_binding`** (18.29s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `http_injective_agreement` (all-traces) | verified (36 steps) |
| `http_certificate_binding` (all-traces) | verified (28 steps) |
| `http_server_auth_peer` (all-traces) | falsified - found trace (13 steps) |
| `http_server_auth_peer_if_tlskey_secret` (all-traces) | verified (29 steps) |
| `http_no_relay_if_tlskey_secret` (all-traces) | verified (18 steps) |
| `http_relay_with_tls_key_only` (exists-trace) | verified (14 steps) |

**`http_binding+NO_NONCE`** (19.11s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `http_injective_agreement` (all-traces) | falsified - found trace (12 steps) |
| `http_certificate_binding` (all-traces) | verified (28 steps) |
| `http_server_auth_peer` (all-traces) | falsified - found trace (12 steps) |
| `http_server_auth_peer_if_tlskey_secret` (all-traces) | verified (29 steps) |
| `http_no_relay_if_tlskey_secret` (all-traces) | verified (18 steps) |
| `http_relay_with_tls_key_only` (exists-trace) | verified (13 steps) |

**`http_binding+NO_CERTHASH`** (22.87s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `http_injective_agreement` (all-traces) | falsified - found trace (13 steps) |
| `http_certificate_binding` (all-traces) | falsified - found trace (13 steps) |
| `http_server_auth_peer` (all-traces) | falsified - found trace (13 steps) |
| `http_server_auth_peer_if_tlskey_secret` (all-traces) | falsified - found trace (13 steps) |
| `http_no_relay_if_tlskey_secret` (all-traces) | falsified - found trace (13 steps) |
| `http_relay_with_tls_key_only` (exists-trace) | verified (13 steps) |

**`http_binding+NO_SNI`** (21.27s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `http_injective_agreement` (all-traces) | verified (36 steps) |
| `http_certificate_binding` (all-traces) | verified (28 steps) |
| `http_server_auth_peer` (all-traces) | falsified - found trace (13 steps) |
| `http_server_auth_peer_if_tlskey_secret` (all-traces) | verified (29 steps) |
| `http_no_relay_if_tlskey_secret` (all-traces) | verified (18 steps) |
| `http_relay_with_tls_key_only` (exists-trace) | verified (14 steps) |

**`agent_delegation`** (136.10s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (27 steps) |
| `client_authenticates_server` (all-traces) | verified (76 steps) |
| `server_authenticates_client` (all-traces) | verified (76 steps) |
| `client_authenticates_server_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `server_authenticates_client_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `delegation_containment` (all-traces) | verified (46 steps) |
| `rogue_node_in_scope` (exists-trace) | verified (21 steps) |

**`agent_delegation+NO_ROLE`** (164.12s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `client_authenticates_server` (all-traces) | falsified - found trace (16 steps) |
| `server_authenticates_client` (all-traces) | falsified - found trace (16 steps) |
| `client_authenticates_server_if_tlskeys_secret` (all-traces) | verified (71 steps) |
| `server_authenticates_client_if_tlskeys_secret` (all-traces) | verified (71 steps) |
| `delegation_containment` (all-traces) | verified (46 steps) |
| `rogue_node_in_scope` (exists-trace) | verified (18 steps) |

**`agent_delegation+NO_EKM`** (508.08s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (29 steps) |
| `client_authenticates_server` (all-traces) | falsified - found trace (16 steps) |
| `server_authenticates_client` (all-traces) | falsified - found trace (16 steps) |
| `client_authenticates_server_if_tlskeys_secret` (all-traces) | verified (90 steps) |
| `server_authenticates_client_if_tlskeys_secret` (all-traces) | falsified - found trace (16 steps) |
| `delegation_containment` (all-traces) | verified (46 steps) |
| `rogue_node_in_scope` (exists-trace) | verified (19 steps) |

**`agent_delegation+NO_CERTHASH`** (233.92s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (27 steps) |
| `client_authenticates_server` (all-traces) | verified (76 steps) |
| `server_authenticates_client` (all-traces) | verified (76 steps) |
| `client_authenticates_server_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `server_authenticates_client_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `delegation_containment` (all-traces) | verified (46 steps) |
| `rogue_node_in_scope` (exists-trace) | verified (17 steps) |

**`agent_delegation+NO_SCOPE_CHECK`** (324.74s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (27 steps) |
| `client_authenticates_server` (all-traces) | verified (76 steps) |
| `server_authenticates_client` (all-traces) | verified (76 steps) |
| `client_authenticates_server_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `server_authenticates_client_if_tlskeys_secret` (all-traces) | verified (68 steps) |
| `delegation_containment` (all-traces) | falsified - found trace (17 steps) |
| `rogue_node_in_scope` (exists-trace) | verified (21 steps) |

**`peer_binding`** (75.12s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `server_authenticated_to_client` (all-traces) | verified (64 steps) |
| `client_authenticated_to_server` (all-traces) | verified (60 steps) |
| `client_authenticated_to_server_if_tlskeys_secret` (all-traces) | verified (52 steps) |
| `client_auth_if_no_compromised_node_for_server_name` (all-traces) | verified (40 steps) |
| `no_reflection` (all-traces) | verified (52 steps) |

**`peer_binding+NO_SEP`** (110.31s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `server_authenticated_to_client` (all-traces) | verified (66 steps) |
| `client_authenticated_to_server` (all-traces) | falsified - found trace (12 steps) |
| `client_authenticated_to_server_if_tlskeys_secret` (all-traces) | falsified - found trace (12 steps) |
| `client_auth_if_no_compromised_node_for_server_name` (all-traces) | falsified - found trace (12 steps) |
| `no_reflection` (all-traces) | falsified - found trace (12 steps) |

**`peer_binding+NO_PEERNAME`** (95.29s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `server_authenticated_to_client` (all-traces) | verified (64 steps) |
| `client_authenticated_to_server` (all-traces) | verified (60 steps) |
| `client_authenticated_to_server_if_tlskeys_secret` (all-traces) | verified (52 steps) |
| `client_auth_if_no_compromised_node_for_server_name` (all-traces) | verified (40 steps) |
| `no_reflection` (all-traces) | verified (52 steps) |

**`peer_binding+WEAKTLS`** (304.42s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `server_authenticated_to_client` (all-traces) | falsified - found trace (13 steps) |
| `client_authenticated_to_server` (all-traces) | falsified - found trace (21 steps) |
| `client_authenticated_to_server_if_tlskeys_secret` (all-traces) | falsified - found trace (25 steps) |
| `client_auth_if_no_compromised_node_for_server_name` (all-traces) | verified (62 steps) |
| `no_reflection` (all-traces) | verified (58 steps) |

**`peer_binding+WEAKTLS+NO_PEERNAME`** (259.24s)

| Lemma | Result |
|---|---|
| `executable_mutual` (exists-trace) | verified (22 steps) |
| `server_authenticated_to_client` (all-traces) | falsified - found trace (13 steps) |
| `client_authenticated_to_server` (all-traces) | falsified - found trace (21 steps) |
| `client_authenticated_to_server_if_tlskeys_secret` (all-traces) | falsified - found trace (25 steps) |
| `client_auth_if_no_compromised_node_for_server_name` (all-traces) | falsified - found trace (25 steps) |
| `no_reflection` (all-traces) | verified (58 steps) |

**`message_binding`** (19.28s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `authenticity` (all-traces) | verified (15 steps) |
| `audience_binding` (all-traces) | verified (16 steps) |
| `no_replay_per_receiver` (all-traces) | verified (2 steps) |
| `same_name_deployments_each_accept` (exists-trace) | verified (17 steps) |

**`message_binding+UNSHARED_CACHE`** (60.31s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `authenticity` (all-traces) | verified (15 steps) |
| `audience_binding` (all-traces) | verified (16 steps) |
| `no_replay_per_receiver` (all-traces) | falsified - found trace (18 steps) |
| `same_name_deployments_each_accept` (exists-trace) | verified (17 steps) |

**`message_binding+NO_CACHE`** (56.82s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `authenticity` (all-traces) | verified (15 steps) |
| `audience_binding` (all-traces) | verified (16 steps) |
| `no_replay_per_receiver` (all-traces) | falsified - found trace (18 steps) |
| `same_name_deployments_each_accept` (exists-trace) | verified (17 steps) |

**`message_binding+NO_AUDIENCE`** (13.28s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (13 steps) |
| `authenticity` (all-traces) | falsified - found trace (13 steps) |
| `audience_binding` (all-traces) | falsified - found trace (14 steps) |
| `no_replay_per_receiver` (all-traces) | verified (2 steps) |
| `same_name_deployments_each_accept` (exists-trace) | verified (17 steps) |

**`message_binding+NO_CONTENT`** (10.93s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `authenticity` (all-traces) | falsified - found trace (12 steps) |
| `audience_binding` (all-traces) | verified (16 steps) |
| `no_replay_per_receiver` (all-traces) | verified (2 steps) |
| `same_name_deployments_each_accept` (exists-trace) | verified (16 steps) |

**`scoped_anchors`** (7.91s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `scoped_server_auth` (all-traces) | verified (27 steps) |

**`scoped_anchors+TRY_ALL`** (18.83s)

| Lemma | Result |
|---|---|
| `executable` (exists-trace) | verified (12 steps) |
| `scoped_server_auth` (all-traces) | falsified - found trace (16 steps) |
