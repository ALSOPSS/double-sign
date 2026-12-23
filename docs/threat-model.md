# Threat model

## Adversaries in scope

| Adversary | Capabilities |
|---|---|
| **Network attacker** | Redirects or intercepts traffic (DNS poisoning, BGP hijack, on-path relay) |
| **Domain-infrastructure attacker** | Controls DNS records, the registrar account or the TLD registry. Can therefore obtain CA-valid domain certificates. |
| **Rogue or compromised Web PKI CA** | Issues valid certificates for any name |
| **Node compromise** | Steals one node's private key and credential |
| **Node authority compromise** | Steals an authority's operational signing key |
| **Stale-metadata attacker** | Replays old trust metadata, or withholds new metadata from a client |
| **Rogue or compromised node (extension)** | Uses its delegation key to enroll agents, or tries to exceed its delegation |

## Scenarios (whitepaper §6) and how they are stopped

| # | Scenario | Mechanism | Test |
|---|---|---|---|
| 6.1 | DNS hijack plus valid domain cert | Attacker lacks a node credential. Replaying the real credential fails because the attestation must be signed by `nodeKey`. | `verifier.test.ts › §6.1`, `tls.test.ts › §6.1 DNS hijack` |
| 6.1 | Fraudulent cert plus relay of the genuine node's frame (MITM) | The attestation binds the TLS exporter secret and certificate hash; a relayed frame belongs to another session. | `tls.test.ts › §6.1 fraudulent cert` |
| 6.2 | Registrar or TLD compromise | The node anchor is outside DNS. Authorities issue only on non-DNS evidence (`authorize`). Self-made authorities are not in the epoch. | `verifier.test.ts › §6.2` |
| 6.3 | IP route hijack | The IP address alone proves nothing; the attacker cannot produce an EKM-bound signature. | `verifier.test.ts › §6.3` |
| 6.4 | Node key theft | Revocation by key or serial through an emergency list, effective immediately and stapleable by any server. Monthly re-keying bounds the exposure. | `verifier.test.ts › §6.4` (×2) |
| 6.5 | Node authority key theft | Revoke the authority key (all its credentials die). Constraints limit what it could issue meanwhile. Clients re-check constraints. | `verifier.test.ts › §6.5`, `authority constraints` |
| §4 | Rollback or replay of old metadata | Version watermarks, equivocation detection, refusal of expired metadata | `trust.test.ts › epoch metadata` |
| §4 | Freeze (withholding updates) | Epoch `notAfter` and revocation `expires`; clients fail closed | `trust.test.ts › freeze attack` |
| §5 | Interrupted monthly rotation | Grace window, then strict `epoch-not-accepted` | `verifier.test.ts › §5` |
| §7 | Tenant impersonation on a shared IP | Credentials are scoped by `services`; the attestation is bound to SNI | `verifier.test.ts › §7` |
| ext | Node grants itself more than the root allowed | Delegation scope and lifetime are checked against the epoch-signed `agents` ceiling at issuance and at every verification | `delegation.test.ts › Delegated authority limits` |
| ext | Node issues agents outside its delegation, or for another node | Agent credentials are checked against their own delegation's key, scope, roles, lifetime and expiry | `delegation.test.ts › a node refuses…`, `…signed by its own parent node` |
| ext | Stolen agent credential, relayed or reflected proof | The proof is signed by the agent's own key and bound to the EKM, the sender's certificate and its side of the connection | `delegation.test.ts › Proof of possession` |
| ext | Compromised node | Root `revokedNodes` stops the node, its delegation and every agent under it. Nodes revoke their own agents with signed, per-delegation lists. | `delegation.test.ts › Revocation and offline trust` |
| ext | Offline agent never hears of a revocation | Fail closed once the root revocation list is older than `maxTrustAgeSeconds` | `delegation.test.ts › fails closed beyond the offline trust window` |
| §7 | Downgrade to plain TLS | The client requires the frame; a missing frame, bad magic or timeout aborts | `tls.test.ts › downgrade` (×2) |
| §9 | Fraudulent certificate plus relay of the attest request to the genuine node | The node signs the hash of its own certificate, which differs from the one the client saw | `http.test.ts › §6.1 MITM`, vectors `MITM: client saw a different TLS certificate` |
| §9 | Replayed HTTP proof | It carries another request's nonce | `http.test.ts › rejects a replayed proof` |
| §9 | Proof made for one binding used for the other | `_type` differs per binding (`dsign/attestation` vs `dsign/http-attestation`) | `http.test.ts › never accepts a §3 frame proof…` |
| §14 | Client proof relayed to another server or session | `peerName` names the server; the EKM (own label) binds the session | `peer.test.ts › §14 relay` (×2), vectors `peerCases` |
| §14 | Server proof reflected as a client proof, or the reverse | Separate `_type` and exporter label | `peer.test.ts › §14 reflection` |
| §14 | Valid but unwanted client | Server allow policy after verification → `peer-not-allowed` | `peer.test.ts › refuses a verified client…` |
| §15 | Replayed message | (`credentialSerial`, `messageId`) remembered for the acceptance window → `replayed` | `message.test.ts › refuses a replay…` |
| §15 | Message redirected to another receiver, or altered | `audience` and `contentSha256` are signed | `message.test.ts › meant for another receiver`, `altered content` |
| §15 | Sender blocks another sender's message by reusing its ID | Replay cache keyed by sender credential; only verified messages are recorded | `message.test.ts › one sender cannot block…`, `a rejected message does not consume its ID` |
| §16 | A partner's (possibly compromised) root vouches for your names | The anchor is selected by name before verifying; only the most specific scope's root is used | `scoped.test.ts › a partner root cannot vouch…` |
| §8 | DNS hijack or mis-issued certificate serving a fake website | The attacker's pages don't match a manifest signed under the pinned root, and their own manifest isn't issued by it | `site.test.ts › rejects a hijacker's manifest…`, `…content that differs` |
| §8 | Tampered manifest | The manifest is signed by the site certificate's key | `site.test.ts › rejects a manifest edited after signing` |
| §8 | Older genuine site replayed (rollback to vulnerable files) | `sequence` watermark per origin; `expires` bounds replay | `site.test.ts › refuses expired, revoked and replayed manifests` |
| §8 | Manifest for one host reused on another | `origin` must match and the site certificate must cover the host | `site.test.ts › binds the manifest to its origin…` |
| §1 | Parser differentials (duplicate keys, number forms, alternate base64url, time or name spellings) make two implementations read one document differently | One spelling per value: strict JSON, base64url, hex, time, name and address rules, all `malformed` otherwise | vectors `strict-encoding.json` |
| §7 | A stolen site key signs node proofs, or an organization's ordinary TLS certificate is used as a DCA credential | Exactly one purpose OU per certificate (`DCA node`, `DCA site`, `DCA revocation`), checked for every use | vectors `x509-profile.json` `nodeCases` |
| §17 | Proof stripped on a name that is known to use DCA, so the client sees "server without DCA" | Root-signed must-attest requirement from configuration: `dca-absent` (enforce) instead of a fallback; `binding-too-weak` for a weaker binding | vectors `policy.json` `requireCases` |
| §4 | Client clock set back, so expired credentials or metadata look current | Persisted time floor from verified evidence → `clock-untrusted` | vectors `policy.json` `nodeCases` |
| §15 | Stolen key of one of several credentials for a sender name re-signs a delivered message under the other serial | Replay cache keyed by (`anchorId`, verified sender name, message ID), not by credential | `formal/comparison/webhook.spthy` (`CACHE_BY_NAME`, `ONE_CRED`) |
| §7.7 | Network or DNS attacker staples a forged root successor | Every successor needs the current root key and the recovery key (`planned`) or the recovery key (`lost-root`), plus the new root key; the forged one is ignored (`threshold-not-met` / `unknown-authority`) | vectors `x509-rotation.json` `network-attacker-forged-successor`, `attacks.test.ts › X.509 root rotation` |
| §7.7 | Stolen root key: attacker publishes a `planned` successor or vetoes the owner's | `planned` also needs the recovery key; a root-key veto cannot cancel a `planned` successor; the owner revokes the root and recovers with `lost-root` | vectors `root-thief-planned-successor`, `root-thief-veto-against-pending-planned`, `stolen-root-revoked-then-lost-root-recovery`, `root-thief-revokes-root` |
| §7.7 | Stolen recovery key: attacker publishes a `lost-root` successor | Held for the 60-day hold-down; the root key vetoes it; the attacker's successor cannot widen the name scope | vectors `recovery-thief-lost-root-vetoed-by-root`, `recovery-thief-lost-root-not-accepted-before-60-days`, `recovery-thief-equivocation`, `attacks.test.ts › K: stolen recovery key` |
| §7.7 | Rollback to an older root, replay of an old successor, or rival successors | `generation` must be exactly one more; a second pending successor is `metadata-conflict`; at most 4 pending | vectors `successor-chain`, `pending-cap-and-rival-successors`, `two-planned-rotations` |
| §7.7 | Stolen recovery key: attacker floods vetoes to push the owner's veto out of a bounded cancelled set and revive its successor | Nothing is evicted: at 64 hashes a veto naming no pending successor is refused (`malformed`), one naming a pending successor is always recorded; the set is cleared only on acceptance | vectors `recovery-thief-veto-flood-cannot-revive-vetoed-successor`, `cancelled-set-refuses-at-64`, `cancelled-set-records-pending-veto-at-64` |
| §7.7 | Stolen recovery key: attacker grows the cancelled set without bound by making its own successors pending and vetoing them | At 68 cancelled hashes no new successor becomes pending (`malformed`), so the set holds at most 72; a veto of an already pending successor is still recorded | vectors `recovery-thief-self-veto-growth-stops-at-cap`, `cancelled-set-68-refuses-new-pending-successor`, `cancelled-set-68-still-records-veto-of-pending` |
| §7.7 | Clock set back to shorten the hold-down | Hold-down counts from the first sighting, raised to the time floor; a clock below the floor does not accept | vectors `clock-below-time-floor-for-new-successor`, `clock-set-back-during-hold-down` |
| §7.7 | Saved rotation state edited on disk | Every saved document is re-verified on load | vectors `saved-state-pending-reverified`, `saved-state-anchor-reverified`, `x509-rotation.test.ts › refuses saved state…` |
| §7.8 | First visit: a network attacker offers the genuine root with its own recovery key, to rotate it away later | The offer is signed by the root key too (`threshold-not-met`); the anchor fingerprint covers both keys | vectors `x509-anchor-offer.json` `offer-recovery-key-swapped`…; `formal/x509_anchor_offer.spthy` |
| §7.8 | A site claims another operator's `anchorId` | At generation 0 the ID is the root's hash and the root signs; later generations need the signed chain | vectors `offer-anchor-id-of-another-operator`, `offer-later-generation-claimed`, `offer-chain-…` |
| §7.8 | First visit: the attacker offers an anchor entirely its own, or has stolen the root key | **Not prevented.** Trust on first use; only comparing the fingerprint elsewhere, or a name log, detects it | §7.8 "What remains"; lemmas `residual_…` |
| §18 | Oversized or signature-heavy input, or a replay-cache flood | Size, count and signature-entry limits checked before any signature; the replay cache refuses (`replay-cache-full`) rather than evicting a live entry | vectors `policy.json` `nodeCases`, `signatureCases` |

## What is *not* protected

These limitations are stated plainly; whitepaper §6.5 and §7 make the same points.

- **A threshold of root keys compromised.** The attacker can authorize anything. Mitigations are custody separation, an independent recovery role and publication monitoring. Recovery requires re-provisioning clients out of band.
- **Node key plus credential stolen, used from inside the authorized prefix.** This works until the key is revoked or the credential expires. Combining theft with a route hijack of that prefix defeats address matching. Revocation and short epochs are the controls.
- **Denial of service.** Route hijacks, metadata withholding (clients fail closed) and resource exhaustion all remain possible; protocol §18 bounds the work any one input can cause, but not the number of inputs. Double Sign trades availability for authenticity by design.
- **Shared dependencies.** If the same people, systems or credentials control both the domain's DNS and the node authority's issuance evidence, the second signature adds little. Independence must be organizational, not just cryptographic.
- **Unprotected clients.** Ordinary browsers do not enforce Double Sign. Protection applies only to clients that use this library, or to a future standardized extension.
- **Issuance evidence quality.** The library enforces constraints but cannot judge whether an authority's `authorize` decision was sound.
- **Delegated revocation is not instant offline.** A disconnected agent learns of a revoked node or agent only when trust material reaches it. The maximum offline trust window bounds this; it does not remove it.
- **A stolen delegation key** can enroll agents within that node's scope until the delegation, node or key is revoked or expires.
- **Endpoint compromise beyond keys.** If the server application itself is compromised, authentication cannot help.

## Design choices with security implications

- **TLS 1.3 only.** TLS 1.2 exporters without Extended Master Secret are vulnerable to triple-handshake-style attacks.
- **No session resumption, no 0-RTT, no early exporter.** Every DCA connection, in every binding, gets a full handshake and a full certificate and hostname check (protocol §3).
- **Fail closed everywhere.** Missing frames, stale metadata and unknown authorities all reject. Stapled metadata that fails verification is ignored and is never treated as a reason to accept.
- **Constraints are checked twice,** at issuance and at verification, so a compromised authority cannot exceed its delegation in the eyes of clients.
- **Recovery keys must be disjoint from root keys,** which is enforced when roots are created and validated.

## Possible future hardening

- Transparency logging of node credentials and trust metadata (CT-style), so that misissuance is detectable.
- A TLS extension or certificate extension carrying the attestation in place of an application-layer preamble, which would make browser integration feasible.
- Post-quantum TLS key exchange (X25519MLKEM768). DCA signatures are ML-DSA-65 by default (0.2.0), but the TLS session itself is still classical, so traffic recorded today could be decrypted later.
