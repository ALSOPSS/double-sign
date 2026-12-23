# Protocol specification (v1)

This document is normative for interoperating implementations. The key words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 0. Overview

Double Sign (DCA) lets any program check that the server it reached is the operator's real server. This holds even when DNS, the domain registrar or a Web PKI certificate authority has been subverted. A server proves this with a second signature, from a key anchored outside the Web PKI, on top of the ordinary TLS certificate.

The protocol has one **core** and several **bindings**. An implementation picks the bindings it needs and implements the core once.

| Part | Sections | What it defines |
|---|---|---|
| **Core** | §1, §2, §4, §5 | Signing, documents, trust metadata, verification and constraints |
| **Anchoring** | §2 (DCA metadata) or §7 (X.509 root) | How a node's key chains to the operator's root |
| **TLS frame binding** | §3 | A proof sent right after the TLS handshake, bound to the TLS exporter. Fits new protocols and tunnels. |
| **HTTP binding** | §9 | A proof fetched with an ordinary HTTPS request and bound to a client nonce and the TLS certificate. Fits existing HTTPS services and any language. |
| **Web content binding** | §8 | A signed manifest of a website's files. Fits sites behind CDNs and, later, browsers. |
| **Mutual agents** | §6 | Both sides authenticate, with node-issued credentials for agents |
| **Peer binding** | §14 | Both ends are nodes with their own credentials: service to service, replicas, organizations |
| **Message binding** | §15 | A proof carried with one message: webhooks, queues, mail, files |
| **Scoped anchors** | §16 | One client trusts several roots, each only for its own names; the authority setups |
| **Registries** | §10 | Every name, label, path and code the protocol defines, in one place |
| **Versioning and extensibility** | §11 | How documents evolve, what to do with unknown fields, and the JSON Schemas |
| **Programming interface** | §12 | The facts → evidence → result shape every implementation exposes, and trust-anchor files |
| **Conformance profiles** | §13 | Named sets of requirements an implementation claims, each with its vectors |
| **Requiring proofs** | §17 | Root-signed requirements that a name present a proof, so a stripped proof is not mistaken for a server without DCA |
| **Resource limits** | §18 | Bounds on sizes, counts, caches and time, so a peer cannot make a verifier do unbounded work |
| **Root discovery** | §19 | How general clients (browsers) could learn roots for names they were never configured for |
| **Key compromise and root rotation** | §20 | Planned rotation, compromise below and above the threshold, and what to do for each key below the root |
| **Incremental deployment** | §21 | The invariants that keep DCA from breaking existing HTTPS |
| **Credential renewal** | §22 | Renewal rules that keep operational pressure from weakening issuance |

Conformance is checked against the language-neutral vectors in `vectors/` (see `docs/conformance.md`). A conforming implementation states which profiles (§13) it implements.

**Choosing a binding:**
- Use §3 when you control both ends of a connection.
- Use §9 to add DCA to an existing HTTPS API, or when the client's TLS stack doesn't expose exporters.
- Use §8 for websites.
- Use §14 when both ends are servers or services with their own credentials.
- Use §15 when sender and receiver never share a connection.
- Use §16 to trust more than one operator's root.
- Use §17 to make a name's proof mandatory, so that removing it is detected.
- Programs that can't be changed can use the `dca tunnel` and `dca serve` proxies, which speak §3 on their behalf.

## 1. Primitives

| Item | Definition |
|---|---|
| Signature algorithm | ML-DSA-65 ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)), pure mode with an empty context, is the default. Ed25519 ([RFC 8032](https://www.rfc-editor.org/rfc/rfc8032)), pure mode, MUST also be accepted. A key's `algorithm` field (`ml-dsa-65` or `ed25519`) selects which applies. |
| Public key encoding | Raw public key, base64url without padding: 1952 bytes for ML-DSA-65, 32 for Ed25519 |
| Signature encoding | base64url without padding: 3309 bytes for ML-DSA-65, 64 for Ed25519 |
| X.509 algorithm identifiers | ML-DSA-65 `2.16.840.1.101.3.4.3.18` ([RFC 9881](https://www.rfc-editor.org/rfc/rfc9881)), Ed25519 `1.3.101.112` ([RFC 8410](https://www.rfc-editor.org/rfc/rfc8410)) |
| Key ID | Lowercase hex of SHA-256(raw public key). Verifiers MUST recompute it and reject a mismatch. |
| Timestamps | `YYYY-MM-DDTHH:MM:SS[.f]Z`: UTC with a literal `Z`, 0 to 3 fractional digits, a date that exists in the proleptic Gregorian calendar, hour ≤ 23, minute ≤ 59, second ≤ 59 (no leap second). Anything else, including `+00:00`, a missing zone, lowercase `t`/`z` and RFC 1123 dates, is `malformed`. Times are compared as integer milliseconds since 1970-01-01T00:00:00Z. Implementations MUST NOT use a general date parser that accepts other forms or reads zone-less strings as local time. |
| Numbers | Integers only, see §1.1. |
| base64url | RFC 4648 §5 alphabet (`A–Z a–z 0–9 - _`), no padding, no whitespace, length not of the form 4n+1, and all trailing bits zero, so each byte string has exactly one encoding. Each field has an exact decoded length: `ekm`, `nonce`, `certificateSha256`, `contentSha256` and the site manifest hashes 32 bytes (43 characters); `messageId` 16 bytes (22 characters); Ed25519 public keys 32 bytes (43) and signatures 64 bytes (86); ML-DSA-65 public keys 1952 bytes (2603) and signatures 3309 bytes (4412). A field that violates any of these is `malformed`; a signature entry that violates them is ignored (§1.3) and does not count toward a threshold. |
| Hex | Key IDs and serials are lowercase hex (`0-9a-f`) of the exact length the field defines. Uppercase is `malformed`. |

- **Ed25519 public keys.** A verifier MUST reject, when it imports the key, an Ed25519 public key whose `y` (the encoding with bit 255 cleared, little-endian) is not below p = 2^255 − 19, or that encodes a point of small order (y ∈ {0, 1, p − 1, ±2707385501144840649318225287225658788936804267575313519463743609750303402022}, either sign bit) → `malformed`.
- **Ed25519 signatures.** A signature whose S (bytes 32–63, little-endian) is not below L = 2^252 + 27742317777372353535851937790883648493 MUST NOT verify.
- **ML-DSA-65** is verified in pure mode with an empty context (FIPS 204 Algorithm 3 with ctx = ""). A signature made with a non-empty context, with HashML-DSA, or with the internal interface (no domain-separation prefix) MUST NOT verify.
- **Signing.** ML-DSA-65 signers SHOULD use the hedged variant (fresh randomness per signature). Signers SHOULD verify each signature before releasing it, as a countermeasure to fault attacks.

### 1.1 Canonical JSON

`canonicalize(v)` is JCS ([RFC 8785](https://www.rfc-editor.org/rfc/rfc8785)) restricted to integers:

- **Objects:** members sorted by key, comparing keys as sequences of UTF-16 code units (so `"😀"`, U+D83D U+DE00, sorts before `"￿"`). An absent property is omitted; a property whose value is `null` is serialized as `null`. Absent and `null` are different values.
- **Strings:** `"` and `\` escaped as `\"` and `\\`; U+0008, U+0009, U+000A, U+000C, U+000D as `\b \t \n \f \r`; every other code point below U+0020 as `\u00xx` with lowercase hex; everything else, including `/`, U+007F, U+2028 and U+2029, written as itself in UTF-8. No Unicode normalization is applied.
- **Numbers:** integers in ±(2^53−1), written in shortest decimal form.
- **Separators:** no whitespace.
- **Rejected inputs:** non-plain objects, non-integer or out-of-range numbers, and strings that contain a lone surrogate.

**Parsing.** A received document MUST satisfy all of the following, else `malformed`:

1. The bytes are valid UTF-8 (no overlong forms, no encoded surrogates, no truncated sequences) with no byte order mark. Implementations MUST NOT replace invalid bytes with U+FFFD.
2. The text is JSON ([RFC 8259](https://www.rfc-editor.org/rfc/rfc8259)) with whitespace limited to space, tab, LF and CR.
3. Every number token matches `-?(0|[1-9][0-9]*)`, is not `-0`, and lies within ±(2^53−1). Fractions and exponents (`1.0`, `1e2`) are rejected even when their value is an integer.
4. No string, escaped (`"\ud800"`) or raw, contains a lone surrogate.
5. Objects and arrays nest at most 32 levels deep (the outermost value counts as level 1).
6. No object has two members with the same name, compared after unescaping (I-JSON, [RFC 7493](https://www.rfc-editor.org/rfc/rfc7493)), because parsers disagree on which one wins.

### 1.2 Signing input

```
signing_input(body) = UTF-8("double-sign/v1\n" || canonicalize(body))
```

Every body carries `_type` and `specVersion: 1`. Verifiers MUST check `_type` before they interpret a body. This stops a signature on one document type from being accepted as another.

### 1.3 Envelope and thresholds

```json
{ "signed": { "_type": "...", "specVersion": 1, ... },
  "signatures": [ { "keyId": "<hex>", "sig": "<base64url signature>" } ] }
```

A *role* is `{ keyIds: string[], threshold: n }`. An envelope satisfies the role when at least `n` **distinct** key IDs listed in the role have valid signatures. Verifiers MUST ignore signatures that are malformed, duplicated or from keys outside the role, and MUST NOT count them toward the threshold.

- A verifier MUST attempt to verify at most one signature per key ID listed in the role, and MUST NOT verify a signature whose key ID is not in the role. For each key ID only the **first** entry carrying it, in array order, is considered: if that entry is malformed (§1 encodings) or its signature does not verify, the key ID contributes nothing, even when a later entry under the same key ID would verify.
- An envelope with more signature entries than the number of keys that could sign it (the role's key count; for a root transition, the union of the old `roles.root`, the old `roles.recovery` and the new `roles.root`; 1 for a document signed by a single key) is `malformed`, checked before any signature is verified. Every entry counts, including a malformed one that §1.3 otherwise ignores. No envelope may carry more than 64 entries (§18).
- Two entries under one key ID count once: with threshold 2 they are `threshold-not-met`.
- A malformed signature entry is ignored, not `malformed`, even though the schemas (§11.3) describe only well-formed entries.

### 1.4 Names, addresses and integer ranges

**Names.** `serverName`, `peerName`, `audience`, credential `services[].domain` and authority constraint domains are DNS names in ASCII letter-digit-hyphen form: labels of 1 to 63 characters from `a-z 0-9 -`, not starting or ending with `-`, at most 253 characters in all. Internationalized names MUST be given as A-labels (`xn--…`). A verifier normalizes a name it receives from its own side (SNI, its own `peerName` or `audience`) by:

1. rejecting it as `malformed` if it contains any character outside U+0021–U+007E. This check comes **before** case folding: case folding maps U+212A KELVIN SIGN to `k`, which would otherwise let `Kexample.test` match `kexample.test`;
2. removing exactly one trailing `.`, so `api.example.test.` equals `api.example.test`;
3. lowercasing ASCII letters.

Signers apply the same normalization before signing. A signed name that is not already in normalized form (uppercase letters, a trailing dot) is `malformed`. A wildcard is allowed only in credential services (and in the name patterns of §2.7 and §16.1) and only as the whole first label (`*.example.test`); it matches exactly one label.

**IP addresses and networks.** IPv4 octets are decimal without leading zeros (`192.0.2.01` is `malformed`). IPv6 zone IDs are rejected. Only IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) are treated as the IPv4 address they carry; IPv4-compatible (`::a.b.c.d`) and NAT64 (`64:ff9b::/96`) addresses are IPv6. A network `addr/p` has `p` written without leading zeros, within 0–32 (IPv4) or 0–128 (IPv6), and no address bits set beyond `p` (`10.0.0.5/8` is `malformed`). An IPv4-mapped network `::ffff:a.b.c.d/p` means the IPv4 network `a.b.c.d/(p−96)` and requires `p ≥ 96`.

**Integer ranges.** Outside these ranges a document is `malformed`:

| Field | Range |
|---|---|
| `version` (root, epoch, revocations, agent revocations) | 1 … 2^53−1 |
| `epoch` | 0 … 2^53−1 |
| `threshold` | 1 … number of keys in the role |
| `graceSeconds` | 0 … 31 557 600 (one year of 365.25 days) |
| `maxCredentialLifetimeSeconds` | 1 … 315 576 000 (ten years of 365.25 days) |
| `notAfter − notBefore` of an epoch, node credential, node delegation or agent credential | greater than 0, at most 315 576 000 s |
| `port` | 1 … 65535 |

**Clock skew.** `s` is the verifier's tolerated clock difference, `clockSkewSeconds`, default **300 s**, the same for every verifier and binding (§10.4). Comparisons that this document writes without `s` use none.

**Validity boundaries.** With clock skew `s`, a credential is accepted while `now − s ≤ notAfter` and `now + s ≥ notBefore`: exactly at `notAfter + s` it is accepted, one millisecond later it is `credential-expired`.

## 2. Documents

### 2.1 Root, `dsign/root`

| Field | Type | Notes |
|---|---|---|
| `version` | int ≥ 1 | +1 per change |
| `expires` | time | |
| `keys` | map keyId → PublicKeyInfo | |
| `roles.root` | Role | |
| `roles.recovery` | Role? | Key IDs MUST be disjoint from `roles.root` |
| `roles.epoch` | Role | |
| `roles.revocation` | Role | |

**Initial trust.** The initial root is provisioned out of band. It MUST satisfy its own `roles.root` threshold.

**Root transition.** Root N+1 is accepted after root N if and only if all of the following hold:

- `version == N + 1`;
- it satisfies its *own* `roles.root` threshold;
- it satisfies root N's `roles.root` threshold **or** root N's `roles.recovery` threshold.

Clients MUST apply roots strictly in order. A client MAY apply root updates while its current root is expired.

A verifier checks a proposed root in this order and reports the first failure:

1. structure (the table above, §1, §1.4) → `malformed`; `specVersion` → `unsupported-version`;
2. the §1.3 signature-count rule, against the union of the old `roles.root`, the old `roles.recovery` and the new `roles.root` → `malformed`;
3. `version ≤ N`, including a second delivery of the current root → `rollback` (unlike epochs, an identical root is not a no-op);
4. `version > N + 1` → `malformed` (roots are never skipped);
5. its own `roles.root` threshold → `threshold-not-met`;
6. root N's `roles.root` threshold, else root N's `roles.recovery` threshold → `threshold-not-met`.

**Role key changes.** If `roles.epoch` changes between root versions, the client MUST discard stored epochs that no longer verify and reset the epoch version watermark to the highest version it retained. The same applies to `roles.revocation`.

### 2.2 Epoch, `dsign/epoch`

| Field | Type | Notes |
|---|---|---|
| `version` | int ≥ 1 | Monotonic across *all* epoch publications |
| `epoch` | int ≥ 0 | Monotonic. Default numbering is months since 2000-01. |
| `notBefore`, `notAfter` | time | The metadata is unusable after `notAfter` |
| `graceSeconds` | int ≥ 0 | How long the previous epoch stays accepted after this one starts |
| `keys` | map | Authority keys |
| `authorities[]` | `{ name, keyIds, threshold, constraints: { domains[], networks[] } }` | Names unique |
| `revokedCredentials[]`, `revokedKeys[]` | string[] | Required; `[]` when nothing is revoked |

**Accepting an epoch update.** The update MUST:

- satisfy `roles.epoch`;
- have `version` greater than the watermark (an equal version with an identical body is a no-op; an equal version with a different body is `metadata-conflict`);
- have `epoch` no lower than the newest stored epoch;
- not already be past `notAfter`.

A verifier checks these in the following order and reports the first failure. Update checks use the time `t` without the clock skew.

1. Structure (the table above, §1, §1.4, §5) → `malformed`; `specVersion` → `unsupported-version`.
2. `version` equals the watermark and the body is identical (§1.1 canonical form) to the stored epoch of that version → no change, reported as success. Its signatures need not be verified (§18), so a re-delivery with broken signatures is also no change.
3. The §1.3 signature-count rule (`roles.epoch`'s key count) → `malformed`; the `roles.epoch` threshold → `threshold-not-met`.
4. `version` below the watermark → `rollback`; `version` equal to the watermark (a different body, or none stored at that version) → `metadata-conflict`.
5. `t > notAfter` → `metadata-expired`.
6. `epoch` lower than the highest stored epoch number → `rollback`.

Clients SHOULD retain the three newest epochs.

**Accepted epochs at time t** (with clock skew `s`):

- `active` is the stored epoch with the highest number that has `notBefore ≤ t + s`. If there is none, the result is `no-epoch`.
- If `t − s > active.notAfter`, the result is `metadata-expired` and the client fails closed.
- The previous started epoch is also accepted while `t − s ≤ active.notBefore + active.graceSeconds` and `t − s ≤ previous.notAfter`.

### 2.3 Revocations, `dsign/revocations`

| Field | Type | Notes |
|---|---|---|
| `version` | int ≥ 1 | |
| `issuedAt` | time | |
| `expires` | time | |
| `revokedCredentials[]` | string[] | Required; `[]` when nothing is revoked |
| `revokedKeys[]` | string[] | Required; `[]` when nothing is revoked |

Every entry MUST match its grammar; a list with any other entry is `malformed` and is not applied (none of its entries take effect):

| Field | Entry grammar |
|---|---|
| `revokedCredentials[]` | credential serial, `^[0-9a-f]{16,64}$` |
| `revokedKeys[]` | key ID, `^[0-9a-f]{64}$` |
| `revokedNodes[]` | node ID, as `nodeId` in §2.4 (non-empty string) |

Entries are compared as exact strings. Because the grammar admits one spelling per value, exact comparison is also value comparison: an uppercase or zero-padded spelling is rejected, never silently ignored. The same rule applies to the revocation fields of `dsign/epoch` (§2.2) and `dsign/agent-revocations` (§6.4).

The list is signed by `roles.revocation`. Update rules are the same as for epochs, steps 1–5 of §2.2 in the same order with `roles.revocation` and `expires` in place of `roles.epoch` and `notAfter`: an identical list at the watermark is no change; `version` below the watermark is `rollback`; equal with a different body is `metadata-conflict`; `t > expires` (no skew) is `metadata-expired`. The accepted list replaces the one held.

The **effective revocation set** is the union of the revoked entries across all retained epochs and the current list.

- `required` mode is the default. A missing list, an expired one (`t > expires`, with no skew, the same instant at which an update is refused), or one with `t − issuedAt > maxRevocationAgeSeconds + s` (default 172,800 s) is `stale-revocations`.
- `optional` mode is an explicit opt-out: a stale list is still applied and its staleness is not an error, except as below.
- In either mode, a held list with `t − issuedAt > maxTrustAgeSeconds + s` (default 604,800 s, as in §6.6) is `stale-revocations`.
- Every test vector file states its policy; one that states none uses these defaults (`docs/conformance.md`).

### 2.4 Node credential, `dsign/node-credential`

| Field | Type | Notes |
|---|---|---|
| `serial` | 16–64 lowercase hex | |
| `authority` | string | Authority name in the epoch |
| `epoch` | int | |
| `nodeId` | string | |
| `nodeKey` | PublicKeyInfo | |
| `addresses[]` | IP or CIDR, non-empty | |
| `services[]` | `{ domain, port? }`, non-empty | `domain` may be `*.suffix`, which matches exactly one label; it is a signed name, so one not in normalized form (§1.4) is `malformed` |
| `notBefore`, `notAfter` | time | Issuers MUST NOT exceed the epoch's `notAfter` |

The credential is signed by a threshold of the named authority's keys.

### 2.5 Credential request, `dsign/credential-request`

The request is a self-signed `{ nodeId, nodeKey, addresses, services, epoch, createdAt }`, signed by `nodeKey`. The signature proves possession of the key. It does **not** authorize anything.

### 2.6 Attestation, `dsign/attestation`

| Field | Value |
|---|---|
| `credentialSerial` | The credential's serial |
| `serverName` | Lowercased SNI hostname |
| `certificateSha256` | base64url SHA-256 of the DER leaf certificate the server presented |
| `ekm` | base64url of `TLS-Exporter("EXPORTER-double-sign-v1", "", 32)` |
| `timestamp` | Time the attestation was created |

The attestation is signed by `nodeKey`.

### 2.7 Must-attest requirement, `dsign/require`

A root-signed statement that names must present a DCA proof. How a client applies it is §17.

| Field | Type | Notes |
|---|---|---|
| `names[]` | domain patterns, non-empty | Exact names or `*.suffix` covering one label (§2.4, §1.4) |
| `ports[]` | ints 1–65535 | Empty: every port |
| `minBinding` | `tls-frame` \| `http` \| `web` | Weakest acceptable binding; strength `tls-frame` (§3) > `http` (§9) > `web` (§8) |
| `mode` | `monitor` \| `enforce` | |
| `notBefore`, `expires` | time | |

- DCA anchoring: signed by `roles.root`. X.509 anchoring: a detached envelope of the same body, signed by the root certificate's key (`keyId` of its SubjectPublicKeyInfo key), threshold 1.
- The effective expiry is the earlier of `expires` and the anchor's expiry (`root.expires`, or the root certificate's `notAfter`). A requirement stays in force across root rotations until then.
- `names[]` are signed names: an entry not in normalized form (§1.4) is `malformed`.

## 3. Transport binding (TLS 1.3)

- TLS 1.3 is REQUIRED, because its exporter is bound to the full handshake. Both sides MUST check the negotiated version before exporting and fail with `protocol-error` on anything older ([RFC 9266 §4.2](https://www.rfc-editor.org/rfc/rfc9266#section-4.2): a TLS 1.2 exporter is sound only with Extended Master Secret and no renegotiation).
- SNI is REQUIRED.
- Immediately after the handshake, the server sends one frame:

```
+---------+-----------------+--------------------------------------+
| "DSG1"  | uint32 BE len   | UTF-8 JSON AttestationFrame (len B)  |
+---------+-----------------+--------------------------------------+
AttestationFrame = { credential: Signed<NodeCredential>,
                     attestation: Signed<Attestation>,
                     trust?: { roots?: [...], epochs?: [...], revocations?: ... } }
```

- `len` MUST be at most 262,144.
- The client MUST NOT send application data before it has verified the frame.
- Clients MUST perform a full handshake: they MUST NOT offer session resumption, and MUST fail with `protocol-error` if the session was resumed. Servers SHOULD refuse to attest on a resumed session. Early data (0-RTT) MUST NOT be sent or accepted on a DCA connection.
- The exporter MUST be computed only after the handshake has completed, with an empty context. An early exporter (RFC 8446 §7.5, `early_exporter_master_secret`) MUST NOT be used.
- Clients MUST bound the handshake and the wait for the frame; the default SHOULD be at most 10 s. Servers SHOULD bound the handshake (reference: 10 s).
- Stapled `trust` MUST carry at most 8 roots, 3 epochs and 64 agent revocation lists, each envelope at most 64 signatures; otherwise the frame is `malformed`, checked at §4 step 0.2, before the Web PKI check and before any signature is verified (§18). These limits apply to any frame that carries `trust`, X.509 frames included (where `trust` is otherwise ignored); a stapled `x509Revocations` list (§7.2) that breaks the §1.3 entry rules fails §7.5 and is ignored like any other failing stapled list.
- Servers SHOULD limit attestations per source address (each costs a signature), e.g. with a token bucket.
- Over QUIC (which uses the TLS 1.3 handshake and exporter, RFC 9001), the frame is the first data on the first client-initiated bidirectional stream, in the server-to-client direction. Everything else in this section applies unchanged. (The reference library implements TCP only.)
- **DTLS is not supported.** DTLS 1.3 has the same exporter, but a frame of up to 262,144 bytes does not fit one DTLS record (at most 2^14 bytes of plaintext), and this document does not yet specify how to fragment and reassemble it. Implementations MUST NOT carry the frame over DTLS until a revision does.
- If the magic is wrong (anything but `DSG1`, or under X.509 anchoring `DSEA`, §7.6), the frame is too large, the connection closes before the frame arrives, or the frame times out, the client MUST abort the connection. A server that does not speak Double Sign is therefore never silently trusted, so there is no downgrade. For a name the client was never told requires DCA, an attacker can still strip the proof and present the failure as a server without DCA; §17 closes that.

## 4. Verification algorithm

Let `s` be the clock skew (default 300 s, §1.4) and `t` the current time. Each step names the failure code it produces. The steps are ordered: a verifier reports the code of the first step that fails.

0. **Structure**, before any other step and before any signature is verified (§18). In this order, each → `malformed` unless noted:
   1. the verifier's own names (SNI hostname; `peerName` in §14, `audience` in §15), normalized as in §1.4;
   2. the frame: an object with `attestation` and exactly one of `credential` (§2) or `certificate` (§7), and stapled `trust` within the §3 limits;
   3. the attestation: an envelope (§1.3), an object whose `signatures` is an array; `_type` is the one the binding expects (§2.6, §9.3, §14.3, §15.3), `specVersion` → `unsupported-version`; every field the binding defines is present, with its §1 encoding and exact decoded length (`ekm`, `nonce`, `certificateSha256`, `contentSha256`, `messageId`), `timestamp` a §1 time, and every signed name (`serverName`, `peerName`, `audience`) in normalized form. `certificateSha256` may be `''` only in a peer attestation. `credentialSerial` need only be a string: a value that is not the credential's serial fails step 14;
   4. the credential's structure (§2.4, §1, §1.4) → `malformed`, `specVersion` → `unsupported-version`. (Under X.509 anchoring the certificate is parsed at §7.3 step 2.1 instead.)
1. `domainAuthorized` is false → `domain-unauthorized`.
2. If the frame contains stapled `trust`, apply it (failures are ignored; it can only advance state). Stapled `trust` that exceeds the §3 limits makes the frame `malformed`.
   **2a.** `t + s` is before the client's time floor → `clock-untrusted`. The time floor is the latest of: every accepted epoch's `notBefore`, every accepted revocation list's `issuedAt` (`dsign/revocations` and `dsign/agent-revocations`), every accepted proof's `timestamp` (each clamped to the time it was observed), and an optional configured build time. Clients MUST persist it with their trust state (§12.2).
3. The root has expired (`t − s > root.expires`) → `root-expired`.
4. Compute the accepted epochs (§2.2). Failures produce `no-epoch` or `metadata-expired`.
5. (The credential's structure was checked at step 0.)
6. `credential.epoch` is not accepted → `epoch-not-accepted`.
7. The authority is not in that epoch → `unknown-authority`. Before verifying, apply the §1.3 signature-count rule to the credential (at most the authority's key count) and to the attestation (1) → `malformed`. The authority's threshold is not met → `threshold-not-met`.
8. `t + s < notBefore` → `credential-not-yet-valid`. `t − s > notAfter` → `credential-expired` (§1.4 gives the exact boundaries). An expiry with `t − notAfter ≤ 604,800 s` (7 days, measured from `t` without the skew) is an **operational expiry**: the code and class are unchanged, but monitoring MAY report it as a missed renewal rather than an attack (§22).
9. `services` or `addresses` fall outside the authority's constraints → `constraint-violation`.
10. `nodeId` is in `revokedNodes`, or the serial, `nodeKey.keyId` or any authority key ID is in the revocation set (whatever the held list's freshness) → `revoked`. Then a missing or stale list, by the freshness rules of §2.3 → `stale-revocations`.
11. No service matches the hostname → `service-mismatch`. A service entry with a `port` matches only a connection on that port; when the verifier does not know the port, an entry with a `port` never matches. An entry without `port` matches any port. (§14 and §15 skip the port.)
12. Address matching is enabled by policy and the peer IP is not in `addresses` → `address-mismatch`. IPv4-mapped IPv6 addresses are normalized to IPv4 first.
13. The attestation is not signed by `nodeKey` → `threshold-not-met`.
14. Serial, `serverName`, EKM or certificate hash differ → `attestation-mismatch`. Compare the EKM in constant time. A proof whose `serverName` differs from the hostname is rejected even when the credential covers both names.
15. `t − timestamp > maxAttestationAgeSeconds + s` (default 300 s) or `timestamp > t + s` → `attestation-stale`.

Accept only if every step passes.

## 5. Constraints semantics

- **Domain constraint `c`.** It is either `*` or a DNS name in normalized form (§1.4); anything else, including a `*.` pattern, uppercase letters or a trailing dot, makes the epoch `malformed`. It permits a service domain `d` when `d` (with any leading `*.` removed) equals `c` or ends with `.c`. The constraint `*` permits every domain.
- **Network constraint `N`.** It permits an address or CIDR `a` when `a` lies entirely inside `N`, of the same address family, with a prefix length at least as long as `N`'s.

## 6. Delegated agent hierarchy (extension)

The extension adds a third level beneath the root: **root → node → agent**. Nodes enroll agents and
agents authenticate each other. All verification is local, against cached trust material and what
the peer presents. No document in this section requires an online service.

### 6.1 Additions to existing documents

Both additions are optional and omitted when empty, so documents without them keep their canonical
form and signatures.

- **Epoch authority constraints, `agents`:** `{ roles: string[], maxCredentialLifetimeSeconds }`.
  This is the root's ceiling, signed through the epoch, on what any node under the authority may
  grant. An authority without `agents` MUST NOT be accepted as the issuer of a delegation. Roles
  match `^[a-z0-9][a-z0-9._:-]{0,63}$`.
- **`revokedNodes` (epoch and `dsign/revocations`):** node IDs. A listed node's credentials, its
  delegations and every agent credential under those delegations are revoked. This is the
  root-controlled emergency stop for a compromised node.

### 6.2 Node delegation, `dsign/node-delegation`

Issued by a node authority (threshold of its epoch keys), like a node credential:

`serial, authority, epoch, nodeId, delegationKey, canEnrollAgents, agentScope { roles, agentIds },
maxCredentialLifetimeSeconds, notBefore, notAfter`

- `delegationKey` is the node's agent-signing key. It SHOULD differ from its attestation key.
- `agentIds` entries are exact IDs, `prefix*`, or `*`.
- Issuance is requested with `dsign/delegation-request`, which carries the same scope fields and is
  signed by `delegationKey` as proof of possession.

### 6.3 Agent credential, `dsign/agent-credential`

Signed by the parent node's `delegationKey`:

`serial, agentId, agentKey, parentNode, delegationSerial, roles, notBefore, notAfter`

The agent generates `agentKey` and requests the credential with `dsign/agent-credential-request`,
signed by `agentKey`. Nodes never hold agents' private keys.

### 6.4 Agent revocations, `dsign/agent-revocations`

Signed by a delegation key:

`delegationSerial, version, issuedAt, revokedCredentials, revokedKeys`

`revokedCredentials` and `revokedKeys` are required, `[]` when nothing is revoked, as in §2.3.

- The list applies only to agents under `delegationSerial`.
- A verifier accepts it only together with a delegation that verifies (§6.6 step 3).
- Checks run in this order: the delegation's structure (§6.6 step 0), the list's structure (`specVersion` → `unsupported-version` as §11.1), the delegation (§6.6 step 3), then the list's signature and version.
- `version` is monotonic per delegation. An older version is `rollback`; a different document at
  the same version is `metadata-conflict`.
- Entries never expire within the delegation's life.

### 6.5 Transport binding

After a TLS 1.3 handshake (checked as in §3), the server sends an `AgentFrame` (same framing as §3). The client
verifies it, then sends its own. The server verifies that before any application data.

- **Frame:** `{ delegation, credential, proof, trust? }`.
- **Proof (`dsign/agent-proof`):** signed by `agentKey`, carrying `credentialSerial`, `role`
  (`client`/`server`), the EKM, the SHA-256 of the sender's own certificate (`''` if none), and a
  `timestamp`.
- **EKM:** label `EXPORTER-double-sign-agent-v1`, empty context, 32 bytes.
- **TLS certificates carry no identity** and MAY be self-signed. The EKM and certificate binding stop
  relays, and `role` stops reflection.
- `trust` MAY carry epochs, revocation lists and agent revocation lists. Peers spreading signed
  updates is how trust reaches agents that cannot reach a node.

### 6.6 Agent verification algorithm

0. Structure, before any other step and before any signature is verified (§18) → `malformed`: the frame, the agent credential, the delegation and the proof each pass their schema (§11.3, including `minItems`, patterns and `uniqueItems`) and the §1.3 entry-count rule, in that order. The delegation's entries are checked here only against the 64-entry cap; its count against the authority's keys belongs to step 3, once the authority is known. The time floor of §4 step 2a follows step 1.
1. Apply stapled `trust` (failures ignored).
2. Check the root, as in §4 step 3. Then check the trust age: the root revocation list's
   `issuedAt` older than `maxTrustAgeSeconds + s` (default 7 days), or no list in `required` mode
   (the default) → `stale-revocations`. A disconnected agent cannot learn a new revocation
   instantly; this bounds how long it can go unheard. Then compute the accepted epochs (§2.2:
   `no-epoch`, `metadata-expired`). Then, in `required` mode, a held list with `t > expires` (no skew)
   → `stale-revocations`. `maxRevocationAgeSeconds` does not apply to agents: `maxTrustAgeSeconds`
   is their only age bound.
3. Verify the delegation:
   - its epoch is not accepted → `epoch-not-accepted`;
   - its authority is unknown → `unknown-authority`;
   - the authority threshold is not met → `threshold-not-met`;
   - `canEnrollAgents` is false, or its scope or lifetime exceeds the authority's `agents`
     → `constraint-violation`;
   - it is outside its validity window → `credential-*`;
   - its `nodeId`, serial, `delegationKey` or any authority key is revoked → `revoked`.
4. Verify the agent credential:
   - its `delegationSerial` or `parentNode` doesn't match the delegation → `constraint-violation`;
   - it is not signed by `delegationKey` → `threshold-not-met`;
   - `agentId` is outside `agentIds`, a role is outside `agentScope.roles`, the lifetime exceeds
     `maxCredentialLifetimeSeconds`, or it outlives the delegation → `constraint-violation`;
   - it is outside its validity window → `credential-*`;
   - its serial or `agentKey` is revoked by the root lists or by the delegation's agent revocations
     → `revoked`;
   - it is missing a role the verifier requires → `constraint-violation`.
5. Verify the proof:
   - it is not signed by `agentKey` → `threshold-not-met`;
   - the serial, `role`, EKM or certificate hash differs → `attestation-mismatch`;
   - its timestamp is outside the §4 step 15 window (`maxAttestationAgeSeconds + s` old, `s` ahead) → `attestation-stale`.

Step 2a of §4 (`clock-untrusted`) applies after step 1, and the §3 stapling limits apply to `trust`. The agent credential and the proof carry one signature entry each (§1.3); more is `malformed`.

## 7. X.509 node certificates

An operator MAY anchor nodes in an X.509 root certificate instead of the DCA trust metadata of §2. This mode has no epochs and no authority constraints. A compromised node is bounded by the certificate lifetime cap (§7.1), and stopped early by listing its serial with the verifier or in a signed X.509 revocation list (§7.5).

### 7.1 Certificates

- **Root.** A self-signed CA certificate (`basicConstraints` CA:TRUE; `keyUsage`, if present, includes keyCertSign) with an ML-DSA-65 or Ed25519 key. Clients obtain it out of band, for example inside a signed software release. They MUST NOT learn it from the server they are authenticating, except by user-confirmed trust on first use (§7.8, §19.1); a §7.7 successor delivered by the server is not such learning, because the root and recovery key the client already holds must approve it. A verifier MUST refuse to load a root that is not a CA, is not validly self-signed, or whose keyUsage lacks keyCertSign → `malformed`.
- **Root name constraints.** If the root carries `nameConstraints` (RFC 5280 §4.2.1.10), verifiers MUST enforce its `dNSName` and `iPAddress` subtrees, permitted and excluded, on every certificate issued under it (§7.3). A root whose constraints name any other form (directoryName, rfc822Name, URI, …), or whose subtrees carry `minimum` or `maximum`, MUST be refused at load time → `malformed`. dNSName subtrees match as RFC 5280: `example.com` matches itself and any name with labels added on the left; `.example.com` matches only names below it; the empty string matches everything. An IPv4-mapped IPv6 address in a certificate is compared as its IPv4 address. A wildcard SAN `*.S` covers the names `L.S` for every single label `L`. It is within a permitted subtree only if every name it covers is, that is, when the subtree matches the literal string `*.S` by the rule above (the subtree is `S` or a parent domain of `S`, `.S` or `.P` for a parent domain `P` of `S`, or the empty string). It violates an excluded subtree if any name it covers does: when the subtree matches `*.S` literally, or when the subtree is `L.S` for a single label `L` (for example `admin.example.test` excludes `*.example.test`). A constraint dNSName containing `*`, ending in `.` or containing an empty label is `malformed` at load time. An iPAddress subtree is an address followed by a mask of the same length (8 or 32 octets in all); a mask whose one bits are not contiguous from the left (for example `255.0.255.0`) is `malformed` at load time.
- **Purpose marker.** Every certificate the root issues for DCA carries exactly one purpose marker: a subject `OU` attribute whose value is one of

  | OU | Purpose | Used by |
  |---|---|---|
  | `DCA node` | node certificate: attestations (§7.2, §9), peer (§14) and message (§15) proofs | §7.3 |
  | `DCA site` | site certificate: site manifests (§8) | §8.5 |
  | `DCA revocation` | revocation certificate: `dsign/x509-revocations` (§7.5) | §7.5 |

  A certificate with no marker, with the marker of another purpose, or with more than one marker (even the same one twice) MUST be rejected for every use → `constraint-violation`. Other OUs (such as `DCA epoch N`) are allowed alongside the marker. The marker keeps one key to one job: a stolen site key cannot sign node proofs or messages, a node key cannot sign manifests, and in an existing private CA setup (§16.2) the organization's ordinary TLS and mTLS certificates are not DCA credentials, because they lack the marker.
  *Note:* the marker is an OU because DCA has no OID arc yet. Once the operator holds an IANA Private Enterprise Number, a later revision MAY define an extKeyUsage OID per purpose; verifiers would then accept either form during a transition.
- **Node certificate.** Issued by the root directly, from a PKCS#10 request made with the node's own key. It MUST NOT be a CA, MUST carry OU `DCA node`, and MUST have exactly one common name, the node ID. Its `subjectAltName` MUST list the DNS names clients use and SHOULD list the node's IP addresses. An `OU` of the form `DCA epoch N` MAY record the epoch it was issued for. If it has `keyUsage`, it MUST include digitalSignature.
- **Revocation certificate.** Issued by the root directly; not a CA; OU `DCA revocation`; `keyUsage` MUST be present and include digitalSignature. It needs no `subjectAltName`.
- **Lifetime cap.** `notAfter − notBefore` of a node, site or revocation certificate MUST NOT exceed the verifier's `maxCertificateLifetimeDays`, default 100 → `constraint-violation`. Operators SHOULD issue for 90 days or less.
- **Serial text.** Wherever a certificate serial appears as text (attestation `credentialSerial`, revocation lists, verifier configuration), it is the **canonical serial text**: the lowercase hex of the serial's magnitude, without leading zero octets, `^(0[1-9a-f]|[1-9a-f][0-9a-f])([0-9a-f]{2}){0,19}$`. The serial MUST be positive and its magnitude (the INTEGER content without the leading `00` octet a DER encoding needs when the high bit is set) at most 20 octets (RFC 5280 §4.1.2.2): a 20-octet magnitude with the high bit set, 21 encoded octets, is accepted. The DER INTEGER `00 FF 01` is `ff01`; `FF01`, `00ff01` and `0xff01` are not serial text. A verifier configured with a non-canonical revoked serial MUST refuse the configuration → `malformed`, so a typo is never a silent no-op.
- **Earlier certificates.** Node certificates issued before the purpose marker was defined carry only `DCA epoch N`. They are rejected (`constraint-violation`) and MUST be re-issued with the marker; there is no bypass. Site certificates that already carry `OU=DCA site` keep working if their lifetime is within the cap.

### 7.2 Transport binding

A server anchored in an X.509 root proves itself on a §3 connection in one of two carriages: the RFC 9261 Exported Authenticator of §7.6 (the default for new deployments), or the DSG1 frame described here. A client MUST accept both unless its policy requires §7.6; it tells them apart by the frame magic.

The DSG1 carriage is §3, with one change: the frame carries `certificate` (the node certificate, DER, base64url) in place of `credential`. The attestation is signed by the node certificate's key, and `credentialSerial` is the certificate's canonical serial text (§7.1). The frame MAY also staple `x509Revocations`, a `dsign/x509-revocations` list (§7.5). A verifier applies a stapled list as in §7.5 before step 2.11 and ignores it if it fails any check there; a stapled list can only add revocations.

### 7.3 Verification algorithm

This list is normative and ordered; an implementation reports the code of the first step that fails. Before step 0, the verifier makes the structure checks of §4 step 0 (own names, frame, attestation), with the frame carrying `certificate` (a string) in place of `credential`; the certificate itself is parsed at step 2.1.

0. The clock (plus skew) is before the verifier's time floor → `clock-untrusted`. The floor is the later of a configured value (the release's build time, or the floor saved before a restart) and the timestamp of the last accepted proof, capped at the local time when it was accepted; verifiers MUST persist it. X.509 mode has no epochs or lists to anchor time, so without this step a clock set back would revive an expired node certificate.
1. Web PKI validation of the TLS certificate fails → `domain-unauthorized` (skipped for §14 and §15).
2. Check the node certificate, in this order:
   1. it does not parse under the profile of §7.4 → `malformed`;
   2. it is not signed by the pinned root (issuer name and signature), or during a rotation overlap by either valid root (§7.7) → `unknown-authority`;
   3. it has no common name, or carries `nameConstraints` → `malformed`;
   4. it is a CA (`basicConstraints` cA TRUE) → `constraint-violation`;
   5. it does not carry exactly one purpose marker, `DCA node` (§7.1) → `constraint-violation`;
   6. it has `keyUsage` without digitalSignature → `constraint-violation`;
   7. `notAfter − notBefore` exceeds `maxCertificateLifetimeDays` → `constraint-violation`;
   8. the pinned root has `nameConstraints` and a SAN dNSName or iPAddress is outside them (§7.1) → `constraint-violation`;
   9. now + `s` < `notBefore` → `credential-not-yet-valid`; now − `s` > `notAfter` → `credential-expired` (an operational expiry as in §4 step 8 when within 7 days);
   10. now − `s` > the root's `notAfter` → `root-expired`;
   11. in `required` revocation mode, there is no `dsign/x509-revocations` list or it has expired (now > `expires`, with no skew, as in §2.3) → `stale-revocations`;
   12. its serial is in the configured revoked serials or in the current revocation list (§7.5) → `revoked`;
   13. no SAN dNSName covers the hostname (§5 wildcard rules) → `service-mismatch`;
   14. when the verifier requires it, the peer IP is not one of its SAN iPAddresses → `address-mismatch`.
3. Check the attestation as in §4 steps 13–15 (or §9.3, §14.3, §15.3 for those bindings), using the node certificate's key and canonical serial text. The attestation carries one signature entry (§1.3).

A site certificate (§8.5) is checked by steps 2.1–2.13 with marker `DCA site` and the origin's host; a revocation certificate (§7.5) by steps 2.1–2.12 with marker `DCA revocation` (and keyUsage required).

### 7.4 Certificate profile

Verifiers parse certificates strictly. Any of the following → `malformed`:

- An issuer or subject that is not an RDNSequence (SEQUENCE OF SET OF SEQUENCE { OID, value }), or an attribute value that is constructed or not one of the ASN.1 string types (UTF8String, PrintableString, TeletexString, UniversalString, BMPString, IA5String, VisibleString, NumericString, GeneralString, GraphicString, VideotexString); CN and OU are further limited to UTF8String and PrintableString. Both Names are parsed this way, though only the subject's CN and OU are read.

- Not DER: indefinite lengths, lengths not in the shortest form (a long form for a length below 128, or with a leading zero octet), high-tag-number tags, or trailing bytes after any structure.
- Not X.509 v3: the `version` field absent or other than 2.
- `tbsCertificate` fields out of order, or anything other than issuerUniqueID, subjectUniqueID and extensions after `subjectPublicKeyInfo`; the two signature algorithm fields differ.
- Serial not a positive, minimally encoded INTEGER of at most 20 octets (§7.1).
- A validity time that is not `YYMMDDHHMMSSZ` (UTCTime) or `YYYYMMDDHHMMSSZ` (GeneralizedTime), or not a calendar date (month 01–12, day within the month with leap years, hour ≤ 23, minute and second ≤ 59). Dates are never normalized (February 30 is rejected, not read as March 2). A UTCTime year `YY` is `20YY` when `YY < 50` and `19YY` otherwise (RFC 5280 §4.1.2.5.1).
- A `signature`/`signatureAlgorithm` or `subjectPublicKeyInfo` AlgorithmIdentifier that is not one of the §10.3 OIDs, or that carries parameters (they MUST be absent for both algorithms, RFC 8410 §3 and RFC 9881). A certificate signed with a supported algorithm other than the pinned root key's is "not signed by the pinned root" (§7.3 step 2.2, `unknown-authority`).
- A `keyUsage` BIT STRING with no bit set; a `nameConstraints` whose `permittedSubtrees` or `excludedSubtrees` is present but empty, or whose subtrees are not in DER order (`[0]` before `[1]`) (RFC 5280 §4.2.1.3, §4.2.1.10).
- An empty extensions list, two extensions with the same OID (including two `subjectAltName`), a `critical` field encoded other than as DER TRUE (FALSE is the default and is omitted), or a **critical extension the verifier does not process** (RFC 5280 §4.2). Verifiers process `basicConstraints`, `keyUsage`, `subjectAltName` and (on roots) `nameConstraints`; every other critical extension is rejected, non-critical ones are ignored.
- `subjectAltName` empty, a dNSName empty or with bytes outside 0x21–0x7E, or an iPAddress not 4 or 16 bytes. All entries are validated before any is used, so the result never depends on their order. Other GeneralName forms are ignored.
- More than one common name in the subject, or a common name or OU that is not a UTF8String (valid UTF-8) or PrintableString (valid PrintableString characters). BMPString, TeletexString and the like are rejected.

### 7.5 X.509 revocation list, `dsign/x509-revocations`

An envelope (§1.3), threshold 1, signed by the key of the revocation certificate it carries.

| Field | Type | Notes |
|---|---|---|
| `issuedAt` | time | |
| `expires` | time | Later than `issuedAt` and at most 7 days after it |
| `serials` | string[] | Canonical serial text (§7.1), each entry; any other entry makes the list `malformed` |
| `certificate` | string | The revocation certificate (§7.1), DER, base64url |

The operator re-signs the list at least weekly, even when nothing changed, so a client can tell a fresh "nothing revoked" from a withheld list. One list covers node and site certificates of the root.

A verifier accepts a list when, in this order:

1. `_type` and `specVersion` → `malformed`, `unsupported-version`; any entry or time malformed, or the lifetime rule broken → `malformed`;
2. the revocation certificate passes §7.3 steps 2.1–2.10 with marker `DCA revocation` and keyUsage digitalSignature required; its own serial is in the configured revoked serials, or its issuing root has been revoked (§7.7) → `revoked`;
3. the envelope is not signed by that certificate's key → `threshold-not-met`;
4. `issuedAt` > now + `s` → `credential-not-yet-valid`; now > `expires` (no skew, as in §2.3) → `stale-revocations`;
5. `issuedAt` is earlier than that of the list held → `rollback`; equal, with a different body → `metadata-conflict`; equal and identical → no change.

The accepted list replaces the one held. Revocation is the union of the configured serials and the held list's serials. In `required` mode a verifier without an unexpired list fails closed (§7.3 step 2.11); in `optional` mode an expired list is still applied. A failed update leaves the held list in place.

Unlike DCA metadata (§2.3), `optional` is the default revocation mode in X.509 mode, because many X.509 deployments publish no signed list. A deployment that publishes `dsign/x509-revocations` SHOULD configure its verifiers with `required`.

### 7.6 RFC 9261 carriage

Under X.509 anchoring the §3 proof MAY be, and by default is, a spontaneous server **Exported Authenticator** ([RFC 9261](https://www.rfc-editor.org/rfc/rfc9261)) instead of a DSG1 frame. The authenticator is a standard TLS 1.3 construction: Certificate, CertificateVerify and Finished handshake messages, keyed to the connection by two TLS exporters. It carries the same facts as a §7.2 attestation, so the trust model, the §7.3 certificate checks and the failure codes do not change. Everything in §3 (TLS 1.3 only, SNI, full handshakes, no early exporter, timeouts, the 262,144-byte limit, abort on a bad frame) applies unchanged. §6, §9, §14 and §15 proofs, and every proof under DCA metadata anchoring (§2), remain DSG1.

**Frame.** Immediately after the handshake the server sends

```
+--------+---------------+--------------------------------------------------------------+
| "DSEA" | uint32 BE len | body (len bytes, len ≤ 262,144)                              |
+--------+---------------+--------------------------------------------------------------+
body = uint32 BE ea_len || authenticator (ea_len bytes) || sidecar (the rest)
sidecar = UTF-8 JSON object (§1.1), `{}` when empty:  { "x509Revocations"?: <dsign/x509-revocations>, "x509Rotation"?: [ <rotation documents, §7.7> ] }
```

The sidecar carries only independently signed material. A stapled `x509Revocations` list is applied as in §7.2 (before step 2.11; ignored if it fails any check of §7.5; it can only add revocations). Unknown sidecar members are ignored (§11.2). Nothing in the sidecar can make an authenticator acceptable.

**Authenticator.** All integers are big-endian; `H` is the hash of the connection's TLS 1.3 cipher suite (SHA-256 for `TLS_AES_128_GCM_SHA256` and `TLS_CHACHA20_POLY1305_SHA256`, SHA-384 for `TLS_AES_256_GCM_SHA384`), and `L` its output length (32 or 48 bytes).

```
HC = TLS-Exporter("EXPORTER-server authenticator handshake context", "", L)
FK = TLS-Exporter("EXPORTER-server authenticator finished key",       "", L)

context     = random (16 bytes) || uint64 time (ms since 1970-01-01T00:00:00Z)        24 bytes
Certificate = 0x0b || uint24 len || uint8 24 || context
                   || uint24 list_len || uint24 cert_len || node certificate DER || uint16 0
CertificateVerify = 0x0f || uint24 len || uint16 scheme || uint16 sig_len || signature
    signature over 0x20 × 64 || "Exported Authenticator" || 0x00 || H(HC || Certificate)
Finished    = 0x14 || uint24 L || HMAC-H(FK, H(HC || Certificate || CertificateVerify))

authenticator = Certificate || CertificateVerify || Finished
```

- The handshake messages are encoded with their type and 3-byte length and without TLS record framing (RFC 9261 §5). There is no authenticator request, so it is omitted from both hashes (RFC 9261 §5.2.2, §5.2.3).
- `context` is the RFC 9261 `certificate_request_context`. A spontaneous authenticator's context is chosen by the server and MUST be unique within the connection and unpredictable (RFC 9261 §5.2.1): 16 bytes from a CSPRNG make it so. The 8-byte time is the authenticator's creation time. Because the context is inside the signed Certificate message, the time is signed by the node key; it is the proof time of §4 step 15 and of the §7.3 step 0 time floor, in place of an attestation `timestamp`.
- The certificate list holds exactly one entry, the node certificate, with no extensions. The root is pinned and issues node certificates directly (§7.1), so no chain is sent. RFC 9261 §5.2.1 permits entry extensions that the ClientHello offered; this profile uses none.
- `scheme` is the TLS SignatureScheme of the node key: `ed25519` (`0x0807`, RFC 8446) or `mldsa65` (`0x0905`, [draft-ietf-tls-mldsa-06](https://datatracker.ietf.org/doc/draft-ietf-tls-mldsa/) §3, in the RFC Editor queue, registered by IANA). ML-DSA-65 signs in pure mode with an empty FIPS 204 context, as §1 requires. The scheme MUST be one the client offered in its ClientHello `signature_algorithms` (RFC 9261 §5.2.2). If it was not, the server MUST NOT send an authenticator; it closes the connection, and the client sees `protocol-error`.
- The server sends the authenticator only after the handshake has completed, so after it has verified the client's Finished (RFC 9261 §9).
- One authenticator is sent per connection, and a client reads exactly one frame, so a `context` cannot be reused within a connection (RFC 9261 §7's rule against an already-validated context holds trivially).

**What binds what.** The DSG1 attestation signs `serverName`, `credentialSerial`, `certificateSha256` and `ekm`. Here the node key signs the Handshake Context, a TLS 1.3 exporter derived from the full handshake transcript, which contains the SNI, the Web PKI certificate and both parties' key shares, together with the Certificate message, which contains the node certificate (so its serial) and the time. The name and the Web PKI certificate are therefore bound by the transcript rather than by explicit fields. The Tamarin analysis shows that under TLS 1.3 the explicit certificate hash and `serverName` add nothing to server authentication (formal/README.md, `tls_binding` `NO_CERTHASH` and `NO_SNI`), and the EA model proves the same properties for this carriage (`tls_ea_binding`). That argument needs a transcript-bound exporter: this is why §3 forbids TLS 1.2, and RFC 9261 §5 forbids EAs on TLS 1.2 without Extended Master Secret (the `WEAKTLS` variant finds the relay).

**Verification.** A client with an X.509 anchor verifies a DSEA frame in this order and reports the code of the first failing step:

0. Structure, before any other step and before any signature (§18), each → `malformed`:
   1. the verifier's own names (§4 step 0.1);
   2. the facts: the connection's `H` is SHA-256 or SHA-384, and `HC`, `FK` are `L` bytes each; an authenticator is only a §3 server proof, so a DSEA frame on another binding is `malformed`;
   3. the body: `ea_len` within the body; the sidecar a JSON object (§1.1);
   4. the authenticator: a Certificate (type 11), a CertificateVerify (type 15) and a Finished (type 20), in that order, each length exactly consumed, nothing after Finished; a `context` of exactly 24 bytes; exactly one certificate entry, non-empty, without extensions; `scheme` is `0x0807` or `0x0905` and among the client's offered `signature_algorithms`; Finished is `L` bytes; the time is at most 2^53 − 1.
1. §7.3 step 0 (time floor) → `clock-untrusted`.
2. §7.3 step 1 (Web PKI) → `domain-unauthorized`.
3. Apply a stapled `x509Revocations` from the sidecar (§7.2), then §7.3 steps 2.1–2.14 on the node certificate, with the SNI hostname. Their codes are unchanged. The credential serial is the certificate's canonical serial text.
4. The authenticator itself:
   1. `scheme` is not the node certificate key's algorithm → `malformed`;
   2. CertificateVerify does not verify under the node certificate key → `threshold-not-met`. An authenticator relayed from another connection has another Handshake Context and fails here; it cannot be told apart from a forgery;
   3. Finished differs from `HMAC-H(FK, H(HC || Certificate || CertificateVerify))`, compared in constant time → `attestation-mismatch`;
   4. with `time` from the context: `t − time > maxAttestationAgeSeconds + s` or `time > t + s` → `attestation-stale` (§4 step 15).

On success the verifier raises its time floor to `min(time, t)` (§7.3 step 0). The result is the same identity as for a §7.2 frame.

**Policy.** A verifier accepts both carriages by default. It MAY be configured to require this one (reference: `carriage: 'ea'`); a §3 server proof in a DSG1 frame is then `malformed`. A server MAY keep sending DSG1 for clients that predate this section (reference: `carriage: 'dsg1'`). A client that knows only §7.2 sees a DSEA frame as a wrong magic and aborts (§3), so a server switches carriage only when its clients support §7.6.

**Clients and TLS stacks.** The verifier needs `HC` and `FK`, the cipher suite hash, and the list of signature schemes its own ClientHello offered. A client therefore sets `signature_algorithms` explicitly or otherwise knows it. (Reference: `connect` sets OpenSSL 3.5's default list without SHA-224, DSA and brainpool; `mldsa65` is offered when the OpenSSL in use supports ML-DSA, which Node 24 with OpenSSL 3.5 does.)

### 7.7 Root rotation

An X.509 root is replaced in band by a **successor statement** that the current root, an independent **recovery key** and the new root sign together. A client accepts the new root only after a hold-down, during which the current root or the recovery key can cancel it. Control of DNS, routing, the server or its TLS certificate cannot make a client accept a root the operator did not create, and neither can the root key alone; the recovery key alone can only if the attacker also keeps the operator's veto from that client for the whole 60-day hold-down (formal model: `formal/x509_rotation.spthy`; what remains is at the end of this section). Without a recovery key, an X.509 root rotates only by re-provisioning out of band (§20.3).

**Anchor.** A rotating X.509 anchor is provisioned out of band as an `X509Anchor` (§12.2), a JSON object, not signed:

| Field | Notes |
|---|---|
| `_type` | `dsign/x509-anchor` |
| `specVersion` | 1 |
| `anchorId` | Lowercase hex SHA-256 of the DER of the generation-0 root; stable across rotations (§12.3) |
| `generation` | 0 … 2^53−1: the generation of `root` |
| `root` | The current root certificate, DER, base64url; a §7.1 root |
| `recovery` | `{ algorithm, publicKey }` (§1): the recovery key. Its key ID MUST differ from the root key's → `malformed` |

A bare PEM root (§12.2) is the anchor `{ anchorId: SHA-256(DER), generation: 0, root }` with no recovery key; such an anchor ignores rotation documents. An anchor is checked in this order, each failure `malformed`: `_type`, `specVersion` (`unsupported-version`), field forms, the §7.1 root rules, recovery key ≠ root key, and at generation 0 `anchorId` = SHA-256 of `root`. A policy with a hold-down shorter than the defaults, a negative `overlapDays` or a `maxRootLifetimeDays` below 1 is refused at configuration → `malformed`. The recovery key is held by different people from the root key, offline, and is used only for the documents below. Operators publish its key ID next to the root fingerprint.

**Documents.** Three envelopes (§1.3). Root key IDs are the SHA-256 of the root certificate's raw public key, as for `dsign/require` (§2.7). Every time is a §1 timestamp, every hash lowercase hex of 64 characters.

| `_type` | Fields (besides `_type`, `specVersion: 1`, `anchorId`) | Signed by |
|---|---|---|
| `dsign/x509-root-successor` | `previousRootSha256`: SHA-256 of the current root's DER · `generation`: one more than the current root's · `rootCertificate`: the new root, DER, base64url · `recovery`: the recovery key for the new root, `{ algorithm, publicKey }` · `path`: `planned` or `lost-root` · `published`: time | `planned`: the current root key, the recovery key and the new root key, all three. `lost-root`: the recovery key and the new root key, both |
| `dsign/x509-root-veto` | `successorSha256`: SHA-256 of `canonicalize(signed)` of the successor it cancels · `issuedAt`: time | one key: the current root key (only a `lost-root` successor) or the recovery key (any successor) |
| `dsign/x509-root-revocation` | `rootSha256`: SHA-256 of the DER of the root it revokes · `issuedAt`: time | that root's key |

The required keys form the role: an envelope with more entries than the role has keys is `malformed` (§1.3), and each required key must sign (threshold = the role's size). In a successor the new root key MUST differ from the current root key and from the current recovery key, and the new recovery key from the new root key → `malformed`.

**Carriage.** Rotation documents are untrusted input, carried as the optional member `x509Rotation` (an array of at most 8 envelopes, each at most 262,144 bytes within the frame limit) of a §7.2 frame, a §7.6 sidecar and a §9.2 response, and served by web origins at `/.well-known/dca/root-rotation.json` as `{ "x509Rotation": [ … ] }`. A client applies them before it verifies the proof: after §7.3 step 1 and before step 2, and before a stapled `x509Revocations` list. A stapled member that is not an array or holds more than 8 documents is ignored as a whole (the frame is not rejected); a document that fails any check below is ignored and changes nothing; a program that applies documents directly (§12.2) receives its failure code. When the name is in a name log (§19.2), successors are also published there.

**State.** The client persists, with its time floor (§7.3 step 0): the anchor (`anchorId`, `generation`, root, recovery key), the previous root and when it retires, the root SHA-256s it has seen revoked, the successor SHA-256s it has seen cancelled and by which key, and up to 4 pending successors, each with the time the client first accepted it as pending. A restored state MUST NOT accept anything these reject: on load the anchor and each pending successor are checked again (successor steps 1–5 and 7). Its format is the implementation's; the conformance vectors use this one: `{ anchor, previous?: { root, retiresAt }, revokedRoots?: [hash], cancelled?: [{ successorSha256, by: "root" | "recovery" }], pending?: [{ successor, firstSeen }], timeFloor? }`, where `anchor` is an `X509Anchor` for the current generation (without `recovery` only for a bare PEM root), certificates are DER base64url, hashes lowercase hex, times §1 timestamps, and `successor` the envelope. A §7.5 list held is not part of it.

**Applying a successor**, in order; the first failing step gives the code:

1. Structure: `_type`, `specVersion` (`unsupported-version`), field forms, and `rootCertificate` parsed under §7.4 → `malformed`; `anchorId` other than the anchor's → `unknown-authority`; the anchor has no recovery key → `unknown-authority`.
2. `previousRootSha256` is not the current root, or `generation` ≠ current generation + 1: when `generation` ≤ the current generation → `rollback`; otherwise → `unknown-authority` (generations are never skipped). Then the key-distinctness rules above → `malformed`. (So a replay of the successor that created the current root is `rollback`.)
3. The current root is revoked and `path` is `planned` → `revoked`.
4. Signatures (§1.3) by every key the path requires → `threshold-not-met`.
5. `rootCertificate` does not meet the §7.1 root rules → `malformed`. Its scope cannot grow: if the current root has `nameConstraints`, the new root MUST have them, for every name type (dNSName, iPAddress) for which the current root has permitted subtrees the new root MUST have at least one and each of its permitted subtrees of that type MUST lie inside a permitted subtree of the current root of that type (permitted subtrees of a type the current root does not restrict only narrow it and are allowed), and every excluded subtree of the current root MUST lie inside an excluded subtree of the new root; a new root with constraints under a current root without them is allowed → `constraint-violation`. Its `notAfter − notBefore` exceeds `maxRootLifetimeDays` (default 1,100) → `constraint-violation`.
6. `published` > now + `s`, or the new root's `notBefore` > now + `s` → `credential-not-yet-valid`; now − `s` > the new root's `notAfter` → `root-expired`.
7. Its SHA-256 is in the cancelled set, cancelled by the recovery key, or by the root key and `path` is `lost-root` → `revoked`.
8. If it is already pending, go to step 9. Otherwise, in this order: if now + `s` is before the time floor → `clock-untrusted`; the limits below; else record it as pending with first-seen time `max(now, time floor)`. With 4 pending already, or with 68 hashes in the cancelled set → `malformed` (a holder of the recovery key could otherwise grow the set without bound by making and vetoing its own successors; it can already stall rotation with a rival successor, step 9, so this adds no power).
9. If another pending successor (necessarily of the same `generation`) is held → `metadata-conflict`; neither is accepted while both stand. Otherwise it is **accepted** when, at a later application, now + `s` is not before the time floor and now − `s` ≥ first seen + the hold-down (`planned` 30 days, `lost-root` 60 days, defaults; a verifier MAY configure longer, never shorter). Otherwise it stays pending and the call succeeds without a change of root.

On acceptance the new root becomes the current root, `generation` and the recovery key are the successor's, and pending successors are cleared. After `planned`, the previous root stays valid for node, site and revocation certificates until the earlier of the new root's `notBefore` + `overlapDays` (default 180) and the previous root's `notAfter`, inclusive and without skew (§1.4); after that, or at once after `lost-root`, a certificate it issued is `unknown-authority`.

**Applying a veto:** its role is {current root key, recovery key}, threshold 1, so at most 2 entries (§1.3); a veto signed validly by the recovery key counts as the recovery key's. Structure → `malformed`; `anchorId` → `unknown-authority`; the anchor has no recovery key → `unknown-authority`; signed by neither key → `threshold-not-met`; signed only by the root key, when that root is revoked or the successor it names is pending with `path` `planned` → `threshold-not-met`; `issuedAt` > now + `s` → `credential-not-yet-valid`. Then, last, the bound below; then `successorSha256` is added to the cancelled set, with which key cancelled it (a recovery-key veto replaces a root-key entry for the same hash), and removed from the pending ones. A veto repeating a hash already held, by the same key, changes nothing. A veto can name a successor the client has not seen; it is kept, and step 7 decides when that successor arrives. Recorded cancellations stay in force, including root-key vetoes recorded before that root was revoked (the owner republishes with a new `published`, which is a new hash).

**Bounding the cancelled set without eviction.** Nothing is ever evicted from it, so flooding vetoes cannot revive a cancelled successor. When it holds 64 hashes, a veto that would add a hash it does not hold and names no pending successor is refused → `malformed` (a repeat or an upgrade of a held hash does not grow the set and is not refused); a veto that names a pending successor is always recorded. With step 8 the set therefore holds at most 72 hashes. The set is cleared when a successor is accepted, because every hash in it names a successor of the generation just passed, which step 2 now rejects.

**Applying a root revocation:** structure → `malformed`; `anchorId` → `unknown-authority`; the anchor has no recovery key → `unknown-authority` (as for every rotation document); `rootSha256` is neither the current root nor a previous root that has not yet retired → `unknown-authority`; not signed by that root's key → `threshold-not-met`; `issuedAt` > now + `s` → `credential-not-yet-valid`. Revoking the previous root drops it. Revoking the current root makes every certificate it issued `revoked` (§7.3 step 2.12), drops every pending successor, and from then on only a `lost-root` successor can be accepted, and the root's vetoes are ignored. A revocation cannot be undone.

**Certificates under two roots.** While a previous root is valid, §7.3 step 2.2 accepts a certificate signed by either root (the one whose subject equals the issuer name and whose key verifies the signature); steps 2.8 and 2.10 then use that root. `issuer` in the result (§12.3) is that root's common name; `anchorId` is unchanged.

**Why this cannot be hijacked.** A planned successor needs the current root and the recovery key, held by different people, so neither a thief of one nor a network attacker can make one; a new root key that is not the operator's cannot sign it either. A thief of the recovery key alone can only make a `lost-root` successor, which waits 60 days and which the holder of the current root cancels with a veto. A thief of the root alone cannot veto a planned rotation or a recovery after the owner revokes the stolen root. Scope cannot grow, so even a successful rotation by two colluding key holders cannot claim names the old root could not. Generations are never skipped or reversed, cancellations and revocations are permanent, and the hold-down runs on a clock held to the time floor. What remains: an attacker with both the current root key and the recovery key can rotate (custody separation is the control, as for a threshold of metadata root keys); and an attacker with the recovery key who also controls every channel a client uses for the whole 60 days can finish a `lost-root` rotation for that client, which publication in a name log makes visible.

### 7.8 First use: the anchor offer

A client that has no anchor for a name can, with its user's confirmation, adopt one from the site itself (§19.1). A bare root adopted that way never rotates in band (§7.7), so a site that rotates publishes an **anchor offer**: the generation-0 anchor, signed by the generation-0 root key and recovery key, and every successor accepted since. The client derives the current anchor from it.

This is trust on first use. The signatures do not make the first visit safe: an attacker who controls it can offer an anchor of its own. They do two things. The offer of a genuine root cannot be given another recovery key without that root's private key, which an unsigned anchor could be; and a site cannot claim the `anchorId` of another operator without that operator's keys. Only comparing the anchor fingerprint with a value obtained elsewhere authenticates the anchor.

**Document.** `dsign/x509-anchor-offer`, an envelope (§1.3):

| Field | Notes |
|---|---|
| `_type`, `specVersion` | `dsign/x509-anchor-offer`, 1 |
| `anchor` | The `dsign/x509-anchor` (§7.7) of generation 0 |

It is signed by both the root key and the recovery key of `anchor` (threshold 2, at most 2 entries). It contains nothing that expires, so it is signed once, when the anchor is made.

**Carriage.** A web origin serves at `/.well-known/dca/anchor.json`, as `application/json` with `Cache-Control: no-cache`, the object `{ "offer": <dsign/x509-anchor-offer>, "successors": [ <dsign/x509-root-successor>, … ] }`. `successors` (absent means empty) holds at most 32 envelopes, the successor of generation 1 first. An operator adds a successor only when the new root has begun to issue certificates and the successor's hold-down, counted from its publication, has passed; until then new clients adopt the older generation and follow the rotation like any other. An offer is never stapled, and a client ignores one carried anywhere else.

**Deriving the anchor**, in order; the first failing step gives the code, and the whole file is refused:

1. The response body is at most 262,144 bytes and is an object; `offer` is an envelope; `successors` is absent or an array of at most 32 → `malformed`.
2. The offer: `_type`, then `specVersion` (`unsupported-version`), then more than 2 signature entries → `malformed`; `anchor` under the §7.7 anchor rules, with their codes; `generation` ≠ 0 → `malformed`; either signature missing or invalid → `threshold-not-met`.
3. Each successor in order, against the anchor derived so far: §7.7 successor steps 1–5, with their codes, then its root, recovery key and generation become the derived ones. There is no hold-down: this client holds nothing yet that a hold-down could protect. The last successor is also checked under step 6.

The result is an `X509Anchor` of the last generation. Its **anchor fingerprint** is `sha256/` and the base64url SHA-256 of `canonicalize` of that object with exactly the members of §7.7 (`_type`, `specVersion`, `anchorId`, `generation`, `root`, `recovery` with `algorithm` and `publicKey`). It covers the root and the recovery key. Operators publish it, in place of the root fingerprint alone, where clients can compare it without the site (§16.2), and again after each rotation.

**Adopting it.** A client:

- MUST fetch the file from the origin itself over HTTPS with a valid Web PKI certificate, without credentials and without following redirects;
- MUST then load the derived anchor as fresh §7.7 state, apply the origin's `/.well-known/dca/root-rotation.json` if there is one, and verify a complete §8 or §9 proof of that origin under it, before it asks the user. If the current root is revoked or the proof fails, it MUST NOT offer the anchor;
- MUST have the user confirm, showing the anchor fingerprint and that this is trust on first use, and MUST scope the anchor to the host it was adopted for (§16.1);
- MUST NOT use a file that fails, and MUST NOT fall back from a failing file to a bare root. A bare root MAY be offered only when the file is absent (404 or 410).

**Clients that already hold an anchor.** An offer never changes one. A client that holds a rotating anchor for the host MUST ignore the file: a missing, different or failing one has no effect, and its anchor changes only under §7.7. A client that adopted a *bare* root MAY use the file to propose a rotating anchor in its place, only if the pinned root is the generation-0 root of the offer or the root of a successor in it, and only with a new confirmation by the user. It MUST NOT do so silently: otherwise a thief of the root key alone could attach its own recovery key and later rotate the root, which §7.7 rules out.

**What remains.** First use has no protection against an attacker who controls that visit, unless the user compares the fingerprint. A thief of the generation-0 root key can sign an offer of that root with its own recovery key, also after the root has retired; clients that already hold the anchor are unaffected, and new ones detect it only by the fingerprint. A thief of a recovery key can offer new clients a chain ending in a `lost-root` successor of its own, with the same limit. A name log (§19.2) closes these for clients that use one.

## 8. Web binding

A website shows that it is the operator's real site, not one served after a DNS hijack or under a mis-issued Web PKI certificate, by publishing a manifest of its own files. The manifest is signed by a *site certificate* under the operator's root. The operator signs content, not a TLS session, so this works behind a CDN that terminates TLS with certificates the operator does not control. Clients that understand DCA verify the manifest; today these are scripts, monitors and extensions, and later possibly browsers. Clients that don't simply ignore it.

### 8.1 Site certificate

The site certificate is an X.509 certificate issued by the root (§7.1 root rules apply):

- It MUST NOT be a CA, MUST carry exactly one purpose marker, OU `DCA site` (§7.1), and SHOULD carry `keyUsage` digitalSignature only. If it has `keyUsage`, it MUST include digitalSignature.
- It MUST have exactly one common name, its site ID, which SHOULD be `<host> site`.
- Its `subjectAltName` MUST list every host it signs for. Wildcards follow §5.
- Its key MUST NOT be a node key. A site key that is stolen can sign content for the site's hosts, and nothing else: node verifiers reject it for want of `DCA node`.
- Its lifetime is capped as in §7.1 (default 100 days); it SHOULD be at most 90 days.

### 8.2 Site manifest, `dsign/site-manifest`

An envelope (§1.3) signed by the site certificate's key, threshold 1.

| Field | Type | Notes |
|---|---|---|
| `origin` | string | `https://host[:port]`, lowercase, with no path. Only `https` is allowed. |
| `issued` | time | |
| `expires` | time | MUST NOT be later than the site certificate's `notAfter` → `constraint-violation`. Default lifetime 30 days. |
| `sequence` | int ≥ 0 | MUST increase with each publication. Two different manifests MUST NOT share a sequence. The default is the issue time in Unix seconds. |
| `certificate` | string | The site certificate, DER, base64url |
| `files` | map path → hash | Keys are **raw request paths** (below), mapped to base64url SHA-256 of the exact response body bytes |
| `fallback` | path? | A listed path whose body is served for unlisted paths (a single-page app's index); a `fallback` that is not a key of `files` is `malformed` |
| `tlsKeys` | string[]? | base64url SHA-256 of each acceptable TLS SubjectPublicKeyInfo. Omit it when a CDN terminates TLS. |

**Paths.** A key is the path exactly as the client sends it in the request target, compared byte for byte: percent-encoding is kept as sent (no decoding, no case change of `%xx`), dot segments are not removed, case is not folded, and the query (from the first `?`) is not part of the path. A key starts with `/`, contains no `?`, `#` or `\`, and has no `..` segment; any other key is `malformed`. Publishers derive keys from file names by percent-encoding, per UTF-8 byte, controls, space, `"`, `#`, `%`, `<`, `>`, `?`, `` ` ``, `{`, `}` and bytes above 0x7E, in uppercase hex (what browsers send). The manifest MUST NOT list its own path. A directory path (ending in `/`) resolves to its `index.html` entry. Lookups MUST consider only the map's own entries (not, for example, inherited object properties such as `constructor`).

### 8.3 Discovery

A site that publishes a manifest:

- MUST serve it at `/.well-known/dca.json` ([RFC 8615](https://www.rfc-editor.org/rfc/rfc8615)) as `application/json`, with `Cache-Control: no-cache`.
- SHOULD include `<link rel="dca-manifest" href="/.well-known/dca.json">` in the `<head>` of its HTML.
- SHOULD send the response header `DCA: v=1, manifest="/.well-known/dca.json", root="sha256/<b64url>"` on HTML responses.
- MAY publish a DNS TXT record at `_dca.<host>`: `v=DCA1; root=sha256/<b64url>; manifest=https://<host>/.well-known/dca.json`.

`root` is `sha256/` followed by the base64url SHA-256 of the root certificate's DER encoding. Clients ignore any header parameters and record fields they don't recognise.

Discovery records are hints. A client MUST NOT trust a root because a header, an HTML link or an unsigned DNS record named it. The pinned root is established out of band: shipped with the client, taken from a preload list, or confirmed by the user. A client MAY use the `root` hint to choose among roots it already trusts, and MAY treat a DNSSEC-validated `_dca` record as trust-on-first-use.

### 8.4 Publishing

1. Build the site.
2. Hash every file exactly as it will be served.
3. Sign the manifest.
4. Publish the manifest together with the files.

Any later change to a served file needs a new manifest. Publish again before `expires`.

### 8.5 Verification algorithm

For a page loaded from origin `O`, with clock skew `s` (default 300 seconds):

1. Fetch `O/.well-known/dca.json`. If it is absent, the site makes no DCA claim. A client that has pinned a root for `O` MUST treat absence as a failure (no downgrade).
2. The client's own origin `O` (the verifier's side) is checked as text, first: it MUST be the ASCII serialization of an `https` origin (RFC 6454 §6.2: lowercase scheme and host, no userinfo, path, query or fragment, a port only when it is not 443, written without leading zeros) whose host is a §1.4 name; anything else, including percent-encoding or a backslash, → `malformed`. Check `_type` and `specVersion` → `malformed`, `unsupported-version`. `origin` not a string → `malformed`; `origin` not byte-for-byte equal to `O` (the client's origin, normalized as in §8.2) → `service-mismatch`. Then, before any certificate or signature is checked, the structure of every other field of §8.2 (times, `sequence`, `certificate` encoding, `files` keys and hashes, `fallback`, `tlsKeys` entries) → `malformed`.
3. Check the site certificate as in §7.3 steps 2.1–2.13, with marker `DCA site`, against the root pinned for `O` and the host of `O`.
4. If the manifest is not signed by the site certificate's key → `threshold-not-met`.
5. If `issued` is later than now + `s` → `credential-not-yet-valid`. If `expires` is later than the site certificate's `notAfter` → `constraint-violation`. If `expires` is earlier than now − `s` → `metadata-expired`. If `sequence` is below the highest previously accepted for `O` → `rollback`. If it equals that sequence and the SHA-256 of the canonical JSON (§1.1) of `signed` differs from that of the manifest accepted at it → `metadata-conflict`. Clients SHOULD store that hash with the sequence. How it is stored is local state and not part of the protocol; the vectors pass it as base64url in `lastManifestSha256`.
6. If `tlsKeys` is present and the connection's TLS SubjectPublicKeyInfo hash is not in it → `tls-key-mismatch`.
7. For each response from `O` that the client checks: take the raw request path (§8.2, query removed); if the body's SHA-256 differs from the entry for that path (or, for a path ending in `/`, its `index.html` entry, else `fallback`), or there is no such entry → `content-mismatch`.

A client that finds a failure SHOULD stop using the page and SHOULD show the failure code. A client MAY run steps 1–6 once per manifest and step 7 per response.

## 9. HTTP binding

The node proof of §3, fetched over HTTPS instead of sent as a frame. The service keeps speaking HTTP from the first byte. The binding works with any client that can make an HTTPS request and read the server's leaf certificate.

### 9.1 Request

On a TLS connection to the service, the client sends:

```
GET /.well-known/dca/attest?nonce=<base64url of 32 random bytes> HTTP/1.1
Host: <the hostname the client intends to reach>
```

The client MUST generate a fresh nonce for each request with a CSPRNG. It MUST send the request on the same TLS connection whose certificate it will check, or on any connection that presents a certificate with the same SHA-256.

### 9.2 Response

`200`, `Content-Type: application/json`, `Cache-Control: no-store`. The body is the §3 `AttestationFrame` (`credential` or `certificate`, plus `attestation`), except that the attestation is a `dsign/http-attestation`:

| Field | Notes |
|---|---|
| `credentialSerial`, `serverName`, `certificateSha256`, `timestamp` | As in §2.6. `serverName` is the request's `Host` without the port, in lowercase. `certificateSha256` is the hash of the TLS certificate this service presents. |
| `nonce` | The client's nonce, base64url. There is no `ekm` field. |

Under X.509 anchoring the response MAY also carry `x509Rotation`, beside `certificate` and `attestation`: rotation documents (§7.7).

The server MUST answer `400` to a nonce that isn't exactly 32 bytes. It SHOULD rate-limit the endpoint per source address, because each request costs a signature, and answer `429` without signing when over the limit.

### 9.3 Verification

Verification follows §4 (DCA metadata) or §7.3 (X.509), with the attestation checked as follows:

- `_type` MUST be `dsign/http-attestation`. A `dsign/attestation` proof is rejected → `malformed`. This stops a proof made for one binding from being accepted as the other.
- `nonce` MUST equal the nonce the client sent → `attestation-mismatch`.
- `certificateSha256` MUST equal the SHA-256 of the leaf certificate on the client's connection → `attestation-mismatch`.
- The rest is as in §4 steps 13–15: signature, serial, `serverName` and freshness.
- The client MUST NOT resume a TLS session. The response body is at most 262,144 bytes (§18).
- For §17, the proof's binding is `http`.

**Why a relay fails.** A man-in-the-middle with a fraudulent certificate can forward the client's nonce to the genuine node, but the node signs the hash of its own certificate. The client compares that hash with the certificate it actually received, the attacker's, so the two don't match. The binding therefore needs end-to-end TLS between client and node: a proxy that terminates TLS with its own certificate looks exactly like this attack. Behind a TLS-terminating CDN, use §8.

**The TLS private key is part of what this binding trusts.** Unlike §3, the proof is not bound to the TLS session, only to the certificate. Anyone holding the private key of the certificate the node vouches for (a TLS-terminating proxy, CDN or load balancer, another host sharing a wildcard certificate, or a thief of that key) can fetch a fresh proof from the genuine node and present it on its own connection, with the node, its authority and the root all honest. The formal analysis (`formal/http_binding.spthy`) finds exactly this trace. A server MUST NOT configure the attest handler with a certificate whose private key it does not hold exclusively. Where that cannot be guaranteed, use §3.

**After verification.** The result covers connections presenting the verified certificate. A client SHOULD pin `certificateSha256` for the life of its session, and re-verify when it reconnects to a different certificate.

## 10. Registries

Each value below is defined once, here. A new value is added only by a revision of this document (§11.4). Implementations MUST NOT define their own values in these spaces; experiments use the `x-` prefix (§11.3).

### 10.1 Document types

| `_type` | Section | Signed by | Schema |
|---|---|---|---|
| `dsign/root` | §2.1 | root role (old and new, or recovery and new) | `root` |
| `dsign/epoch` | §2.2 | epoch role | `epoch` |
| `dsign/revocations` | §2.3 | revocation role | `revocations` |
| `dsign/node-credential` | §2.4 | node authority (threshold) | `node-credential` |
| `dsign/credential-request` | §2.5 | the requested node key | `credential-request` |
| `dsign/attestation` | §2.6, §3 | node key | `attestation` |
| `dsign/require` | §2.7, §17 | root role (X.509: root certificate key) | `require` |
| `dsign/http-attestation` | §9.2 | node key | `attestation` |
| `dsign/node-delegation` | §6.2 | node authority (threshold) | `node-delegation` |
| `dsign/delegation-request` | §6.2 | the requested delegation key | `delegation-request` |
| `dsign/agent-credential` | §6.3 | delegation key | `agent-credential` |
| `dsign/agent-credential-request` | §6.3 | the requested agent key | `agent-credential-request` |
| `dsign/agent-revocations` | §6.4 | delegation key | `agent-revocations` |
| `dsign/agent-proof` | §6.5 | agent key | `agent-proof` |
| `dsign/site-manifest` | §8.2 | site certificate key | `site-manifest` |
| `dsign/peer-attestation` | §14.2 | client's node key | `attestation` |
| `dsign/message-attestation` | §15.1 | sender's node key | `attestation` |
| `dsign/x509-revocations` | §7.5 | revocation certificate key | `x509-revocations` |
| `dsign/x509-root-successor` | §7.7 | current root key, recovery key and new root key (`planned`); recovery key and new root key (`lost-root`) | `x509-root-successor` |
| `dsign/x509-root-veto` | §7.7 | current root key or recovery key | `x509-root-veto` |
| `dsign/x509-root-revocation` | §7.7 | the revoked root's key | `x509-root-revocation` |
| `dsign/x509-anchor-offer` | §7.8 | generation-0 root key and recovery key | `x509-anchor-offer` |

Unsigned containers: the attestation frame (§3, §7.2, §9.2; schema `attestation-frame`; under §7.2 and §9.2 it gains the optional members `x509Revocations` and `x509Rotation`), the authenticator frame and its JSON sidecar (§7.6; binary, no schema; the sidecar's members are `x509Revocations` and `x509Rotation`), the anchor `dsign/x509-anchor` (§7.7, §12.2; `x509-anchor`), the agent frame (§6.5; `agent-frame`) and the trust update bundle (`trust-update`), whose members are `{ roots?, epochs?, revocations?, agentRevocations?: [{ delegation, list }] }`.

### 10.2 Failure codes

Every verifier reports exactly one of these codes, and conforming implementations report the same code as the vectors for the same input. The **class** tells a caller what to do, so every kind of program handles the same failure the same way:

- `rejected`: the peer is not what it claims, or this may be an attack. The caller MUST NOT retry over a weaker path or fall back to unauthenticated use, and SHOULD alert.
- `stale`: the client's own trust is out of date. The caller SHOULD refresh trust metadata and retry once.
- `transport`: the connection failed or the peer does not speak DCA. Treat it like any network error. It is never success.
- `invalid`: malformed or unsupported input, which points to a bug or a version mismatch.

| Code | Class | Meaning |
|---|---|---|
| `malformed` | invalid | Structurally invalid input, or a proof made for a different binding |
| `unsupported-version` | invalid | Unknown `specVersion` |
| `threshold-not-met` | rejected | Not enough valid signatures from the required role or key |
| `rollback` | rejected | Older version or sequence than already accepted |
| `metadata-conflict` | rejected | Two different documents with the same version (equivocation) |
| `root-expired` | stale | The trust anchor has expired |
| `metadata-expired` | stale | Epoch metadata, or a site manifest, past its expiry |
| `no-epoch` | stale | No trust epoch has started |
| `stale-revocations` | stale | A required revocation list is missing or too old |
| `epoch-not-accepted` | stale | The credential's epoch is outside the accepted set |
| `domain-unauthorized` | rejected | The first signature (Web PKI) failed |
| `unknown-authority` | rejected | Issuer not in the epoch, or certificate not from the pinned root |
| `credential-not-yet-valid` | rejected | Before the credential's validity window |
| `credential-expired` | rejected | After the credential's validity window |
| `constraint-violation` | rejected | Outside the issuer's delegation or scope |
| `revoked` | rejected | A serial, key or node ID in the chain is revoked |
| `service-mismatch` | rejected | Hostname, port or origin not covered |
| `address-mismatch` | rejected | Peer IP not covered |
| `attestation-mismatch` | rejected | Proof not bound to this session, request, certificate, side or credential |
| `attestation-stale` | rejected | Proof timestamp outside the allowed window |
| `content-mismatch` | rejected | Website content differs from its signed manifest |
| `tls-key-mismatch` | rejected | TLS key not among those the site manifest pins |
| `peer-not-allowed` | rejected | A verified peer client that the server's allow policy does not admit (§14.4) |
| `replayed` | rejected | A message ID already accepted from this sender (§15.3) |
| `out-of-scope` | rejected | No trust anchor is scoped to the name (§16.1) |
| `clock-untrusted` | stale | The local clock is before the time floor (§4 step 2a) |
| `dca-absent` | rejected | A name required to attest (§17, enforce) gave no proof |
| `binding-too-weak` | rejected | A required name's proof used a binding weaker than `minBinding` (§17) |
| `protocol-error` | transport | Peer does not speak DCA, or broke the framing |
| `timeout` | transport | No proof within the time limit |
| `replay-cache-full` | transport | The receiver's replay cache cannot record another message (§15.3, §18) |

A `credential-expired` within 7 days after `notAfter` is an operational expiry (§4 step 8). It keeps its code and class; implementations MAY flag it so monitoring can report a missed renewal.

### 10.3 Algorithms

| `algorithm` | Signature | Public key | X.509 OID | Status |
|---|---|---|---|---|
| `ml-dsa-65` | ML-DSA-65, pure, empty context (FIPS 204) | 1952 bytes | `2.16.840.1.101.3.4.3.18` | Default. MUST be supported. |
| `ed25519` | Ed25519, pure (RFC 8032) | 32 bytes | `1.3.101.112` | MUST be supported. |

In the §7.6 carriage the algorithms appear as TLS SignatureSchemes: `ml-dsa-65` as `mldsa65` (`0x0905`), `ed25519` as `ed25519` (`0x0807`).

### 10.4 Wire constants

| Name | Value | Section |
|---|---|---|
| Signing context | `double-sign/v1\n` | §1.2 |
| Node exporter label | `EXPORTER-double-sign-v1`, empty context, 32 bytes | §2.6, §3 |
| Agent exporter label | `EXPORTER-double-sign-agent-v1`, empty context, 32 bytes | §6.5 |
| Peer exporter label | `EXPORTER-double-sign-peer-v1`, empty context, 32 bytes | §14.2 |
| Message ID | 16 bytes, base64url | §15.1 |
| Frame magic | `DSG1` (`44 53 47 31`) | §3, §6.5 |
| Authenticator frame magic | `DSEA` (`44 53 45 41`) | §7.6 |
| Authenticator exporter labels | `EXPORTER-server authenticator handshake context`, `EXPORTER-server authenticator finished key`; empty context; length of the cipher suite hash. Defined and registered by RFC 9261, not by this document | §7.6 |
| Authenticator `certificate_request_context` | 24 bytes: 16 random, uint64 BE time in ms | §7.6 |
| Authenticator signature schemes | `ed25519` `0x0807`; `mldsa65` `0x0905` (draft-ietf-tls-mldsa-06, IANA TLS SignatureScheme registry) | §7.6, §10.3 |
| Maximum frame, response body or message proof | 262,144 bytes | §3, §7.6, §9.2, §15.3 |
| HTTP nonce | 32 bytes, base64url | §9.1 |
| JSON nesting depth | at most 32 | §1.1 |
| Signatures per envelope | at most 64 | §1.3 |
| Stapled trust | at most 8 roots, 3 epochs, 64 agent revocation lists | §3 |
| Revocation age (`required`) | 172,800 s default | §2.3 |
| Maximum trust age | 604,800 s default | §2.3, §6.6 |
| X.509 revocation list lifetime | at most 7 days | §7.5 |
| Root rotation hold-down | 30 days `planned`, 60 days `lost-root` (defaults; never shorter) | §7.7 |
| Root rotation overlap (`overlapDays`) | 180 days default | §7.7 |
| Maximum X.509 root lifetime (`maxRootLifetimeDays`) | 1,100 days default (successor roots) | §7.7 |
| Root rotation documents | `/.well-known/dca/root-rotation.json` | §7.7 |
| Anchor offer | `/.well-known/dca/anchor.json`; at most 262,144 bytes and 32 successors | §7.8 |
| Handshake and frame timeout | at most 10 s (default) | §3, §18 |
| Clock skew `s` (`clockSkewSeconds`) | 300 s default, every verifier | §1.4, §4, §7.3, §8.5, §17.1 |
| Maximum attestation age (`maxAttestationAgeSeconds`) | 300 s default; also agent proofs | §4 step 15, §6.6, §15.3 |
| Message replay window `W` (`replayWindowSeconds`) | 600 s default | §15.3 |
| Replay cache | 100,000 entries, 10,000 per sender name (reference) | §15.3, §18 |
| Revocation mode | `required` default (DCA metadata); `optional` default (X.509, §7.5) | §2.3, §7.5 |
| Operational expiry | `t − notAfter ≤ 604,800 s` | §4 step 8 |

The three exporter labels are not yet in the IANA TLS Exporter Labels registry. RFC 5705 §4 requires labels not starting with `EXPERIMENTAL` to be registered (Specification Required), so this document is to be submitted for registration of all three before `specVersion` 1 is final. The values do not change on registration.

### 10.5 Web names

| Name | Value | Section |
|---|---|---|
| Site manifest | `/.well-known/dca.json`, `application/json` | §8.3 |
| HTTP attestation | `/.well-known/dca/attest?nonce=…`, `application/json` | §9 |
| Message proof header | `DCA-Message: <base64url of frame JSON>` (queues: `dca-message`) | §15.4 |
| Message body type | `application/dca-message+json`, `{ dca, content }` | §15.4 |
| Detached message proof | `<name>.dca.json` | §15.4 |
| Response header | `DCA: v=1, manifest="…", root="sha256/…"` | §8.3 |
| HTML link relation | `dca-manifest` | §8.3 |
| DNS TXT record | `_dca.<host>`, `v=DCA1; root=…; manifest=…` | §8.3 |
| Root fingerprint | `sha256/` + base64url SHA-256 of the root certificate DER | §8.3 |
| Anchor offer | `/.well-known/dca/anchor.json`, `application/json` | §7.8 |
| Anchor fingerprint | `sha256/` + base64url SHA-256 of the canonical `dsign/x509-anchor` | §7.8 |

### 10.6 X.509 conventions

| Field | Value | Meaning |
|---|---|---|
| Purpose `OU` | `DCA node` | Node certificate (§7.1); required, exclusive |
| Purpose `OU` | `DCA site` | Site certificate (§8.1); required, exclusive |
| Purpose `OU` | `DCA revocation` | Revocation certificate (§7.5); required, exclusive |
| Node certificate `OU` | `DCA epoch N` | The epoch the node certificate was issued for (optional) |
| Site certificate CN | `<host> site` | Its site ID |
| Serial text | lowercase hex, no leading zero octets | §7.1 |
| `maxCertificateLifetimeDays` | 100 (default) | §7.1 lifetime cap |

## 11. Versioning and extensibility

### 11.1 `specVersion`

Every document carries `specVersion`. This document defines version `1`.

- A missing `specVersion`, or one that is not a positive integer (`0`, `-1`, `null`, `"1"`), is `malformed`. A positive integer the verifier does not implement → `unsupported-version`; it MUST NOT guess at its meaning.
- A change that would make a version-1 verifier accept something a newer verifier rejects, or the reverse, requires a new `specVersion`. Examples are a new required field, a changed rule or a changed signing input.
- Within a version, documents only gain optional fields whose absence keeps the version-1 meaning (§6.1 is an example). Those fields are omitted when empty, so older documents keep their canonical form and their signatures.

### 11.2 Unknown fields

Signatures cover the whole body, so an unknown field is authenticated but not understood.

- A verifier MUST ignore body fields it does not understand, and MUST NOT strip them before verifying a signature.
- A verifier MUST ignore unknown members of frames, bundles, the §7.6 sidecar, HTTP header parameters and DNS record fields.
- An issuer MUST NOT rely on a verifier understanding a field that this document does not define.

A field that must not be ignored cannot be added within a version. It needs a new `_type` or a new `specVersion`.

### 11.3 Extensions and schemas

- Experimental fields and document types MUST be prefixed `x-` (`x-example`, `dsign/x-example`). Conforming verifiers ignore them as in §11.2.
- `schemas/` holds a JSON Schema (draft 2020-12) for every document and container in §10.1, with IDs `urn:dsign:schema:v1:<name>`. A verifier first checks the envelope wrapper (§1.3: `signed` an object, `signatures` an array within the entry limits, → `malformed`), then `_type` (→ `malformed`), then `specVersion` (→ `unsupported-version`, §11.1), before anything else; the schemas accept any positive integer `specVersion` so that this order holds, and describe the version-1 structure. A version-1 document that fails its schema is `malformed`, except that a malformed signature entry is ignored (§1.3). Passing the schema does not mean the document verifies: signatures, thresholds, time windows and the cross-document rules of §2–§9 still apply. The schemas allow unknown fields, as §11.2 requires.

### 11.4 Changing the registries

A new document type, binding, failure code, algorithm, wire constant or web name is added by revising this document:

1. Give it a section.
2. Add it to §10.
3. Add a schema (for documents) and vectors (for verification rules).
4. Say which profiles (§13) it belongs to.

A new failure code MUST be given a class. A new algorithm MUST be optional until two independent implementations support it. A new carriage of an existing proof (as §7.6 is for §7.2) gets its own frame magic in §10.4 and MUST NOT change any failure code of the checks it shares; verifiers that do not know the magic abort (§3), so it is never mistaken for another carriage.

## 12. Programming interface

This section is a recommendation, not a wire requirement. Implementations in any language SHOULD expose the same shape, so that programs, CLIs and bindings can swap one use of DCA for another without being rewritten.

### 12.1 Facts, evidence, result

Every verification takes three inputs:

- **facts:** what the client's own transport observed, which the peer cannot influence;
- **evidence:** what the peer presented;
- **time.**

It returns a result or a single failure code (§10.2).

| Use | Facts | Evidence | Section |
|---|---|---|---|
| Node, TLS frame binding | `{ hostname, port, remoteAddress, domainAuthorized, certificateDer, ekm }` | attestation frame | §3, §4 / §7.3 |
| Node, HTTP binding | the same, with `nonce` in place of `ekm` | attestation frame | §9.3 |
| Agent | `{ ekm, peerRole, peerCertificateDer? }` | agent frame | §6.6 |
| Site | `{ origin, lastSequence? }` | site manifest | §8.5 |

### 12.2 Trust anchors

A program is configured with one trust anchor, given as a file. Its kind is detected from the content:

| Content | Anchoring |
|---|---|
| PEM `CERTIFICATE` | X.509 root (§7), generation 0, no recovery key: it does not rotate in band |
| A `dsign/x509-anchor` object | X.509 root with a recovery key, rotating in band (§7.7) |
| A `dsign/root` envelope | DCA trust metadata (§2), with nothing else known yet |
| Saved trust state `{ roots, epochs, revocations?, … }` | DCA trust metadata, as previously learned. It is fully re-verified on load. |

Further signed trust documents (epochs, revocation lists, bundles) MAY be supplied alongside the anchor. They are applied by the same rules as stapled trust. The same verifier call works for either node anchoring, and a program SHOULD NOT need to know which one it was given.

Saved trust state carries the watermarks (`epochVersion`, `revocationVersion`, the root chain, each agent revocation list's version), `timeFloor` (§4 step 2a) and the must-attest requirements held (§17); a restored store MUST NOT accept anything those reject.

### 12.3 Results

Every result carries the same identity fields, whatever was verified and however it was anchored:

| Field | Meaning |
|---|---|
| `kind` | `node`, `agent` or `site` |
| `anchor` | `dca` or `x509` |
| `anchorId` | Lowercase hex SHA-256 of the root's initial canonical body (`canonicalize(root.signed)` of the version provisioned out of band; stable across rotations), or of the root certificate DER |
| `id` | Node ID, agent ID or site ID |
| `serial` | Serial of the verified credential or certificate |
| `notAfter` | When the verified credential (for a site, its manifest) stops being valid |
| `issuer` | Node authority name, parent node ID, or root certificate common name |

Use-specific detail, such as the credential, delegation, epoch or file hashes, is carried in addition to these fields.

IDs are unique only per anchor. Authorization (allow policies, ACLs, audit keys) MUST key on (`anchorId`, `kind`, `id`), never on `id` alone.

### 12.4 Modules

An implementation SHOULD let a program include only what its use needs. This one has the following modules:

| Module | Contents |
|---|---|
| `core` | §1, §2, §4, §5, §10–§12, §15, §16.1, §17, §18: no transport |
| `x509` | §7 |
| `tls` | §3 client and server |
| `http` | §9 client and server |
| `web` | §8 |
| `agents` | §6 |

## 13. Conformance profiles

An implementation claims one or more profiles, for example *"DCA-Core, DCA-Anchor-X509, DCA-HTTP-Client"*. Claiming a profile means meeting every MUST in its sections and passing its vectors (`vectors/index.json` maps profiles to files). Producer profiles have no fixed-output vectors, because keys and nonces are random. A producer shows conformance by passing the schemas (§11.3) and by being accepted, with the expected result, by a conforming verifier.

| Profile | Role | Sections | Vectors | Requires |
|---|---|---|---|---|
| **DCA-Core** | everyone | §1, §5, §10, §11, §18 | `canonical-json`, `signatures`, `strict-encoding` (`json`, `base64url`, `hex`, `time`, `names`, `addresses`), `policy` (`signatureCases`) | |
| **DCA-Anchor-Metadata** | verifier | §2, §4 | `dca-trust` (root, update and node cases), `strict-encoding` (`epochCases`, `nodeCases`), `policy` (`nodeCases`, `signatureCases`) | Core |
| **DCA-Anchor-X509** | verifier | §7 | `x509-attestation`, `x509-ea`, `x509-profile` (`nodeCases`, `configCases`, `revocationCases`) | Core |
| **DCA-X509-Rotation** | verifier | §7.7; §7.8 if it adopts anchors on first use | `x509-rotation`, `x509-anchor-offer` | Core and Anchor-X509 |
| **DCA-TLS-Client** | verifier | §3, §7.6 (with Anchor-X509), §17 | node cases with `ekmB64`, `x509-ea` (with Anchor-X509), `strict-encoding` (`nodeCases`), `policy` (`nodeCases`, `requireCases`) | Core and at least one anchor profile |
| **DCA-TLS-Server** | producer | §3, §2.6, §7.6 | schemas; §7.6 output is accepted by a conforming verifier | Core |
| **DCA-HTTP-Client** | verifier | §9.1, §9.3, §17 | node cases with `nonceB64`, `policy` (`requireCases`) | Core and at least one anchor profile |
| **DCA-HTTP-Server** | producer | §9.2 | schemas | Core |
| **DCA-Web-Verifier** | verifier | §8.3, §8.5 | `site-manifest`, `x509-profile` (`siteCases`, `resources`) | Core, and Anchor-X509's certificate rules |
| **DCA-Web-Publisher** | producer | §8.1–§8.4 | schemas | Core |
| **DCA-Agent** | both sides | §6 | `agents` | Core and Anchor-Metadata |
| **DCA-Authority** | issuer | §2, §2.5, §6.2, §6.3 | schemas | Core |
| **DCA-Peer-Server** | verifier | §14.1, §14.3, §14.4 | `peer-message` (peer cases), `strict-encoding` (`peerCases`), `policy` (`peerCases`) | Core, TLS-Server and at least one anchor profile |
| **DCA-Peer-Client** | producer | §14.1, §14.2 | schemas | Core and TLS-Client |
| **DCA-Message-Receiver** | verifier | §15.3 | `peer-message` (message cases), `strict-encoding` (`messageCases`), `policy` (`messageCases`) | Core and at least one anchor profile |
| **DCA-Message-Sender** | producer | §15.1, §15.2, §15.4 | schemas | Core |
| **DCA-Scoped-Client** | verifier | §16.1 | `peer-message` (scope cases), `policy` (`peerCases`, `messageCases`) | Core and the anchor profiles it scopes |

A verifier profile MUST report the vector's failure code, not merely fail. A client profile MUST NOT offer a fallback that skips verification (§3, §8.5 step 1, §10.2, §17).

The files `vectors/strict-encoding.json` (§1, §1.1, §1.4), `vectors/x509-profile.json` (§7.1, §7.3–§7.5, §8.2, §8.5), `vectors/x509-ea.json` (§7.6) and `vectors/policy.json` (§1, §1.3, §2.3, §2.7, §3, §4, §14.4, §15.3, §16.1, §17) are generated from fixed seeds and times, so they are reproducible (`node scripts/make-vectors.mjs --only strict-encoding,x509-profile,x509-ea,policy`). Every negative case in `strict-encoding.json` differs from the valid case named in its `variantOf` by exactly one defect.

## 14. Peer binding (mutual)

For connections where both ends are nodes: services calling services, replicas, sites linking to each other, or two organizations' systems. Each end holds a node credential (§2.4) or an X.509 node certificate (§7). The two credentials may chain to different roots (§16).

### 14.1 Handshake

1. TLS 1.3 handshake as in §3. The server MUST request a client certificate. The client SHOULD present one; it carries no identity and MAY be self-signed. Without it, the client's proof rests on the exporter alone, which is sound only because TLS 1.3 binds the exporter to the full handshake (§3); a certificate adds a second, independent binding.
2. The server sends its §3 `AttestationFrame`. The client verifies it as in §4 or §7.3 and MUST abort on failure.
3. The client sends one frame (§3 framing) whose `attestation` is a `dsign/peer-attestation`.
4. The server verifies it (§14.3), applies its allow policy (§14.4), and only then reads application data. On any failure it closes the connection.

### 14.2 Peer attestation, `dsign/peer-attestation`

Signed by the client's node key.

| Field | Notes |
|---|---|
| `credentialSerial`, `timestamp` | As in §2.6. |
| `serverName` | The client's own name, lowercase. Its credential (or certificate SAN) MUST cover it. |
| `peerName` | The server name the client connected to (its SNI), lowercase. |
| `certificateSha256` | SHA-256 of the client's own TLS certificate, base64url; `''` if it presented none. |
| `ekm` | Exporter value with label `EXPORTER-double-sign-peer-v1`, empty context, 32 bytes. |

### 14.3 Verification

As §4 (or §7.3), with these differences, and with `hostname` set to the proof's `serverName` (after the step 0 check that it is a normalized name). The server takes the name from the proof, not from anything else the client sent; with scoped anchors (§16.1) it selects the anchor by that name.

- Step 1 (Web PKI) is skipped: the client has no domain certificate.
- The service port is not checked.
- The peer address check applies to the client's address as seen by the server.
- The attestation MUST be `dsign/peer-attestation` → otherwise `malformed`. `peerName` MUST equal the server's own SNI name, `ekm` MUST equal the server's peer exporter value and `certificateSha256` MUST equal the hash of the client certificate the server received (`''` when none) → `attestation-mismatch`.

**Why a relay or reflection fails.** The separate exporter label and type mean the server's own proof is never a valid client proof. `peerName` stops a client proof made for one server being presented to another. The exporter stops it moving to another session.

### 14.4 Allow policy

A valid credential shows who the client is, not that it may connect. The server MUST decide, from the verified identity (ID, issuer, and the scope of §16), whether to admit it, and refuse with `peer-not-allowed` otherwise. The policy is required (default deny).

The decision MUST key on (`anchorId`, `kind`, `id`) (§12.3): a credential from another anchor with the same ID is `peer-not-allowed`.

## 15. Message binding

For communication without a shared connection: webhooks, message queues and event buses, mail, file and artifact transfer. A sender signs each message for one recipient. Because there is no session, this binding gives weaker guarantees than §3: a proof can be held back and delivered late (within the freshness window), and the sender's network address is not checked.

### 15.1 Message attestation, `dsign/message-attestation`

Signed by the sender's node key, carried in an `AttestationFrame` with the sender's credential or certificate.

| Field | Notes |
|---|---|
| `credentialSerial`, `timestamp` | As in §2.6. |
| `serverName` | The sender's own name, lowercase. Its credential or certificate MUST cover it. |
| `audience` | The recipient's name, lowercase. |
| `contentSha256` | SHA-256 of the exact message bytes the recipient will receive, base64url. |
| `messageId` | 16 random bytes from a CSPRNG, base64url. Unique per message. |

### 15.2 Producing

The sender MUST sign the bytes as they will be delivered (after serialization and any compression the recipient will not undo). It MUST NOT reuse a `messageId`.

### 15.3 Verification

Before verifying any signature the receiver checks, in order:

1. its own name (§1.4) → `malformed`; the frame is at most 262,144 bytes and the attestation is `dsign/message-attestation` (`specVersion` → `unsupported-version`) → `malformed`;
2. the rest of the attestation's structure, as in §4 step 0 item 3: `messageId` is 22 base64url characters decoding to 16 bytes, `contentSha256` 32 bytes, `timestamp` a §1 time, `serverName` and `audience` in normalized form → `malformed`;
3. `audience` equals the recipient's own name → `attestation-mismatch`;
4. `t ≤ timestamp + W`, where `W` is the receiver's replay window, default **600 s** → `attestation-stale`.

Then it verifies as §4 (or §7.3) from step 0 (whose attestation checks have already passed), with `hostname` set to the proof's `serverName` (also the name by which scoped anchors are selected, §16.1), and:

- Step 1 (Web PKI), the port check and the address check are skipped.
- `contentSha256` MUST equal the SHA-256 of the received bytes → `content-mismatch`.
- §4 step 15 applies unchanged: `t − timestamp > maxAttestationAgeSeconds + s` or `timestamp > t + s` → `attestation-stale`. `W` does not replace it: a message is accepted only while both `t ≤ timestamp + W` and the step 15 bound hold. With the defaults (`W` = 600 s, `maxAttestationAgeSeconds` = 300 s, `s` = 300 s) the two coincide. Queues that hold messages longer need both a wider `W` and a larger `maxAttestationAgeSeconds`; the wider `W` also widens the replay cache below. Whichever bound is tighter is the one in effect.

After §4 passes, the receiver applies its **allow policy**, keyed on (`anchorId`, `kind`, `id`) (§12.3) → `peer-not-allowed`. It is required (default deny). A refused message does not consume its ID.

- **Replay.** Accept iff `t ≤ timestamp + W`. The recipient records the key (`anchorId`, sender name, lowercase hex of the decoded `messageId` bytes), where the sender name is the attestation's verified `serverName`, normalized as in §1.4, and retains it until strictly after `max(timestamp, t) + W`; a key already recorded → `replayed`, so a message arriving at exactly `timestamp + W` after an earlier delivery is `replayed`. Recording only verified, allowed messages keeps forged messages from filling the cache. Keying by the verified sender name keeps one sender from blocking another's IDs, and keying by anchor keeps the anchors of §16 apart. The key MUST NOT be the credential serial: a sender name may hold several credentials at once (replicas, or old and new keys during rotation), and an attacker who steals one of those node keys could re-sign a genuine delivery under the other serial and have it accepted once per credential (found by the Tamarin comparison in `formal/comparison/webhook.spthy`, variants `CACHE_BY_NAME` and `ONE_CRED`). Recipients that run several processes MUST share the cache. Replay protection holds per cache, not per name: two separate deployments that answer to the same `audience` would each accept a message once, so such deployments MUST share a cache or use distinct names. A recipient MUST NOT accept a message older than the period for which it remembers IDs.
- **Cache limits.** A cache MUST NOT evict a live entry. When it is full (reference: 100,000 entries) or the sender name is at its quota (reference: 10,000), the message is refused with `replay-cache-full` (§18).

### 15.4 Carriage

- **HTTP (webhooks).** When the encoded frame is at most 8,192 bytes (Ed25519 keys), header `DCA-Message: <base64url of the frame's JSON>`, with the request body as the content. Larger frames (ML-DSA-65: about 16.5 KB encoded, above common total header limits such as Node.js's 16 KB default) go in the body instead: `Content-Type: application/dca-message+json`, body `{"dca": <frame>, "content": "<base64url of the content>"}`. The content is then the decoded `content` bytes.
- **Queues and buses.** A message attribute or header named `dca-message` with the same value.
- **Files and artifacts.** A detached file `<name>.dca.json` holding the frame JSON.

## 16. Scoped trust anchors and authority setups

### 16.1 Scoped anchors

A client MAY trust several anchors (DCA roots and/or X.509 roots), each with a **scope**: a list of name patterns (exact names, or `*.` wildcards one label deep, as in §5). For a name it is about to verify, the client selects the single anchor with the most specific matching pattern (an exact name beats a wildcard; a longer suffix beats a shorter one) and verifies against that anchor only. The name is the verifier's own target (the SNI hostname, normalized as in §1.4) for §3 and §9, and the proof's signed `serverName` (a string in normalized form, else `malformed`) for §14 and §15. Selection comes before §4 step 0 and §7.3, except that for §15 the pre-checks of §15.3 come first. Two anchors matching equally is a configuration error → `malformed`. No match → `out-of-scope`.

Selecting before verifying, rather than trying every anchor, means one organization's root can never vouch for names scoped to another, even if its credentials claim them. The scope is local client configuration; it is not signed, because each client decides whom it trusts for what.

A scoped result carries the `anchorId` of the anchor that verified it.

### 16.2 Authority setups

The same documents support several ways of running the authority. The choice is operational, not cryptographic; see `docs/authority-setups.md` for when each fits.

| Setup | Root | Who issues node credentials | Revocation | Notes |
|---|---|---|---|---|
| **Single operator, full metadata** | Operator, k-of-n offline (§2.1) | Operator's node authority, monthly epochs | Revocation role (§2.3) | Strongest; most signing ceremonies |
| **Single operator, X.509** | One offline root certificate (§7) | The root, from node CSRs | Lifetime cap, pinned serials, weekly `dsign/x509-revocations` (§7.5) | Least ceremony; no epochs or authority constraints |
| **Delegated authority** | Operator | A provider's or team's node authority, listed in the operator's epochs with domain and network constraints (§5) | Operator's revocation role can cut the authority off | E.g. a hosting provider credentials the nodes it runs |
| **Consortium root** | Keys held by several organizations, threshold across them | Each member's authority, constrained to its own names | Shared revocation role | No single member can authorize alone |
| **Federation** | Each organization its own | Each its own | Each its own | Clients pin each partner's root with a scope (§16.1) |
| **Existing private CA** | The organization's internal CA as the §7 root | The internal CA, with the purpose OU | As that CA's practice, plus §7.5 | Reuses existing PKI; only certificates carrying `DCA node` / `DCA site` count; the CA MUST NOT issue on DNS evidence; its nameConstraints are enforced |

## 17. Requiring proofs (anti-stripping)

A client that has no reason to expect a proof cannot tell a server that does not speak DCA from an attacker who removed the proof: both look like a `transport` failure. A must-attest requirement (`dsign/require`, §2.7) tells the client in advance which names MUST present a proof, and over which binding.

### 17.1 Obtaining requirements

- A client MUST obtain requirements from configuration or a channel it trusts (for example a signed software release, or a name log, §19.2), and MUST NOT learn or withdraw them from anything a server sends. Stapled `trust` never carries them: a server that could withdraw the requirement for its own name is exactly what the requirement protects against.
- A client verifies a requirement against the anchor that signed it (§2.7): `roles.root` for DCA anchoring, the root certificate's key for X.509 anchoring. A requirement that does not verify is not held.
- A requirement is in force while `notBefore − s ≤ t ≤ effective expiry + s` (§2.7), across root rotations; the clock skew `s` (default 300 s) widens the window, never narrows it, so a requirement errs toward being in force. Requirements are persisted with the trust state (§12.2).
- When a client adds a requirement it checks, in order: structure, including `expires` later than `notBefore` and at most ten years (315 576 000 s) after it, → `malformed`; the anchor's signature → `threshold-not-met`; `t − s >` the **effective** expiry (not only `expires`) → `metadata-expired`. A requirement whose `notBefore` is still ahead is accepted and comes into force later.

### 17.2 Which requirement applies

For a name and port, the requirement in force is the one whose `names` cover the name (§1.4 wildcard rules) and whose `ports` are empty or include the port, choosing `enforce` over `monitor`, then the strongest `minBinding`.

### 17.3 Client behaviour

A client attempting a name that has a requirement in force:

- if the attempt fails with a `transport`-class failure (or a network error before any DCA exchange):
  - in `enforce` mode → `dca-absent`, class `rejected`. The caller MUST NOT fall back to Web PKI only or to any other unauthenticated path;
  - in `monitor` mode the failure is reported and the original failure stands;
- if the proof verified over a binding weaker than `minBinding` (strength `tls-frame` > `http` > `web`):
  - in `enforce` mode → `binding-too-weak`;
  - in `monitor` mode it is reported, and accepted.

Other failures are unchanged. A name with no requirement in force is verified as before (§21 item 2).

The binding of a proof is `tls-frame` for §3 (and §14), `http` for §9 and `web` for §8.

The attempted name is normalized as in §1.4 before it is matched, so `API.example.test` and `api.example.test.` meet the requirement for `api.example.test`. When a requirement in force covers the attempt's port, a name that does not normalize is `malformed`. A binding other than the three above ranks below `web`, so it fails `minBinding`.

## 18. Resource limits

A verifier processes input from parties it has not yet authenticated. Every amount of work an unauthenticated peer can cause MUST be bounded, and the cheap checks MUST come first.

| Limit | Value | Where | Failure |
|---|---|---|---|
| Frame or HTTP response body | at most 262,144 bytes | §3, §9.2 | `protocol-error` |
| Message proof | at most 262,144 bytes | §15.3 | `malformed` |
| JSON nesting depth | at most 32 levels | §1.1 | `malformed` |
| Signature entries per envelope | at most the number of keys that could sign it, and at most 64 | §1.3 | `malformed` |
| Signatures attempted | at most one per key ID in the role; none for key IDs outside it | §1.3 | not counted |
| Stapled `trust` | at most 8 roots, 3 epochs and 64 agent revocation lists | §3, §6.6 | `malformed` |
| Stapled `x509Rotation` | at most 8 documents; at most 4 pending successors and 64 cancelled hashes held | §7.7 | `malformed` (stapled: ignored) |
| Anchor offer file | at most 262,144 bytes and 32 successors | §7.8 | `malformed` |
| Replay cache | a fixed number of entries (reference: 100,000), and a quota per sender name (reference: 10,000) | §15.3 | `replay-cache-full` |
| Handshake and wait for the frame | bounded; default at most 10 s | §3 | `timeout` |

- **Cheap checks first.** Size, count, type, encoding (§1, §1.4), name, audience and time-window checks MUST be done before any signature is verified, and the §1.3 signature-count rule before any signature in an envelope is checked. Stapled trust identical to what the client already holds need not be verified again.
- **Refuse, never evict.** A replay cache MUST NOT evict an entry that is still live to make room: forgetting it would let that message be replayed. When the cache or a sender's quota is full, the message is refused with `replay-cache-full` (class `transport`), which the sender may retry later. Entries are freed only when they expire. The quota keeps one sender name from filling the cache for all.
- **Signing on servers.** Every §3 attestation and §9 response costs the server a signature. Servers SHOULD limit attestations per source address (for example with a token bucket); a §9 server over the limit answers `429` without signing.
- **Timeouts.** Clients MUST bound the handshake and the wait for the frame, by default at most 10 s. Servers SHOULD bound the handshake (reference: 10 s) and the wait for a §14 client proof.

## 19. Root discovery for general clients

This section is for clients that meet many operators they have never been configured for, such as browsers. Clients that ship their anchors (agents, apps, partners: §16) do not need it.

### 19.1 Default: an unknown name is Web PKI only

A client MUST NOT obtain a root for a name from the server, a discovery hint (§8.3), or an unauthenticated or merely DNSSEC-validated record, except as user-confirmed trust on first use (for a rotating X.509 anchor: §7.8), which it MUST present as such. A client that holds no root for a name MUST verify the connection exactly as if DCA did not exist and MUST NOT show any DCA indicator. Adopting DCA therefore never makes an unregistered site fail.

### 19.2 Name logs (proposed extension)

A **name log** is a public, append-only, verifiable map from a name to an entry:

| Field | Notes |
|---|---|
| `name` | A-label, as §1.4 |
| `rootSha256` | SHA-256 of the root's initial-version canonical body (DCA mode) or of the root certificate DER (X.509 mode): the `anchorId` of §12.3 |
| `recoverySha256` | Optional second anchor that may approve a rotation (§20.3) |
| `policy` | `monitor` or `enforce`; applies §17 to the name |
| `registeredAt`, `effectiveAt`, `expires` | `expires` ≤ `registeredAt` + 13 months, renewed by a signature of the root |
| `prev` | Hash of the entry this one replaces |

Clients ship the public keys of several independently operated logs and of their witnesses. A checkpoint (the log's signed tree head) is valid only with cosignatures from at least *k* of the client's configured witnesses (k a majority). Clients receive the effective entries as a daily compressed snapshot verified against a cosigned checkpoint, and MAY query other names through an oblivious relay (RFC 9458) for an inclusion or non-inclusion proof.

A client MAY accept a root for name N from a log only with an inclusion proof to a checkpoint cosigned by ≥ k witnesses and no older than `maxCheckpointAge` (default 7 days), `effectiveAt ≤ t − s`, and `expires > t + s`.

### 19.3 Admission: the test a registrant passes

The log is not an authority: it issues nothing and vouches for nothing, it records and delays. A first registration for N requires:

1. control of N, corroborated from at least three network perspectives;
2. a registration request signed by the root (possession of the root key);
3. **continuous** observation, from those perspectives, of valid DCA proofs under that root on N's endpoints (§3, §8 or §9) for a delay **D ≥ 30 days**, during which the entry is publicly listed as pending.

`effectiveAt` MUST NOT be earlier than `registeredAt + D`. A short hijack of DNS or routing therefore cannot register a root: the attacker must serve proofs, publicly, for the whole delay, while the name's owner (or any monitor) can see the pending entry. A first registration is the only point at which domain control counts; after it, changes need the root (§20).

Residual risk, stated plainly: an attacker who controls a never-registered name for longer than D can register it, visibly. Registering early closes this.

## 20. Key compromise and root rotation

### 20.1 Planned rotation

A root rotates as in §2.1: root N+1 MUST satisfy its own `roles.root` threshold and root N's `roles.root` (or `roles.recovery`) threshold, and clients apply roots strictly in order, never skipping. Servers SHOULD staple the chain of roots since the version their clients most likely hold. Clients MUST persist the highest root version accepted; a lower version is `rollback` even after a restart. Algorithm migration uses a hybrid role (one key of each algorithm, threshold covering both) for at least one root version before the old algorithm is removed, so at no version does a signature by the old algorithm alone satisfy a role.

In a name log, a rotation signed under §2.1 is published with `effectiveAt ≥ registeredAt + 72 h`, so the owner's monitor sees it before clients act on it.

### 20.2 Compromise below the threshold

If fewer than `threshold` root keys are stolen, the remaining custodians MUST publish root N+1 without them as soon as possible. The thief cannot block or forge the rotation, because a sub-threshold set satisfies no role.

### 20.3 Compromise at or above the threshold, or loss

- The **recovery role** (disjoint keys, held by different people or a different organization, never used routinely) approves root N+1 on its own (§2.1).
- In X.509 mode with a recovery key (§7.7): if the root key is stolen, its holder publishes a `dsign/x509-root-revocation` at once, then a `lost-root` successor signed by the recovery key and a new root (60-day hold-down); if the root key is lost, only the successor. If the recovery key is stolen, a successor signed by the root, the old recovery key and the new root replaces it, naming a new recovery key; vetoes cancel any `lost-root` successor the thief publishes meanwhile.
- In X.509 mode without a recovery key, or for clients offline longer than the hold-down and overlap, the new root ships inside a signed software release; the release-signing keys MUST be held by different people than the root keys.
- In a name log, if both root and recovery are lost or stolen: an **unsigned rebind** waits a public delay D ≥ 30 days; any objection signed by the current root during that time cancels it; the current entry stays in force while it is pending. If nobody renews or rebinds, the entry expires and the name falls back to Web PKI only (§19.1). No loss of keys can lock a site out permanently.

### 20.4 Below the root

| Stolen | Contain | Then |
|---|---|---|
| Node key | Revoke the credential and key (`revokedCredentials`, `revokedKeys`) | Re-key the node; review what the key could reach |
| Server TLS key | Rotate the certificate | §3 is unaffected; §9 is affected (it trusts the TLS key holder) until rotation |
| Node authority key | `revokedKeys`; omit the authority from the next epoch | Audit every credential it issued |
| Epoch or revocation role key | Rotate the role in root N+1 | Re-sign the current epoch or list |
| Site key (§8) | Revoke; re-issue the site certificate | Re-sign the manifest |

### 20.5 Planned rotation of an X.509 root

An X.509 root SHOULD be valid for at most three years and SHOULD be replaced every two, by the procedure of §7.7:

| When | Step |
|---|---|
| T − 12 months | Generate the new root (and, if it is being replaced, a new recovery key). The root, recovery and new-root custodians, at least two people, sign a `planned` successor. |
| T − 12 months | Publish it: in proofs (`x509Rotation`), at `/.well-known/dca/root-rotation.json`, in a name log if the name has one, and with the new root in the next signed release. |
| From then on | Monitor every channel for a successor, veto or revocation the operator did not issue. |
| T (≥ publication + 30 days + the longest time a client may be offline; reference 180 days) | Re-issue node, site and revocation certificates under the new root. |
| T | Add the successor to `/.well-known/dca/anchor.json` (§7.8), if the site serves one, and publish the new anchor fingerprint. |
| T + 180 days (`overlapDays`) | The previous root is no longer accepted; destroy its key. |

A client offline across the whole overlap re-provisions from a signed release, as before.

## 21. Incremental deployment and compatibility

DCA only ever adds a check. The following invariants keep it from breaking existing HTTPS:

1. **Clients without DCA see nothing new.** The §9 endpoint is ordinary HTTPS under `/.well-known/`, the §8 manifest is an ordinary file, and the §3 frame is sent only on connections that negotiated the DCA ALPN identifier or on a separate port.
2. **Servers without DCA are unaffected.** A client expects a proof only for a name covered by an anchor it holds (§16) or a requirement it holds (§17); every other name is Web PKI only (§19.1).
3. **Middleboxes see ordinary TLS.** Proofs travel inside the encrypted connection or as ordinary HTTPS content, never as a new handshake extension. A future TLS-extension carriage MUST follow RFC 8446's rule that unknown extensions are ignored and SHOULD be exercised with GREASE values (RFC 8701).
4. **Turning it on is staged and reversible per name:** off → report-only → monitor → enforce. Every requirement and name-log entry expires, so a mistaken setting times out instead of locking clients out.

## 22. Credential renewal

Renewal is where operational pressure tempts shortcuts. Requirements:

1. A node generates a **new key on the node** for each renewal; only the credential request leaves the machine.
2. Nodes renew at two thirds of a credential's lifetime and hold the old and new credentials during the overlap, so no renewal is ever urgent.
3. An authority MUST NOT accept DNS records, HTTP challenges on the named host, or mail to domain contacts as evidence. It authenticates a renewal by the node's current, unrevoked credential plus a proof of possession of the new key, and MUST NOT grant a renewal more names, addresses or lifetime than the current credential holds. Any widening needs fresh out-of-band approval.
4. No grace period after expiry: an expired credential is `credential-expired`. Monitor-mode clients SHOULD report an expiry within 7 days after `notAfter` as operational rather than as impersonation.
5. Nodes and clients SHOULD warn 30, 14, 7 and 1 days before `notAfter`.
6. For high-volume issuance, the offline root delegates to an online, constrained, short-lived node authority (§2.2 epochs, or a constrained intermediate in X.509 mode), so routine renewal never needs the offline keys.
