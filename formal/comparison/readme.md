# Baseline vs. Double Sign: comparative Tamarin analysis

The same real-world flows, modelled once with standard protocols only (baseline) and once with
Double Sign added, under the same attacker. Each model is one `.spthy` file; a `-D` flag turns the
Double Sign part on, everything else is identical. Each attacker capability is a separate rule
behind its own flag, so every table cell is one Tamarin run.

| File | Flow | Variants (flags) |
|---|---|---|
| `tls_client.spthy` | 1. Agent → gateway (a monitoring service) and 2. browser/API client → HTTPS server | baseline; `FRAME` = §3 frame anchored by §7 X.509 (flow 1 +DCA, flow 2 + §3); `HTTP9` = §9 nonce endpoint anchored by §7 (flow 2 + §9) |
| `mtls.spthy` | 3. Service ↔ service mutual TLS | baseline (client certs from a private CA; `CLIENT_WEBPKI`: from the Web PKI); `PEER` = §14 peer binding |
| `webhook.spthy` | 4. Webhook sender → receiver | baseline HMAC-SHA256 over (id, timestamp, body); `IDCACHE` = baseline + id dedup; `DCA` = HMAC + §15 message binding; `DCA,CACHE_BY_NAME` = candidate fix (below); `ONE_CRED` = one credential per sender name |
| `rotation.spthy` | 5. Root rotation | baseline = one root key; `DCA` = §2.1 threshold rotation, 2-of-3 old keys and 2-of-3 of the new root's own keys |
| `run.sh` | | proves every flow × variant × capability (57 runs), writes `results/<run>.summary`; full `.log` files are git-ignored |

Flows 1 and 2 share one model: at the protocol level they differ only in the client software (an
agent that pins the DCA root in its signed release, a browser or API client that pins it in its
configuration). Both send a bearer credential (agent token, session cookie, API key) once they
accept the server.

```sh
cd formal/comparison
./run.sh                                        # everything, about 7 min on 2 threads
./run.sh tls_client.spthy:HTTP9,CAP_B           # one cell
LC_ALL=C.UTF-8 tamarin-prover --derivcheck-timeout=600 --prove -D=HTTP9 -D=CAP_B tls_client.spthy +RTS -N2 -RTS
```

Tamarin 1.12.0, Maude 3.4, default heuristic, no oracles, no source lemmas, no hand-guided steps.

## Attacker

Always: **E**, Dolev-Yao network (read, drop, reorder, inject, reroute; terminate a client's TLS
whenever it holds a key the client will accept). Switchable capabilities:

| Flag | Capability | Rule |
|---|---|---|
| `CAP_A` | **A.** DNS/registrar takeover or BGP hijack: a Web PKI CA issues the attacker a valid certificate for any name, with a key the attacker chose (logged in CT) | `CapA_Misissue` |
| `CAP_B` | **B.** The genuine server's TLS private key leaks | `CapB_TLSKeyLeak` / `CapB_ServerKeyLeak` |
| `CAP_C` | **C.** Flow 3: a client's mTLS key leaks. Flow 4: an endpoint's shared HMAC secret leaks | `CapC_ClientKeyLeak` / `CapC_SecretLeak` |
| `CAP_D` | **D.** A DCA node key leaks (the expected limit) | `CapD_NodeKeyLeak` |
| `STEAL1`, `STEAL2` | Flow 5: one, or two, of the old root's keys are stolen | `Steal_Key1`, `Steal_Key2` |

The DCA root (§7.1, offline) is never compromised in flows 1–4; flow 5 is about root keys.

## Results

✓ = verified (Tamarin completed the proof, unbounded sessions); ✗ = falsified (Tamarin produced an
attack trace); – = capability does not apply to this variant (nothing for it to act on; the run
was still made and gives the same result as **E**). Cell = **baseline → +DCA**. For flow 2 the
cell is **baseline → §9 / §3**. Every cell below comes from `results/*.summary`; none is
inferred. Every run's `executable` lemma (an honest run completes) is verified, so no ✓ is vacuous.

### Flows 1–2: client → server over TLS 1.3 + Web PKI (`tls_client.spthy`)

| Flow | Property | E only | A (misissued cert) | B (TLS key leak) | D (node key leak) | A+B | A+B+D |
|---|---|---|---|---|---|---|---|
| 1 agent → gateway | server aliveness | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| | server injective agreement (no replay) | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| | no relay into another session | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| | bearer token secrecy | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| 2 browser/API → HTTPS | server aliveness | ✓ → ✓ / ✓ | ✗ → ✓ / ✓ | ✗ → ✓ / ✓ | – → ✓ / ✓ | ✗ → ✓ / ✓ | ✗ → ✗ / ✗ |
| | server injective agreement (no replay) | ✓ → ✓ / ✓ | ✗ → ✓ / ✓ | ✗ → **✗** / ✓ | – → ✓ / ✓ | ✗ → ✗ / ✓ | ✗ → ✗ / ✗ |
| | no relay into another session | ✓ → ✓ / ✓ | ✗ → ✓ / ✓ | ✗ → **✗** / ✓ | – → ✓ / ✓ | ✗ → ✗ / ✓ | ✗ → ✗ / ✗ |
| | cookie / API key secrecy | ✓ → ✓ / ✓ | ✗ → ✓ / ✓ | ✗ → **✗** / ✓ | – → ✓ / ✓ | ✗ → ✗ / ✓ | ✗ → ✗ / ✗ |

C does not apply (the client holds no key in these flows). `ct_logs_terminating_cert` is verified
in all 18 runs: every certificate used to terminate a client's session was in the CT log first.

### Flow 3: service ↔ service mTLS (`mtls.spthy`)

| Property | E only | A, private client CA | A, Web PKI client certs | B (server key) | C (client key) | D (node key) | A+B+C | A+B+C+D |
|---|---|---|---|---|---|---|---|---|
| server aliveness | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | ✗ → ✓ | ✓ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| server injective agreement (no replay) | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | ✗ → ✓ | ✓ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| server: no relay | ✓ → ✓ | ✗ → ✓ | ✗ → ✓ | ✗ → ✓ | ✓ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| client aliveness | ✓ → ✓ | ✓ → ✓ | ✗ → ✓ | ✓ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| client injective agreement (no replay) | ✓ → ✓ | ✓ → ✓ | ✗ → ✓ | ✓ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |
| client: no relay | ✓ → ✓ | ✓ → ✓ | ✗ → ✓ | ✓ → ✓ | ✗ → ✓ | – → ✓ | ✗ → ✓ | ✗ → ✗ |

### Flow 4: webhook (`webhook.spthy`)

Cell = **HMAC baseline → HMAC + §15**; in brackets, the baseline with an id cache (`IDCACHE`).
A and B on the receiver's HTTPS endpoint are subsumed by E: the model already hands the attacker
every delivery and lets it send any request.

| Property | E only | C (shared secret leak) | D (sender node key leak) | C+D |
|---|---|---|---|---|
| sender aliveness | ✓ → ✓ [✓] | ✗ → ✓ [✗] | – → ✓ [–] | ✗ → ✗ [✗] |
| message authenticity (sender, audience, body, id) | ✓ → ✓ [✓] | ✗ → ✓ [✗] | – → ✓ [–] | ✗ → ✗ [✗] |
| audience binding | ✓ → ✓ [✓] | ✗ → ✓ [✗] | – → ✓ [–] | ✗ → ✗ [✗] |
| no replay (one acceptance per message per receiver) | ✗ → ✓ [✓] | ✗ → ✓ [✓] | – → **✗** [–] | ✗ → ✗ [✓] |

With the candidate fix `CACHE_BY_NAME` (§15 cache keyed by sender name instead of credential
serial) every DCA cell is the same except: D, no replay ✓; C+D, no replay ✓.

### Flow 5: root rotation (`rotation.spthy`)

| Property | no key stolen | one old root key stolen | two old root keys stolen |
|---|---|---|---|
| only the genuine operator's new root is accepted | ✓ → ✓ | ✗ → ✓ | ✗ → ✗ |

Baseline = a single root key (as a single CA or code-signing key); DCA = old root lists three keys,
threshold two, and the new root must also meet its own threshold.

### What the table shows

1. **Web PKI misissuance (A) breaks every baseline authentication property** in flows 1–3, with
   CT logging the certificate (verified) but not stopping its use. Each DCA binding holds under A:
   the attacker's certificate is not the one the node signs (§9) or the session is not the one the
   node signs (§3, §14).
2. **§3 and §14 hold under every combination of non-DCA capabilities** (A+B, A+B+C), i.e. with the
   whole Web PKI and every TLS key compromised at once. They fail only once a DCA node key is
   also leaked.
3. **§9 rests on the TLS private key** (B): Tamarin's trace is the relay of
   `../http_binding.spthy` (attacker terminates with the stolen key, forwards the client's nonce to
   the genuine node, presents the node's fresh answer). Aliveness still holds, since the genuine
   node did answer; agreement, no relay and the cookie's secrecy do not. This matches the known
   finding and §9.3.
4. **A DCA node key alone (D) breaks nothing in flows 1–3**: the attacker also needs a TLS
   certificate the client accepts (A or B) and, for mTLS clients, a client key (C or A with Web
   PKI client certs). DCA added to TLS is an AND of two independent trust roots, not a
   replacement. Only A+B+D (flows 1–2) and A+B+C+D (flow 3) break the DCA variants.
5. **Webhook baseline**: the HMAC gives authenticity and audience binding until the shared secret
   leaks (C), then nothing holds; replay holds only with an id cache. HMAC + §15 holds under C.
6. **Flow 5**: one stolen root key is enough to rotate a single-key root; it is not enough under
   the 2-of-3 rotation rule; a full threshold (two keys) is.

### Surprises

- **§15 replay with a second credential (D, flow 4).** With HMAC + §15 and only a sender node key
  leaked (HMAC secret intact), Tamarin finds a replay: the sender name holds two credentials (two
  sender nodes, or old and new key during rotation); the attacker takes a genuine delivery (body,
  messageId, valid HMAC) signed under credential 1 and re-signs the same (audience, body hash,
  messageId) with the stolen key of credential 2. The §15.3 cache is keyed by
  (`credentialSerial`, `messageId`), so the second copy is a new cache key and is accepted once
  more. With one credential per sender name (`DCA,ONE_CRED,CAP_D`) no replay is verified, which
  confirms the cause. Without the HMAC layer a stolen node key can forge anything, so this only shows when §15
  is layered over another authenticator (which is how it would be deployed next to an existing
  webhook). Keying the cache by (verified sender name, `messageId`) closes it (`CACHE_BY_NAME`:
  no replay verified under D and under C+D) and still keeps one sender from blocking another's
  IDs, which is §15.3's reason for keying by credential; with scoped anchors (§16) the key should
  also include the anchor. The baseline `IDCACHE`, keyed by id alone, does not have this gap.
  Applied: §15.3 now keys the cache by (anchorId, verified sender name, decoded message ID).
- **Baseline mTLS with Web PKI client certificates is broken on both sides by A** (column 3), not
  only on the server side; a private client CA keeps client authentication under A. Under
  `PEER` the source of client certificates does not matter.
- **D alone is not the limit** that was expected for flows 1–3 (see point 4); the limit is D
  together with a TLS-layer capability.

## Abstractions

| Abstraction | Detail | Effect on the comparison |
|---|---|---|
| TLS 1.3 | Each handshake yields a fresh secret `ms` known exactly to its two endpoints; exporter for label L = `h(<L, ms>)`; the client sees the leaf certificate of whoever completed the handshake; presenting a certificate (server or client) needs its private key (CertificateVerify over the transcript). Application data is `senc(data, ms)`. As `../tls_binding.spthy`. | Same in both variants. Full (EC)DHE handshakes only; no resumption, 0-RTT, TLS 1.2. |
| Web PKI | A certificate is a fact `!WebCert(N, pk)`. Absent A, the only certificates for N are the genuine server's. A adds one for any N with an attacker key. | Baseline gets perfect domain validation when A is off. |
| Client CA (flow 3) | `!Cert('privateca', M, pk)` issued only to M's owner; with `CLIENT_WEBPKI` the same as server certificates, so A also misissues them. | |
| DCA anchoring | §7 X.509 mode: one offline root signs `<'x509-node', serial, node, nodeKey, name>`. Thresholds abstracted to one signature (except flow 5). The full §2 chain (root → epoch → authority) is analysed in `../tls_binding.spthy`; here it would add honest signatures only. | |
| DCA proofs | §3 `<'dsign/attestation', serial, SNI, h(cert), exporter>`; §9 `<'dsign/http-attestation', serial, Host, h(configured cert), nonce>`; §14 server frame as §3 plus `<'dsign/peer-attestation', serial, own name, peerName, h(client cert), peer exporter>`; §15 `<'dsign/message-attestation', serial, sender, audience, h(body), messageId>`. | Same fields and checks as the spec, minus timestamps. |
| Names | Equality; one name per certificate; no wildcards, ports, addresses. | |
| Time | None. Timestamps, `maxAge`, validity windows and the webhook timestamp tolerance are absent. | The baseline webhook's timestamp check has no symbolic effect, so its replay trace stands for "replay within the tolerance window" (Stripe's default is 5 min; GitHub signs only the body and has no window at all). |
| Webhook | Per-endpoint secret `k`, `hmac/2` a free function (attacker computes it given `k`). HMAC over `<messageId, body>`. Fresh body and id per event; deliveries are public. All processes of a receiver share one cache. | +DCA keeps the HMAC check. |
| Rotation | Root v1 lists three keys; rotation to v2 only (no versions beyond 2, no recovery role, no expiry). DCA client: two distinct v1 keys (three rules, one per pair) and the first two keys listed in v2. | |
| Deployment | Any number of servers per name, clients, roots, sessions; honest issuance (DCA credentials only to the name's genuine server). | |

## Baseline protections, and why this is fair

- **CT** is an action `CTLog(N, pk)` on every issuance, including misissuance. Lemma
  `ct_logs_terminating_cert` proves every certificate used against a client was logged before
  use. CT is detection: the owner *could* notice after issuance; nothing in TLS makes a client
  refuse a logged certificate. Modelling it as prevention would assume the owner revokes before the
  attacker uses the certificate and that clients check revocation, neither of which holds for an
  attack that lasts minutes. Under B the logged certificate is the owner's own, so CT shows nothing.
- **MPIC and CAA** are part of domain validation, which is perfect when A is off (only the genuine
  owner gets certificates). A stands for the cases they do not stop: with control of the registrar
  or DNS account, every vantage point sees the attacker's DNS and the attacker edits CAA; a global
  BGP hijack (as opposed to a local one) is seen from all vantage points too. When MPIC or CAA do
  stop an attack, A is simply off, which is column E.
- **HSTS** removes the plaintext path: the model has no HTTP fallback or stripping at all
  (HSTS preloaded and always honoured). This favours the baseline.
- **Not in the baseline:** certificate/key pinning (HPKP is deprecated; app-level pinning of the TLS
  key would resist A but not B, and breaks on key rotation) and DANE. The §3/§7 variant can be read
  as pinning an offline root instead of a TLS key.
- **Fairness:** both variants share every rule except the DCA messages and checks, so the attacker,
  the TLS abstraction and the honest population are literally the same; +DCA never removes a
  baseline check (the Web PKI check, the mTLS client certificate and the webhook HMAC all stay).
  Baseline protections are modelled at their best (perfect validation, perfect logging, no
  downgrade), so every ✗ in a baseline column is an attack that remains against an ideal
  deployment.

## Proof time

57 runs, 424 s of Tamarin processing time in total (429 s wall), one prover at a time,
`+RTS -N2`, on a shared 4-vCPU VPS. Slowest run: `tls_client+HTTP9+CAP_A+CAP_B+CAP_D`, 37 s. Per-run
times are in `results/*.summary`.

## Limitations

- Symbolic model: perfect cryptography (EUF-CMA signatures, HMAC as a keyed free function, hash as
  random oracle); no computational bounds or side channels.
- No time: freshness windows, certificate lifetimes, revocation latency and the webhook timestamp
  tolerance are not analysed. Replay "inside the window" and replay "forever" look the same.
- The TLS abstraction assumes a transcript-bound exporter (full TLS 1.3 handshake); the
  `WEAKTLS` variants of `../tls_binding.spthy` and `../peer_binding.spthy` cover what changes
  without it. Resumption and 0-RTT are not modelled.
- Thresholds are one signature in flows 1–4; the DCA root is never compromised there. Flow 5 has
  no recovery role, no rollback or freeze, and only one rotation step.
- Confidentiality is checked only for the bearer credential in flows 1–2; webhook bodies are public
  in the model.
- One name per certificate and per credential; name constraints, wildcards, ports and address
  checks are not modelled. §8 (web binding) and §6 (agents) are not part of the comparison.
- The models check protocol designs, not the deployed service code or the TypeScript library.
