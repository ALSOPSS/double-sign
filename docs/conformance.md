# Conformance

An implementation of Double Sign, in any language, conforms to a **profile** (protocol §13) when it meets that profile's requirements and produces the expected outcome for every vector case in it. The outcome is either success or exactly the listed failure code. This is how a Go, Rust, Python or browser implementation shows it interoperates with this one, and states what it covers.

For example, a monitoring tool that checks HTTPS APIs could claim *DCA-Core, DCA-Anchor-X509, DCA-HTTP-Client*. A mesh agent could claim *DCA-Core, DCA-Anchor-Metadata, DCA-Agent*.

## What a profile needs

| Profile | Vectors to pass | Also |
|---|---|---|
| DCA-Core | `canonical-json`, `signatures`, `strict-encoding` (`json`, `base64url`, `hex`, `time`, `names`, `addresses`), `policy` (`signatureCases`) | Report failure codes from protocol §10.2. Accept the schemas' document shapes. |
| DCA-Anchor-Metadata | `dca-trust`: `rootCases`, `updateCases`, and the `nodeCases` for your bindings; `strict-encoding`: `epochCases`, `nodeCases`; `policy`: `nodeCases`, `signatureCases` | |
| DCA-Anchor-X509 | `x509-attestation`: the cases for your bindings; `x509-ea`; `x509-profile`: `nodeCases`, `configCases`, `revocationCases` | |
| DCA-X509-Rotation | `x509-rotation` (with DCA-Web-Verifier, also its `site` steps); `x509-anchor-offer` if you adopt anchors on first use (§7.8) | Persist rotation state; a restored state must reject everything the saved one rejected. |
| DCA-TLS-Client | Node cases whose facts carry `ekmB64`, in each anchor file you claim; with Anchor-X509, all of `x509-ea` (the §7.6 carriage); `strict-encoding` `nodeCases`; `policy` `nodeCases` and `requireCases` | |
| DCA-HTTP-Client | Node cases whose facts carry `nonceB64`, in each anchor file you claim; `policy` `requireCases` | |
| DCA-Web-Verifier | `site-manifest`; `x509-profile`: `siteCases`, `resources` | |
| DCA-Agent | `agents` | |
| DCA-Peer-Server | `peer-message` `peerCases`; `strict-encoding` `peerCases`; `policy` `peerCases` | |
| DCA-Message-Receiver | `peer-message` `messageCases`; `strict-encoding` `messageCases`; `policy` `messageCases` | |
| DCA-Scoped-Client | `peer-message` `scopeCases`; `policy` `peerCases`, `messageCases` | |
| Producer profiles (TLS-Server, HTTP-Server, Web-Publisher, Authority) | none: output is random | Output validates against `schemas/`, and a conforming verifier accepts it |

`vectors/index.json` records the same mapping in machine-readable form, so a test runner can select files by profile.

## The vector files

The vectors are plain JSON. Binary values are base64url without padding, and times are milliseconds since the epoch (`now`). Every file has a `description` that says what to call, and every case has an `expect`.

In `dca-trust.json`, `agents.json`, `strict-encoding.json` and `policy.json`, every signed document, bundle and frame is stored once in a top-level `documents` map. The fields `root`, `document`, `prior`, `trust` and `frame` hold names of entries there, not the documents themselves. Resolve them before use; a name that isn't in `documents` is a broken vector, not a verification failure.

| File | Covers | What to do for each case |
|---|---|---|
| `canonical-json.json` | §1.1, §1.2 | Check that `canonicalize(value)` equals `canonical` and that the signing input equals `signingInputHex`. Every `rejected` input must fail with `malformed`: parse it as received JSON (duplicate keys rejected, §1.1), then canonicalize it. |
| `signatures.json` | §1, §1.3 (Ed25519 and ML-DSA-65) | Verify `envelope` against the role `{ keyIds: [key.keyId], threshold: 1 }`, using `key`. |
| `dca-trust.json` | §2, §4, with §3 and §9 | `rootCases`: apply `document` as the next root to a store holding only `root`. `updateCases`: apply each `prior` (all succeed), then `document`. `nodeCases`: apply each `trust` document at the file `now` (all succeed), then verify `frame` with `facts` and `policy` at the case `now`. |
| `x509-attestation.json` | §7.3 with §3 (`ekmB64`) and §9 (`nonceB64`) | Verify `frame` against `rootPem`, using the connection `facts`, at the case's `now` (or the file's). |
| `x509-ea.json` | §7.6, with §3 and §7.3 | 58 cases. Decode `frameHex` as a §3 frame by its magic (`DSG1` or `DSEA`; anything else, or a length over 262,144, is `protocol-error`), then verify it against `roots.main` with the case `facts` and `policy` at the case `now` (or the file's). `hash`, `handshakeContextHex`, `finishedKeyHex` and `signatureSchemes` (ClientHello `signature_algorithms` code points) are the RFC 9261 inputs; facts without them have none. Positive cases cover Ed25519 and ML-DSA-65 node keys over SHA-256 and SHA-384 suites; every negative case differs from a positive one by one defect. Policy may set `carriage` (`'ea'` requires §7.6), `revocations`, `revokedSerials` and `timeFloor`. Reproducible: fixed seeds, deterministic ML-DSA signing. |
| `site-manifest.json` | §8.5 | Verify the manifest for `origin` at `now` (with `lastSequence` when given). Then check each `resources` body (UTF-8) against the verified manifest. |
| `agents.json` | §6.6 | Apply each `trust` document or bundle at the file `now` (all succeed), then verify the agent `frame` with `facts` and `policy` at the case `now`. |
| `peer-message.json` | §14, §15, §16.1 | `peerCases`, `messageCases` (one receiver per case, run `steps` in order; replay window 600 s unless the case gives `replayWindowSeconds`) and `scopeCases`, as its `description` says. The peer facts' `hostname` equals the proof's `serverName`; a verifier takes the name from the proof (protocol §14.3). |
| `strict-encoding.json` | §1, §1.1, §1.4 | 203 cases. `json`, `base64url`, `hex`, `time`, `names` and `addresses` each hold `cases` for one encoding rule; `epochCases`, `nodeCases`, `peerCases` and `messageCases` apply the rules to whole documents and frames. Every negative case differs from the case named in its `variantOf` by exactly one defect. |
| `x509-profile.json` | §7.1, §7.3–§7.5, §8.2, §8.5 | 109 cases: node certificates under the profile, verifier configuration, signed revocation lists, site manifests and raw-path resources. All keys are Ed25519 from fixed seeds. |
| `x509-rotation.json` | §7.7, §7.3, §7.5, §8.5, §12.2 | 68 cases, each with a plain-words `description`. Load `anchor` (a `dsign/x509-anchor`), `anchorPem` (a bare root: rotation documents give `unknown-authority`) or `state` (saved state, re-verified) with the case `policy`; `anchorExpect` is the failure code of loading it. Then run `steps` in order on one state: `apply` (expect `pending`, `accepted`, `ok` or a failure code; then `generation` and the number of `pending` successors if given), `verify` (a §9 frame with the file `facts`, with the step's `facts` merged over them, optionally stapling `x509Rotation` and `x509Revocations`: expect `ok` with `issuer`, or a code), `site` (a §8 manifest), `revocations` (a `dsign/x509-revocations` list) and `restore` (save the state, load it again and continue). Times are `now` per step. Covers every rule and failure path of §7.7, including one case per row of its hijack table. Ed25519 keys from fixed seeds. |
| `x509-anchor-offer.json` | §7.8, §7.7 | 39 cases, each one `/.well-known/dca/anchor.json` body: `file` (serialize as JSON) or `text`, padded with spaces to `padTo` bytes if given. Derive the anchor at `now` under `policy`; `expect` is `ok` with the derived `anchor` and its `fingerprint`, or the failure code of the first failing step. Covers a swapped recovery key, a claimed `anchorId`, broken chains and the limits. The client rules (fetch, proof before the prompt, confirmation, no silent upgrade of a bare root) have no vectors. |
| `policy.json` | §1, §1.3, §2.3, §2.7, §3, §4, §14.4, §15.3, §16.1, §17 | 65 cases: revocation freshness and order, time floor, stapling limits, port matching and operational expiry (`nodeCases`), signature encodings (`signatureCases`), must-attest requirements, added at the file `now` and applied at the case `now` (`requireCases`), and allow policy, replay keying, replay window and check order over scoped anchors (`messageCases`, `peerCases`). |

**Default policy.** Every case is verified with the protocol defaults unless the case gives `policy`, which overrides only the options it names. The defaults are those of protocol §10.4: revocations `required` (DCA metadata) or `optional` (X.509, protocol §7.5), `maxRevocationAgeSeconds` 172800, `maxTrustAgeSeconds` 604800, clock skew 300, `maxAttestationAgeSeconds` 300, `requireAddressMatch` true, message replay window 600 (`replayWindowSeconds` on a message case). No runner needs a switch to pass a file: every file carries the policy its cases need, and the DCA files staple or load a current revocation list wherever a case is not about revocation freshness.

`policy` uses the option names from protocol §12. `revocations` is `optional` or `required`; `requireAddressMatch` and `requiredRoles` mean what they say. A fact that is absent (for example `port`) is one the verifier does not know.

A document whose name in `documents` ends in `-malformed` carries a deliberate defect and is exempt from the schema check below.

## Schemas

`schemas/*.schema.json` (JSON Schema 2020-12, IDs `urn:dsign:schema:v1:<name>`) describe every document and container in protocol §10.1. Load them all into one validator so cross-references resolve. Use them to check your own output before running the vectors, and to reject `malformed` input early. A document that passes its schema can still fail verification: signatures, thresholds, time windows and the cross-document rules live in the protocol, not the schemas. Unknown fields are allowed, because protocol §11.2 requires verifiers to ignore them.

## Failure codes

Implementations MUST report the same failure codes as the vectors (protocol §10.2). Each code also has a class (`rejected`, `stale`, `transport` or `invalid`). Callers use the class to decide whether to alert and refuse, refresh trust and retry, or retry as a network error. Getting the code right is what lets a monitor tell a hijack (`unknown-authority`, `attestation-mismatch`) from an outage (`timeout`, `protocol-error`).

## Regenerating

Run `npm run build && node scripts/make-vectors.mjs` to write a new set. The X.509 and site files need OpenSSL 3.5+ for ML-DSA-65. Add `--only dca-trust,agents` (comma-separated file names without `.json`) to regenerate only some files.

Keys and signatures change on every run, so commit vectors only when a format changes. `test/vectors.test.ts` checks this library against whatever is committed, and `test/schemas.test.ts` checks every committed document against the schemas.
