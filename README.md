# Double Sign (DCA): specification, conformance vectors and formal models

Double Sign is a second server credential checked on top of the normal TLS certificate. A valid certificate shows
that someone controlled a domain name when it was issued. Double Sign adds a node key certified under a root the
operator holds offline, and a proof bound to each TLS 1.3 session, so a client can tell the operator's real server
from one reached through a hijacked domain, DNS record or misissued certificate.

This repository is the public conformance kit for **version 0.6** of the protocol, for anyone who wants to read the
specification, write an implementation in another language, or rerun the proofs.

**Status: draft.** The protocol has not been independently audited and may still change. The reference
implementation is not published.

## What is here

| Path | What it is |
|---|---|
| `docs/protocol.md` | The specification: wire formats, every check a verifier makes and the exact failure code for each |
| `docs/conformance.md` | Conformance profiles, what each vector file covers and how to run it |
| `docs/threat-model.md` | What the protocol defends against, and what it does not |
| `schemas/` | JSON Schemas (2020-12) for every document |
| `vectors/` | 782 language-neutral test vectors mapped to profiles in `vectors/index.json`, plus regression cases found by differential fuzzing in `vectors/regressions/` |
| `formal/` | Tamarin models of five of the six bindings, root rotation and first-use anchors, with `run.sh` and the outcome of every run in `results.txt` |
| `formal/comparison/` | The same real-world flows modelled with and without Double Sign under one attacker |

## Check an implementation

1. Pick the profiles you implement (`docs/conformance.md`); `vectors/index.json` lists the vector files for each.
2. Run every case. Each case expects success or one exact failure code, so a test cannot pass by failing for the
   wrong reason.
3. Test against live endpoints, valid and deliberately broken: <https://alsopss.com/research/double-sign/check>

## Rerun the proofs

The models need Tamarin prover 1.12.0 and Maude 3.4. `formal/readme.md` states what each lemma claims, the
abstractions the models make and what they lose, and how to run them:

```sh
cd formal
./run.sh                 # every model and variant, about 45 minutes on 4 cores
./run.sh tls_binding.spthy
```

## Paper

A. McElroy, *A Second Key the Domain Cannot Give You: A Verified, Implementable, DNS-Independent Server Credential*,
preprint, 2026. <https://doi.org/10.5281/zenodo.25177466> ([PDF](https://alsopss.com/research/double-sign.pdf))

A shorter account for a general reader: <https://alsopss.com/research/double-sign>

## How this was made

The protocol's idea and design are the author's. As the paper discloses, the specification text, the vectors and
their generators and the Tamarin models were written with an AI coding agent (Claude) under the author's direction
and checked against two implementations, one of them written from the specification alone.

## Reporting a problem

- A vector you believe is wrong, or an ambiguity in the specification: open an issue here.
- A security problem in the protocol: email security@vigilhold.com rather than opening a public issue.

## License

Apache-2.0 (see `LICENSE`). The paper is CC BY 4.0.

Double Sign is developed by [Al's-Ops LLC](https://alsopss.com) and runs in its product
[Vigilhold](https://vigilhold.com).
