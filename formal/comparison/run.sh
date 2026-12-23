#!/usr/bin/env bash
# Proves every flow x variant x attacker capability; writes results/<run>.summary (full .log is git-ignored).
# Usage: ./run.sh [model.spthy[:FLAG[,FLAG]] ...]   (no arguments: everything)
# One prover at a time, two threads (shared box).
set -u
cd "$(dirname "$0")"
export LC_ALL=C.UTF-8
mkdir -p results
TIMEOUT=${TIMEOUT:-1800}

runs=("$@")
if [ ${#runs[@]} -eq 0 ]; then
  runs=()
  # Flows 1-2: TLS client -> server. Variants: baseline, FRAME (Sec. 3 + Sec. 7), HTTP9 (Sec. 9 + Sec. 7).
  for v in "" FRAME HTTP9; do
    for c in NONE CAP_A CAP_B CAP_D CAP_A,CAP_B CAP_A,CAP_B,CAP_D; do
      runs+=("tls_client.spthy:${v:+$v,}$c")
    done
  done
  # Flow 3: mutual TLS. Variants: baseline, PEER (Sec. 14); client certificates from a private CA
  # (default) or from the Web PKI (CLIENT_WEBPKI).
  for v in "" PEER; do
    for c in NONE CAP_A CAP_B CAP_C CAP_D CAP_A,CAP_B,CAP_C CAP_A,CAP_B,CAP_C,CAP_D; do
      runs+=("mtls.spthy:${v:+$v,}$c")
    done
    runs+=("mtls.spthy:${v:+$v,}CLIENT_WEBPKI,CAP_A")
  done
  # Flow 4: webhook. Variants: baseline HMAC, + id cache, + DCA Sec. 15.
  for v in "" IDCACHE DCA DCA,CACHE_BY_NAME; do
    for c in NONE CAP_C CAP_D CAP_C,CAP_D; do
      runs+=("webhook.spthy:${v:+$v,}$c")
    done
  done
  runs+=("webhook.spthy:DCA,ONE_CRED,CAP_D")
  # Flow 5: root rotation. Variants: single key, DCA threshold 2-of-3.
  for v in "" DCA; do
    for c in NONE STEAL1 STEAL2; do
      runs+=("rotation.spthy:${v:+$v,}$c")
    done
  done
fi

for r in "${runs[@]}"; do
  model=${r%%:*}
  flags=""; tag=${model%.spthy}
  if [ "$r" != "$model" ]; then
    IFS=, read -ra fl <<< "${r#*:}"
    for f in "${fl[@]}"; do
      tag+="+$f"
      [ "$f" = NONE ] || flags+=" -D=$f"
    done
  fi
  start=$(date +%s.%N)
  # shellcheck disable=SC2086
  timeout "$TIMEOUT" tamarin-prover --derivcheck-timeout=600 --prove $flags "$model" +RTS -N2 -RTS > "results/$tag.log" 2>&1
  rc=$?
  t=$(echo "$(date +%s.%N) - $start" | bc)
  { echo "# $tag  (exit $rc, wall ${t}s)"; sed -n '/summary of summaries/,$p' "results/$tag.log" | grep -E 'processing time|WARNING|verified|falsified|incomplete'; } > "results/$tag.summary"
  cat "results/$tag.summary"
done
