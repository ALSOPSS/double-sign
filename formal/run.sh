#!/usr/bin/env bash
# Proves every model and variant; writes one summary per run to formal/results/.
# Usage: ./run.sh [model.spthy[:FLAG[,FLAG]][@lemma] ...]   (no arguments: everything; @lemma proves only that one,
# @each proves every lemma in its own process, for models whose full run needs too much memory)
# Runs are sequential, each under a hard memory limit (MEM, default 2500M, no swap) through a systemd user
# scope: a Tamarin search that diverges can otherwise exhaust the machine's memory.
set -u
cd "$(dirname "$0")"
export LC_ALL=C.UTF-8
mkdir -p results
TIMEOUT=${TIMEOUT:-1800}
MEM=${MEM:-2500M}

runs=("$@")
if [ ${#runs[@]} -eq 0 ]; then
  runs=(
    tls_binding.spthy
    tls_binding.spthy:WEAKTLS
    tls_binding.spthy:NO_EKM
    tls_binding.spthy:NO_CERTHASH
    tls_binding.spthy:NO_SNI
    tls_binding.spthy:NO_SERIAL
    tls_binding.spthy:WEAKTLS,NO_CERTHASH
    tls_binding.spthy:WEAKTLS,NO_SNI
    tls_binding.spthy:HTTP_ENDPOINT
    tls_binding.spthy:HTTP_ENDPOINT,NO_TYPESEP
    tls_ea_binding.spthy
    tls_ea_binding.spthy:WEAKTLS
    tls_ea_binding.spthy:NO_FINISHED
    tls_ea_binding.spthy:NO_HC
    http_binding.spthy
    http_binding.spthy:NO_NONCE
    http_binding.spthy:NO_CERTHASH
    http_binding.spthy:NO_SNI
    agent_delegation.spthy
    agent_delegation.spthy:NO_ROLE
    agent_delegation.spthy:NO_EKM
    agent_delegation.spthy:NO_CERTHASH
    agent_delegation.spthy:NO_SCOPE_CHECK
    peer_binding.spthy
    peer_binding.spthy:NO_SEP
    peer_binding.spthy:NO_PEERNAME
    peer_binding.spthy:WEAKTLS
    peer_binding.spthy:WEAKTLS,NO_PEERNAME
    message_binding.spthy
    message_binding.spthy:UNSHARED_CACHE
    message_binding.spthy:NO_CACHE
    message_binding.spthy:NO_AUDIENCE
    message_binding.spthy:NO_CONTENT
    scoped_anchors.spthy
    scoped_anchors.spthy:TRY_ALL
    x509_rotation.spthy@each
    x509_rotation.spthy:CHAIN
    x509_rotation.spthy:NO_RECOVERY_SIG@attack_root_thief_rotates
    x509_rotation.spthy:NO_VETO_RULE@root_thief_veto_ignored_on_planned
    x509_rotation.spthy:NO_REVOKE_FINAL@attack_revoked_root_cancels_recovery
    x509_rotation.spthy:NO_CANCEL_PERM@attack_vetoed_successor_revived
    x509_rotation.spthy:CHAIN,NO_GENERATION@no_skip
    x509_rotation.spthy:NO_PREV@planned_needs_root_and_recovery
    x509_rotation.spthy:NO_PREV@lost_root_needs_recovery
    x509_rotation.spthy:NO_SCOPE@attack_scope_grows
    x509_anchor_offer.spthy@each
    x509_anchor_offer.spthy:NO_ROOT_SIG@attack_recovery_swapped
    x509_anchor_offer.spthy:NO_CHAIN@attack_anchor_id_claimed
  )
fi

expanded=()
for r in "${runs[@]}"; do
  if [[ $r != *@each ]]; then expanded+=("$r"); continue; fi
  r=${r%@each}; flags=""
  [[ $r == *:* ]] && for f in $(tr , ' ' <<< "${r#*:}"); do flags+=" -D=$f"; done
  # shellcheck disable=SC2086
  for l in $(tamarin-prover --parse-only $flags "${r%%:*}" 2>/dev/null | grep -oP '^lemma \K\w+'); do expanded+=("$r@$l"); done
done

for r in "${expanded[@]}"; do
  lemma=""; suffix=""
  if [[ $r == *@* ]]; then lemma="=${r##*@}"; suffix="@${r##*@}"; r=${r%@*}; fi
  model=${r%%:*}
  flags=""; tag=${model%.spthy}
  if [ "$r" != "$model" ]; then
    IFS=, read -ra fl <<< "${r#*:}"
    for f in "${fl[@]}"; do flags+=" -D=$f"; tag+="+$f"; done
  fi
  tag+=$suffix
  start=$(date +%s.%N)
  # shellcheck disable=SC2086
  systemd-run --user --scope --quiet -p MemoryMax="$MEM" -p MemorySwapMax=0 \
    timeout "$TIMEOUT" tamarin-prover --derivcheck-timeout=600 --prove$lemma $flags "$model" > "results/$tag.log" 2>&1
  rc=$?
  t=$(echo "$(date +%s.%N) - $start" | bc)
  { echo "# $tag  (exit $rc, wall ${t}s)"; sed -n '/summary of summaries/,$p' "results/$tag.log" | grep -E 'processing time|WARNING|verified|falsified|incomplete' | { if [ -n "$lemma" ]; then grep -E "processing time|WARNING|^ *${lemma#=} "; else cat; fi; }; } > "results/$tag.summary"
  cat "results/$tag.summary"
done
