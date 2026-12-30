#!/usr/bin/env bash
# End-to-end check of a built kubectl-agentguard on the examples, offline.
# Usage: test/e2e.sh <path to the binary>, from the root of the repository.
# Prints one line per check and stops at the first failure. Leaves the SARIF
# output in bin/e2e/audit.sarif for `make sarif-check`.

set -euo pipefail

binary="${1:?usage: test/e2e.sh <path to the binary>}"
vulnerable=examples/vulnerable-agent.yaml
fixed=examples/fixed-agent.yaml
out=bin/e2e

# No cluster, whatever the environment offers.
export KUBECONFIG=/does/not/exist

rm -rf "$out"
mkdir -p "$out"

fail() {
  echo "FAIL  $*" >&2
  exit 1
}

# check <name> <exit code> <output file> <argument>... runs the binary.
check() {
  local name="$1" want="$2" file="$3" code=0
  shift 3
  "$binary" "$@" >"$out/$file" 2>"$out/$file.stderr" || code=$?
  if [[ "$code" != "$want" ]]; then
    cat "$out/$file" "$out/$file.stderr" >&2
    fail "$name: exit code $code, want $want"
  fi
  echo "ok    $name"
}

# same <name> <expected file> <output file> compares an output with the
# checked-in one.
same() {
  diff -u "$2" "$out/$3" >&2 || fail "$1"
  echo "ok    $1"
}

# has <name> <output file> <fixed string>
has() {
  grep -qF -- "$3" "$out/$2" || fail "$1: no '$3' in $out/$2"
  echo "ok    $1"
}

check "version exits 0" 0 version.txt version
has "version names the tool" version.txt "kubectl-agentguard "

audit=(audit -f "$vulnerable" --iam-dir examples/iam --all-subjects)
for format in table json yaml sarif; do
  file="audit.${format/table/txt}"
  check "audit -o $format of the vulnerable example exits 2" 2 "$file" "${audit[@]}" -o "$format"
  # SARIF carries the version of the binary, which the checked-in file has as "dev".
  [[ "$format" == sarif ]] || same "audit -o $format prints the expected output" "examples/expected/$file" "$file"
done
for rule in AG001 AG002 AG003 AG004 AG005 AG006 AG007 AG008 AG009 AG010 AG011 AG012 AG013 AG014 AG015; do
  has "SARIF reports $rule" audit.sarif "\"ruleId\": \"$rule\""
done

check "explain exits 0" 0 explain.txt explain agents/ai-agent -f "$vulnerable"
same "explain prints the expected output" examples/expected/explain.txt explain.txt
check "suggest exits 0" 0 suggest.yaml suggest agents/ai-agent -f "$vulnerable"
same "suggest prints the expected output" examples/expected/suggest.yaml suggest.yaml
check "paths exits 0" 0 paths.txt paths agents/ai-agent -f "$vulnerable" --iam-dir examples/iam
same "paths prints the expected output" examples/expected/paths.txt paths.txt
check "paths from AWS exits 0" 0 paths-eks.txt paths --to cluster-admin -f examples/eks/aws-auth.yaml -f "$vulnerable" --iam-dir examples/eks
same "paths from AWS prints the expected output" examples/expected/paths-eks.txt paths-eks.txt
check "a change that adds a path exits 2" 2 paths-with.txt paths --to cluster-admin -f "$vulnerable" --with examples/change.yaml
same "paths --with prints the expected output" examples/expected/paths-with.txt paths-with.txt
check "paths to the loss of data exits 0" 0 paths-data-loss.txt paths --to data-loss -f examples/data-loss.yaml
same "paths to the loss of data prints the expected output" examples/expected/paths-data-loss.txt paths-data-loss.txt
check "a change that adds no path exits 0" 0 paths-same.txt paths -f "$vulnerable" --with "$vulnerable" --iam-dir examples/iam
has "and removes none" paths-same.txt "removed: none"
has "and adds none for pods" paths-same.txt "added for pods: none"
check "who-can exits 0" 0 who-can.txt who-can delete pvc -n agents -f "$vulnerable"
same "who-can prints the expected output" examples/expected/who-can.txt who-can.txt
check "a baseline of the same findings exits 0" 0 baseline.txt "${audit[@]}" --baseline "$out/audit.json"
check "the example of an exception leaves the other findings" 2 exceptions.txt "${audit[@]}" --exceptions examples/exceptions.yaml
has "the accepted finding is named" exceptions.txt.stderr "accepted: AG006 ServiceAccount/agents/cleanup until 2099-12-31: "
has "only that one is left out" exceptions.txt "16 findings ("
check "the example of own rules exits 2" 2 rules.txt "${audit[@]}" --rules examples/rules.yaml
has "the own rule is reported" rules.txt "CONFIG-1"
has "it is one more finding" rules.txt "18 findings ("

check "the fixed example exits 0" 0 fixed.txt audit -f "$fixed" --all-subjects
check "--fail-on critical passes a HIGH finding" 0 high.txt audit -f "$vulnerable" --subject agents/cleanup --fail-on critical
check "a missing path exits 1" 1 missing.txt audit -f does/not/exist.yaml
check "an unknown flag exits 1" 1 flag.txt audit -f "$fixed" --no-such-flag
check "a bad --fail-on exits 1" 1 fail-on.txt audit -f "$fixed" --fail-on severe
check "a file without RBAC objects exits 1" 1 empty.txt audit -f .golangci.yml
check "without -f it wants a cluster and exits 1" 1 cluster.txt audit

# Without examples/iam the role annotation of one account cannot be checked.
check "a warning passes without --strict" 0 lax.txt audit -f "$vulnerable" --subject agents/ag007-irsa-agent
check "a warning fails with --strict" 1 strict.txt audit -f "$vulnerable" --subject agents/ag007-irsa-agent --strict

# role_name <Role|ClusterRole> <suggestion> prints the name of that role, or
# nothing when the suggestion has none.
role_name() {
  awk -v kind="kind: $1" '$0 == kind { found = 1 } found && /^  name: / { print $2; exit }' "$2"
}

# bindings <name> <suggestion> prints a ServiceAccount, a binding to the
# suggested Role in its namespace, and one to the suggested ClusterRole.
bindings() {
  local name="$1" role role_namespace cluster_role
  role="$(role_name Role "$2")"
  role_namespace="$(awk '$0 == "kind: Role" { found = 1 } found && /^  namespace: / { print $2; exit }' "$2")"
  cluster_role="$(role_name ClusterRole "$2")"
  cat <<YAML
---
apiVersion: v1
kind: ServiceAccount
metadata: {name: $name, namespace: agents}
YAML
  if [[ -n "$role" ]]; then
    cat <<YAML
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: new, namespace: $role_namespace}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $role}
subjects: [{kind: ServiceAccount, name: $name, namespace: agents}]
YAML
  fi
  if [[ -n "$cluster_role" ]]; then
    cat <<YAML
---
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRoleBinding
metadata: {name: new}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: ClusterRole, name: $cluster_role}
subjects: [{kind: ServiceAccount, name: $name, namespace: agents}]
YAML
  fi
}

# The promise of suggest: bound to the suggested roles and nothing else, a
# subject has no finding from AG001 to AG006 or AG011 to AG015.
suggested_is_clean() {
  local account="$1" name="${1#*/}"
  check "suggest for $account exits 0" 0 "suggest-$name.yaml" suggest "$account" -f "$vulnerable"
  # bindings binds one Role: a second one would stay unbound, and clean for no reason.
  [[ "$(grep -c '^kind: Role$' "$out/suggest-$name.yaml")" -le 1 ]] || fail "the suggestion for $account has more than one Role"
  {
    cat "$out/suggest-$name.yaml"
    bindings "$name" "$out/suggest-$name.yaml"
  } >"$out/rebound-$name.yaml"
  check "the roles suggested for $account audit clean" 0 "rebound-$name.json" \
    audit -f - --all-subjects -o json <"$out/rebound-$name.yaml"
  has "that audit saw $account" "rebound-$name.json" "\"name\": \"$name\""
  # A binding to a role that is not there would be a warning, and clean for no reason.
  has "that audit resolved every role" "rebound-$name.json" '"warnings": []'
  if grep -E '"ruleId": "AG0(0[1-6]|1[1-5])"' "$out/rebound-$name.json" >&2; then
    fail "the roles suggested for $account still have findings"
  fi
}
suggested_is_clean agents/ai-agent
suggested_is_clean agents/ops-agent # cluster-admin before
suggested_is_clean agents/cleanup
suggested_is_clean agents/platform-agent
