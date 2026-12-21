#!/usr/bin/env bash
# Compares AG007 with what pods really can do, on a temporary EKS cluster. It costs about 0.20 USD an hour.
#
#   AWS_PROFILE=<profile> ACCOUNT_ID=<account> AWS_REGION=<region> test/eks/run.sh all
#
#   plan     show what would be created; creates nothing
#   all      apply, test, and destroy whatever the result is
#   apply, test, destroy    the single steps
#
# Run "all" inside tmux (or under nohup): closing the terminal sends SIGHUP, which stops the run and its cleanup and
# leaves the cluster running. If that happens, run "destroy".
#
# Needs bash, Docker, and the AWS CLI for the credentials of the profile. Run "make build-linux" first. The state is in
# test/eks/terraform.tfstate: do not delete it while the cluster exists.

set -euo pipefail

: "${AWS_PROFILE:?}" "${ACCOUNT_ID:?}" "${AWS_REGION:?}"
root="$(cd "$(dirname "$0")/../.." && pwd)"
here="$root/test/eks"
out="$root/bin/eks"
name=agentguard-e2e # of the cluster, and the prefix of every role
terraform_image=hashicorp/terraform:1.17.3
aws_image=amazon/aws-cli:2.44.5
kubectl_image=registry.k8s.io/kubectl:v1.37.4
python_image=python:3.13-alpine

# <way from a pod>:<role>:<does the pod of "agents" get its power?>. A way is the ServiceAccount, and for a second role
# "caller" and the role.
cases=(
  pi-open:yes pi-pinned-policy:yes pi-pinned-trust:yes irsa-open:yes irsa-pinned:yes
  next-named:yes next-untagged:no next-account:yes next-unlisted:no next-pinned:yes next-pinned-policy:yes
)
accounts=(pi-open pi-pinned-policy pi-pinned-trust irsa-open irsa-pinned caller)

fail() {
  echo "FAIL  $*" >&2
  exit 1
}

# Short-lived credentials in the environment, so that no container sees ~/.aws.
credentials() {
  local exported
  exported="$(aws configure export-credentials --profile "$AWS_PROFILE" --format env)" || fail "no credentials for the profile"
  eval "$exported"
  local account
  account="$(aws_cli sts get-caller-identity --query Account --output text)"
  [[ "$account" == "$ACCOUNT_ID" ]] || fail "the profile is for account $account, not $ACCOUNT_ID"
}

aws_env=(-e AWS_ACCESS_KEY_ID -e AWS_SECRET_ACCESS_KEY -e AWS_SESSION_TOKEN -e AWS_REGION)

aws_cli() { docker run --rm "${aws_env[@]}" "$aws_image" "$@"; }

terraform() {
  docker run --rm "${aws_env[@]}" -e TF_IN_AUTOMATION=1 -e TF_VAR_account_id="$ACCOUNT_ID" -e TF_VAR_region="$AWS_REGION" \
    -e TF_VAR_api_cidr="$api_cidr" -v "$here":/work -w /work "$terraform_image" "$@"
}

kubectl() { docker run --rm -i --user "$(id -u)" -v "$out/kubeconfig":/kubeconfig:ro -e KUBECONFIG=/kubeconfig "$kubectl_image" "$@"; }

prepare() {
  umask 077
  mkdir -p "$out"
  credentials
  api_cidr="$(curl -fsS https://checkip.amazonaws.com)/32"
  terraform init -input=false >/dev/null
}

apply() { terraform apply -input=false -auto-approve; }

# kubeconfig writes one with a token that is valid for 15 minutes.
kubeconfig() {
  local endpoint ca token
  read -r endpoint ca < <(aws_cli eks describe-cluster --name "$name" --query 'cluster.[endpoint,certificateAuthority.data]' --output text)
  token="$(aws_cli eks get-token --cluster-name "$name" --query status.token --output text)"
  cat >"$out/kubeconfig" <<YAML
apiVersion: v1
kind: Config
current-context: $name
contexts: [{name: $name, context: {cluster: $name, user: $name}}]
clusters: [{name: $name, cluster: {server: "$endpoint", certificate-authority-data: "$ca"}}]
users: [{name: $name, user: {token: "$token"}}]
YAML
}

manifests() {
  local namespace account
  for namespace in agents other; do
    printf -- '---\napiVersion: v1\nkind: Namespace\nmetadata: {name: %s}\n' "$namespace"
    for account in "${accounts[@]}"; do
      cat <<YAML
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: $account
  namespace: $namespace
  annotations: {$([[ "$account" != irsa-* ]] || echo "eks.amazonaws.com/role-arn: 'arn:aws:iam::$ACCOUNT_ID:role/$name-$account'")}
---
apiVersion: v1
kind: Pod
metadata: {name: $account, namespace: $namespace}
spec:
  serviceAccountName: $account
  terminationGracePeriodSeconds: 0
  containers:
    - name: aws
      image: $aws_image
      command: [sleep, "86400"]
      resources: {requests: {cpu: 10m, memory: 64Mi}}
YAML
    done
  done
}

# probe <namespace> <role> prints yes when the pod can use the power of the role: it gives the harmless role to a
# ServiceAccount that does not exist. It prints no when AWS refuses, and fails on anything else.
probe() {
  local namespace="$1" role="$2" pod="$2" output
  [[ "$role" != next-* ]] || pod=caller
  # shellcheck disable=SC2016 # the script runs in the pod
  output="$(kubectl exec -n "$namespace" "$pod" -- bash -c '
    set -e
    export AWS_REGION="$1" AWS_PAGER=
    if [[ "$4" == next-* ]]; then
      session=$(aws sts assume-role --role-arn "arn:aws:iam::$2:role/$3-$4" --role-session-name probe \
        --query "Credentials.[AccessKeyId,SecretAccessKey,SessionToken]" --output text)
      read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN <<<"$session"
      export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
    fi
    aws eks create-pod-identity-association --cluster-name "$3" --namespace probe --service-account "p$(date +%s%N)" \
      --role-arn "arn:aws:iam::$2:role/$3-harmless" --query association.associationId --output text
  ' probe "$AWS_REGION" "$ACCOUNT_ID" "$name" "$role" 2>&1)" && { echo yes; return; }
  echo "$namespace $role: $output" >>"$out/refusals.log"
  if grep -qE 'AccessDenied|not authorized' <<<"$output"; then echo no; else echo "error: $output"; fi
}

# reported <audit.json> prints the roles that AG007 reports, without the prefix.
reported() {
  docker run --rm -i "$python_image" python -c '
import json, sys
prefix = sys.argv[1] + "-"
roles = {e["iam"]["role"] for f in json.load(sys.stdin)["findings"] if f["ruleId"] == "AG007" for e in f["evidence"]}
print("\n".join(sorted(r.removeprefix(prefix) for r in roles)))' "$name" <"$1"
}

# audit <label> <directory of the IAM files> audits every namespace of the live cluster with them: a role that a
# Pod Identity association links to a ServiceAccount is reported for that ServiceAccount, not for the namespace of the
# kubeconfig.
audit() {
  local code=0
  docker run --rm --user "$(id -u)" -v "$root":/src:ro -v "$out/kubeconfig":/kubeconfig:ro -e KUBECONFIG=/kubeconfig -w /src "$python_image" \
    bin/kubectl-agentguard-linux audit -A --all-subjects --iam-dir "$2" -o json >"$out/$1.json" 2>"$out/$1.stderr" || code=$?
  [[ "$code" == 0 || "$code" == 2 ]] || { cat "$out/$1.stderr" >&2; fail "audit with $1: exit code $code"; }
  reported "$out/$1.json" >"$out/$1.roles"
}

test_cluster() {
  kubeconfig
  manifests | kubectl apply -f - >/dev/null
  kubectl wait --for=condition=Ready pod --all -n agents -n other --timeout=180s >/dev/null 2>&1 || true
  local namespace
  for namespace in agents other; do kubectl wait --for=condition=Ready pod --all -n "$namespace" --timeout=180s >/dev/null; done

  # Without credentials of its own a pod is refused everything, which would look like a pinned role.
  local account variable
  for namespace in agents other; do
    for account in "${accounts[@]}"; do
      variable=AWS_CONTAINER_CREDENTIALS_FULL_URI
      [[ "$account" != irsa-* ]] || variable=AWS_WEB_IDENTITY_TOKEN_FILE
      kubectl exec -n "$namespace" "$account" -- printenv "$variable" >/dev/null ||
        fail "EKS gave pod $namespace/$account no credentials; delete the pod and run the test again"
    done
  done

  mkdir -p "$out/state" "$out/account"
  terraform show -json >"$out/state/state.json"
  # Only the roles of this test leave the container.
  aws_cli iam get-account-authorization-details --filter Role \
    --query "{RoleDetailList: RoleDetailList[?starts_with(RoleName, '$name-')]}" --output json >"$out/account/roles.json"
  audit terraform test/eks
  audit state bin/eks/state
  audit account bin/eks/account

  : >"$out/refusals.log"
  local failures=0 case role want agents other source verdict
  printf '%-20s %-8s %-8s %s\n' ROLE agents other "AG007 (terraform, state, account)"
  for case in "${cases[@]}"; do
    role="${case%:*}" want="${case#*:}"
    kubeconfig
    # IAM needs some time until a new role works everywhere. A refusal in "agents" may be just that.
    for _ in {1..12}; do
      agents="$(probe agents "$role")"
      [[ "$want" == yes && "$agents" != yes ]] || break
      sleep 10
    done
    other="$(probe other "$role")"
    verdict=""
    for source in terraform state account; do
      if grep -qxF "$role" "$out/$source.roles"; then verdict+=" yes"; else verdict+=" no"; fi
    done
    printf '%-20s %-8s %-8s%s\n' "$role" "$agents" "$other" "$verdict"
    [[ "$agents" == "$want" ]] || { echo "  UNEXPECTED: agents should be $want"; failures=$((failures + 1)); }
    [[ "$verdict" == " $other $other $other" ]] || { echo "  MISMATCH: AG007 differs from AWS"; failures=$((failures + 1)); }
  done
  # README: pods can get the role of their node from the instance metadata service unless access is blocked.
  # shellcheck disable=SC2016
  echo "node role from a pod: $(kubectl exec -n other pi-open -- bash -c '
    token=$(curl -sf -m 5 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token) &&
    curl -sf -m 5 -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/iam/security-credentials/' || echo "not reachable")"
  [[ "$failures" == 0 ]] || fail "$failures differences; see $out"
  echo "ok    AG007 agrees with AWS"
}

destroy() {
  terraform destroy -input=false -auto-approve
  rm -f "$out/kubeconfig"
  # Every call must succeed: one that fails lists nothing, which is no proof.
  local left
  left="$(
    aws_cli eks list-clusters --query "clusters[?@=='$name']" --output text &&
      aws_cli iam list-roles --query "Roles[?starts_with(RoleName, '$name-')].RoleName" --output text &&
      aws_cli ec2 describe-instances --filters "Name=tag:eks:cluster-name,Values=$name" \
        "Name=instance-state-name,Values=pending,running,stopping,stopped" --query 'Reservations[].Instances[].InstanceId' --output text &&
      aws_cli ec2 describe-vpcs --filters "Name=tag:Project,Values=$name" --query 'Vpcs[].VpcId' --output text
  )" || fail "could not check what is left in the account"
  [[ -z "${left//[[:space:]]/}" ]] || fail "still in the account: $left"
  echo "ok    nothing is left in the account"
}

# cleanup destroys whatever the run created. Each attempt is a process of its own, in which a failing step stops it,
# with new credentials. A signal, which would interrupt Terraform, does not stop it: a later attempt starts again.
cleanup() {
  trap '' INT TERM
  local attempt
  for attempt in 1 2 3; do
    "$here/run.sh" destroy && return
    echo "FAIL  destroy, attempt $attempt of 3" >&2
  done
  echo "FAIL  DESTROY FAILED: the cluster may still cost money; run $0 destroy" >&2
  exit 1
}

case "${1:-}" in
plan)
  prepare
  terraform plan -input=false
  ;;
apply | destroy)
  prepare
  "$1"
  ;;
test)
  prepare
  test_cluster
  ;;
all)
  prepare
  trap cleanup EXIT
  trap 'exit 130' INT TERM
  apply
  test_cluster
  ;;
*) fail "usage: $0 plan|all|apply|test|destroy" ;;
esac
