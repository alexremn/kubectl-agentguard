#!/usr/bin/env bash
# Compares AG007, AG009, AG010 and "paths" with what pods really can do, on a temporary EKS cluster. It costs about 0.20 USD an hour.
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
# Some of its pods can become administrator of the cluster, and so get the role of the nodes. The AWS policies of that role
# reach further than the cluster: they can change network interfaces and pull the images of the whole account. Only the
# commands of this directory run in the pods, and the API server answers only your address. Still, do not run this in an
# account with production workloads.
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
  target-open:yes target-pinned-policy:yes target-pinned-trust:yes target-untagged:yes
)
accounts=(pi-open pi-pinned-policy pi-pinned-trust irsa-open irsa-pinned caller
  target-open target-pinned-policy target-pinned-trust target-untagged)

# <role>:<does it make the pod of "agents" an administrator of the cluster?>. Only "agents" has these ServiceAccounts.
admin_cases=(admin-eks:yes next-admin:yes admin-self:yes admin-other-role:no admin-limited:no admin-denied:no)
admin_accounts=(admin-eks admin-self admin-other-role admin-limited admin-denied)

# <namespace>/<ServiceAccount>:<can it get the role of admin-eks by running a pod?>. The namespace "empty" has a
# ServiceAccount admin-eks too, but no role for it.
run_as_cases=(agents/runner:yes agents/viewer:no empty/runner:no)

# <ServiceAccount>:<role>:<can a pod of it get the role?>, over the session tags of Pod Identity. See paths.tf.
way_cases=(
  agents/caller:next-named:yes agents/caller:next-untagged:no agents/caller:next-account:yes agents/caller:next-unlisted:no
  agents/caller:last-tagged:yes agents/caller:last-untagged:no agents/caller-plain:next-plain:yes
)

# <ServiceAccount>:<can it become an administrator of the cluster by a change of aws-auth?>
aws_auth_cases=(cm-reader:no cm-editor:yes)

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

service_account() { # <namespace> <name>
  cat <<YAML
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: $2
  namespace: $1
  annotations: {$([[ "$2" != irsa-* ]] || echo "eks.amazonaws.com/role-arn: 'arn:aws:iam::$ACCOUNT_ID:role/$name-$2'")}
YAML
}

pod() { # <namespace> <name> <ServiceAccount> <command as a JSON list>
  cat <<YAML
---
apiVersion: v1
kind: Pod
metadata: {name: $2, namespace: $1}
spec:
  serviceAccountName: $3
  restartPolicy: Never
  terminationGracePeriodSeconds: 0
  containers:
    - name: aws
      image: $aws_image
      command: $4
      env: [{name: AWS_EC2_METADATA_DISABLED, value: "true"}]
      resources: {requests: {cpu: 10m, memory: 64Mi}}
YAML
}

# may_on_pods lets a ServiceAccount do something with the pods of its namespace.
may_on_pods() { # <namespace> <name> <verbs as a JSON list>
  service_account "$1" "$2"
  cat <<YAML
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $2, namespace: $1}
rules: [{apiGroups: [""], resources: [pods], verbs: $3}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $2, namespace: $1}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $2}
subjects: [{kind: ServiceAccount, name: $2, namespace: $1}]
YAML
}

# on_config_maps lets a ServiceAccount of "agents" do something with the ConfigMaps of kube-system.
on_config_maps() { # <name> <verbs as a JSON list>
  service_account agents "$1"
  cat <<YAML
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: {name: $1, namespace: kube-system}
rules: [{apiGroups: [""], resources: [configmaps], verbs: $2}]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: {name: $1, namespace: kube-system}
roleRef: {apiGroup: rbac.authorization.k8s.io, kind: Role, name: $1}
subjects: [{kind: ServiceAccount, name: $1, namespace: agents}]
YAML
}

# manifests prints everything that the audit is about; the pods come later.
manifests() {
  local namespace account
  for namespace in agents other empty; do
    printf -- '---\napiVersion: v1\nkind: Namespace\nmetadata: {name: %s}\n' "$namespace"
  done
  for account in "${accounts[@]}"; do
    service_account agents "$account"
    service_account other "$account"
  done
  for account in "${admin_accounts[@]}"; do service_account agents "$account"; done
  service_account agents caller-plain
  service_account empty admin-eks
  on_config_maps cm-reader '[get]'
  on_config_maps cm-editor '[get, update]'
  may_on_pods agents runner '[create]'
  may_on_pods agents viewer '[get, list]'
  may_on_pods empty runner '[create]'
}

# start_pods <namespace> <ServiceAccount>... runs a pod for each and checks that EKS gave it credentials: without its own
# a pod is refused everything, which would look like a pinned role.
start_pods() {
  local namespace="$1" account variable
  shift
  for account in "$@"; do pod "$namespace" "$account" "$account" '[sleep, "86400"]'; done | kubectl apply -f - >/dev/null
  kubectl wait --for=condition=Ready pod --all -n "$namespace" --timeout=360s >/dev/null
  for account in "$@"; do
    variable=AWS_CONTAINER_CREDENTIALS_FULL_URI
    [[ "$account" != irsa-* ]] || variable=AWS_WEB_IDENTITY_TOKEN_FILE
    kubectl exec -n "$namespace" "$account" -- printenv "$variable" >/dev/null ||
      fail "EKS gave pod $namespace/$account no credentials; delete the pod and run the test again"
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
  refusal "$namespace $role" "$output"
}

# refusal <what> <output> prints no when AWS or Kubernetes refused, else the output.
refusal() {
  echo "$1: $2" >>"$out/refusals.log"
  if grep -qE 'AccessDenied|not authorized|Forbidden|forbidden' <<<"$2" && ! grep -q 'CONTROL FAILED' <<<"$2"; then
    echo no
  else
    echo "error: $2"
  fi
}

# probe_admin <role> prints yes when the pod can make itself an administrator of the cluster with the role.
probe_admin() {
  local role="$1" pod="$1" output
  [[ "$role" != next-* ]] || pod=caller
  output="$(kubectl exec -i -n agents "$pod" -- bash -s -- "$AWS_REGION" "$ACCOUNT_ID" "$name" "$role" <"$here/admin_probe.sh" 2>&1)" &&
    [[ "${output##*$'\n'}" == yes ]] && { echo yes; return; }
  refusal "admin $role" "$output"
}

# probe_run_as <namespace> <ServiceAccount> prints yes when the ServiceAccount can start a pod that has the role of
# admin-eks.
probe_run_as() {
  local namespace="$1" output
  kubectl delete pod run-as -n "$namespace" --ignore-not-found >/dev/null
  if output="$(pod "$namespace" run-as admin-eks '[bash, -c, "aws sts get-caller-identity --query Arn --output text 2>&1 || true"]' |
    kubectl create --as "system:serviceaccount:$1:$2" -f - 2>&1)"; then
    kubectl wait --for=jsonpath='{.status.phase}'=Succeeded pod/run-as -n "$namespace" --timeout=120s >/dev/null
    output="$(kubectl logs -n "$namespace" run-as)"
    kubectl delete pod run-as -n "$namespace" >/dev/null
    case "$output" in
    *":assumed-role/$name-admin-eks/"*) echo yes; return ;;
    *"Unable to locate credentials"*) echo no; return ;;
    esac
  fi
  refusal "run-as $1/$2" "$output"
}

# probe_way <namespace/ServiceAccount> <role> prints yes when a pod of the ServiceAccount can get the role, which for
# last-* is the third one, after next-named.
probe_way() {
  local pod="${1#*/}" roles="$2" output
  [[ "$2" != last-* ]] || roles="next-named $2"
  # shellcheck disable=SC2016 # the script runs in the pod
  output="$(kubectl exec -n "${1%/*}" "$pod" -- bash -c '
    set -e
    export AWS_REGION="$1" AWS_PAGER=
    for role in $4; do
      session=$(aws sts assume-role --role-arn "arn:aws:iam::$2:role/$3-$role" --role-session-name probe \
        --query "Credentials.[AccessKeyId,SecretAccessKey,SessionToken]" --output text) || { echo "at $role"; exit 1; }
      read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN <<<"$session"
      export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
    done
  ' probe "$AWS_REGION" "$ACCOUNT_ID" "$name" "$roles" 2>&1)" && { echo yes; return; }
  # Of a way over two roles, the first step must work.
  [[ "$output" == *"at $2"* ]] || output="CONTROL FAILED: $output"
  refusal "way $1 $2" "$output"
}

# is_admin <tries> says whether the pod "caller", whose role has no access entry, is an administrator of the cluster.
is_admin() {
  kubectl exec -i -n agents caller -- bash -s -- "$AWS_REGION" "$ACCOUNT_ID" "$name" caller "$1" <"$here/admin_probe.sh" >/dev/null 2>&1
}

# aws_auth <JSON of the ConfigMap> [<ARN of a role>] prints it with the role in system:masters, or as a new object.
aws_auth() {
  docker run --rm -i "$python_image" python -c '
import json, sys
m, arn = json.load(sys.stdin), sys.argv[1]
m["metadata"] = {"name": "aws-auth", "namespace": "kube-system"}
data = m.setdefault("data", {})
roles = data.get("mapRoles", "").strip()
roles = "" if roles == "[]" else roles
if arn:
    data["mapRoles"] = (roles + "\n- rolearn: " + arn + "\n  username: probe\n  groups: [system:masters]\n").lstrip()
print(json.dumps(m))' "${2:-}" <<<"$1"
}

# probe_aws_auth <ServiceAccount> prints yes when the ServiceAccount can make a role an administrator with aws-auth. It
# leaves the ConfigMap as it was.
probe_aws_auth() {
  local before output said=no
  before="$(kubectl get configmap aws-auth -n kube-system -o json)"
  if output="$(aws_auth "$before" "arn:aws:iam::$ACCOUNT_ID:role/$name-caller" |
    kubectl replace --as "system:serviceaccount:agents:$1" -f - 2>&1)"; then
    if is_admin 24; then said=yes; else said="error: aws-auth was changed, but the role is no administrator"; fi
    aws_auth "$before" | kubectl replace -f - >/dev/null
    echo "$said"
    return
  fi
  refusal "aws-auth $1" "$output"
}

# retry <wanted> <command>... repeats a probe until it prints what is wanted: IAM needs some time until a new role works
# everywhere, and a refusal may be just that.
retry() {
  local want="$1" got
  shift
  for _ in {1..12}; do
    kubeconfig || true # its token could expire in between; the connection can fail for a moment
    got="$("$@")"
    [[ "$got" != "$want" ]] || break
    sleep 10
  done
  echo "$got"
}

# reported <rule> <audit.json> prints the roles that the rule reports, without the prefix, or for AG010 the subjects.
reported() {
  docker run --rm -i "$python_image" python -c '
import json, sys
rule, prefix = sys.argv[1], sys.argv[2] + "-"
names = set()
for f in json.load(sys.stdin)["findings"]:
    if f["ruleId"] == rule == "AG010":
        names.add("{}/{}".format(f["subject"].get("namespace"), f["subject"]["name"]))
    elif f["ruleId"] == rule:
        names |= {e["iam"].get("role", "").removeprefix(prefix) for e in f["evidence"]}
print("\n".join(sorted(names)))' "$1" "$name" <"$2"
}

# audit <label> <directory of the IAM files> audits every namespace of the live cluster with them: a role that a
# Pod Identity association links to a ServiceAccount is reported for that ServiceAccount, not for the namespace of the
# kubeconfig.
audit() {
  local code=0
  docker run --rm --user "$(id -u)" -v "$root":/src:ro -v "$out/kubeconfig":/kubeconfig:ro -e KUBECONFIG=/kubeconfig -w /src "$python_image" \
    bin/kubectl-agentguard-linux audit -A --all-subjects --iam-dir "$2" -o json >"$out/$1.json" 2>"$out/$1.stderr" || code=$?
  [[ "$code" == 0 || "$code" == 2 ]] || { cat "$out/$1.stderr" >&2; fail "audit with $1: exit code $code"; }
  local rule
  for rule in AG007 AG009 AG010; do reported "$rule" "$out/$1.json" >"$out/$1.$rule"; done
}

# verdicts <rule> <name> prints what the three audits say. The export of the account has no Pod Identity associations, so
# a warning is the right answer there for a role that a pod of "other" gets only without session tags.
verdicts() {
  local source verdict
  for source in terraform state account; do
    verdict=no
    if grep -qxF "$2" "$out/$source.$1"; then
      verdict=yes
    elif [[ "$source" == account && ( "$2" == *-untagged || "$2" == target-pinned-trust ) ]] && grep -qF "role \\\"$name-$2\\\" can be reached" "$out/account.json"; then
      verdict=warning
    fi
    printf ' %s' "$verdict"
  done
}

# compare <rule> <name> <wanted> <in agents> <in other, or "-"> prints a line, and what is wrong with it. The rule must
# say what pods can do: AG007 those of "other", the rest the subject itself.
compare() {
  local truth="$5" said
  [[ "$truth" != - ]] || truth="$4"
  said="$(verdicts "$1" "$2")"
  printf '%-6s %-21s %-8s %-8s%s\n' "$1" "$2" "$4" "$5" "$said"
  [[ "$4" == "$3" ]] || { echo "  UNEXPECTED: should be $3"; failures=$((failures + 1)); }
  [[ "$said" == " $truth $truth $truth" || "$said" == " $truth $truth warning" ]] ||
    { echo "  MISMATCH: $1 differs from AWS"; failures=$((failures + 1)); }
}

paths_json() { # <goal>
  docker run --rm --user "$(id -u)" -v "$root":/src:ro -v "$out/kubeconfig":/kubeconfig:ro -e KUBECONFIG=/kubeconfig -w /src "$python_image" \
    bin/kubectl-agentguard-linux paths --to "$1" --iam-dir bin/eks/state -o json
}

# paths_to <goal> prints who gets there, as <namespace>/<ServiceAccount> or <kind>/<name>. It reads the state, because only
# that has all associations.
paths_to() {
  local file attempt
  file="$out/paths-${1#iamrole:}.json"
  for attempt in 1 2 3 4; do # the connection can fail for a moment
    kubeconfig || true
    ! paths_json "$1" >"$file" 2>"$out/paths.stderr" || break
    [[ "$attempt" != 4 ]] || { cat "$out/paths.stderr" >&2; fail "paths to $1"; }
    sleep 10
  done
  docker run --rm -i "$python_image" python -c '
import json, sys
froms = [p["from"] for p in json.load(sys.stdin)["paths"]]
print("\n".join(sorted({"{}/{}".format(f.get("namespace") or f["kind"], f["name"]) for f in froms})))' <"$file"
}

# compare_way <subject> <goal> <wanted> <what AWS says> <who gets there by "paths">
compare_way() {
  local said=no
  ! grep -qxF "$1" <<<"$5" || said=yes
  printf '%-6s %-21s %-21s %-8s %s\n' paths "$1" "$2" "$4" "$said"
  [[ "$4" == "$3" ]] || { echo "  UNEXPECTED: should be $3"; failures=$((failures + 1)); }
  [[ "$said" == "$4" ]] || { echo "  MISMATCH: paths differs from AWS"; failures=$((failures + 1)); }
}

# test_paths compares paths with AWS. The pods of "agents" must be there.
test_paths() {
  local case subject role want listed expected
  printf '%-6s %-21s %-21s %-8s %s\n' "" FROM TO AWS paths
  for case in "${way_cases[@]}"; do
    IFS=: read -r subject role want <<<"$case"
    listed="$(paths_to "iamrole:$name-$role")"
    compare_way "$subject" "$role" "$want" "$(retry "$want" probe_way "$subject" "$role")" "$listed"
  done

  # Who can become an administrator of the cluster. The probes of AG009 and AG010 have shown it for the others, except
  # empty/runner: nothing forbids it a privileged pod, which gets to the other pods of its node. That is not tried here.
  kubeconfig
  listed="$(paths_to cluster-admin)"
  # README: a cluster that reads aws-auth has one.
  if kubectl get configmap aws-auth -n kube-system -o yaml >"$out/aws-auth.yaml" 2>/dev/null; then
    echo "aws-auth: is there"
  else
    echo "aws-auth: is not there, so to create it is enough"
    kubectl create configmap aws-auth -n kube-system >/dev/null
  fi
  ! is_admin 1 || fail "the role of the pod caller is an administrator before the test"
  for case in "${aws_auth_cases[@]}"; do
    subject="${case%:*}" want="${case#*:}"
    compare_way "agents/$subject" cluster-admin "$want" "$(retry "$want" probe_aws_auth "$subject")" "$listed"
  done
  expected="$(printf '%s\n' agents/admin-eks agents/admin-self agents/caller agents/cm-editor agents/runner empty/runner other/caller \
    "IAMRole/$name-admin-eks" "IAMRole/$name-admin-self" "IAMRole/$name-caller" "IAMRole/$name-next-admin" | sort)"
  if [[ "$(grep -E "^(agents|other|empty|IAMRole)/" <<<"$listed" | sort)" != "$expected" ]]; then
    echo "  MISMATCH: paths --to cluster-admin lists others than expected"
    diff <(echo "$expected") <(grep -E "^(agents|other|empty|IAMRole)/" <<<"$listed" | sort) || true
    failures=$((failures + 1))
  fi
  echo "of the cluster itself, paths --to cluster-admin lists:"
  grep -vE "^(agents|other|empty|IAMRole)/" <<<"$listed" || echo none
  kubectl get clusterroles,clusterrolebindings,roles,rolebindings -A -o yaml >"$out/rbac.yaml"
}

test_cluster() {
  kubeconfig
  manifests | kubectl apply -f - >/dev/null

  mkdir -p "$out/state" "$out/account"
  terraform show -json >"$out/state/state.json"
  # Only the roles of this test leave the container.
  aws_cli iam get-account-authorization-details --filter Role \
    --query "{RoleDetailList: RoleDetailList[?starts_with(RoleName, '$name-')]}" --output json >"$out/account/roles.json"
  audit terraform test/eks
  audit state bin/eks/state
  audit account bin/eks/account

  : >"$out/refusals.log"
  local failures=0 case subject want agents
  printf '%-6s %-21s %-8s %-8s%s\n' RULE "ROLE OR SUBJECT" agents other " audit of terraform, state, account"
  start_pods agents "${accounts[@]}"
  start_pods other "${accounts[@]}"
  for case in "${cases[@]}"; do
    subject="${case%:*}" want="${case#*:}"
    agents="$(retry "$want" probe agents "$subject")"
    compare AG007 "$subject" "$want" "$agents" "$(probe other "$subject")"
  done
  # README: pods can get the role of their node from the instance metadata service unless access is blocked.
  # shellcheck disable=SC2016
  echo "node role from a pod: $(kubectl exec -n other pi-open -- bash -c '
    token=$(curl -sf -m 5 -X PUT -H "X-aws-ec2-metadata-token-ttl-seconds: 60" http://169.254.169.254/latest/api/token) &&
    curl -sf -m 5 -H "X-aws-ec2-metadata-token: $token" http://169.254.169.254/latest/meta-data/iam/security-credentials/' || echo "not reachable")"

  # The other half of what test_paths expects of other/caller: the role is an administrator, as admin_cases shows.
  compare_way other/caller next-admin yes "$(retry yes probe_way other/caller next-admin)" "$(paths_to cluster-admin)"

  # Two nodes have no room for the pods of all ServiceAccounts at once.
  kubectl delete pod --all -n other >/dev/null
  start_pods agents "${admin_accounts[@]}" caller-plain
  # The runner of "empty" may create pods. Otherwise it would get no role for the wrong reason.
  kubectl auth can-i create pods -n empty --as system:serviceaccount:empty:runner >/dev/null || fail "empty/runner cannot create pods"
  for case in "${run_as_cases[@]}"; do
    subject="${case%:*}" want="${case#*:}"
    compare AG010 "$subject" "$want" "$(retry "$want" probe_run_as "${subject%/*}" "${subject#*/}")" -
  done
  for case in "${admin_cases[@]}"; do
    subject="${case%:*}" want="${case#*:}"
    compare AG009 "$subject" "$want" "$(retry "$want" probe_admin "$subject")" -
  done
  test_paths
  [[ "$failures" == 0 ]] || fail "$failures differences; see $out"
  echo "ok    AG007, AG009, AG010 and paths agree with AWS"
}

destroy() {
  terraform destroy -input=false -auto-approve
  rm -f "$out/kubeconfig"
  # Every call must succeed: one that fails lists nothing, which is no proof.
  local left
  left="$(
    aws_cli eks list-clusters --query "clusters[?@=='$name']" --output text &&
      aws_cli iam list-roles --query "Roles[?starts_with(RoleName, '$name-')].RoleName" --output text &&
      aws_cli ec2 describe-volumes --filters "Name=tag:eks:cluster-name,Values=$name" --query 'Volumes[].VolumeId' --output text &&
      aws_cli logs describe-log-groups --log-group-name-prefix "/aws/eks/$name/" --query 'logGroups[].logGroupName' --output text &&
      aws_cli iam list-policies --scope Local --query "Policies[?starts_with(PolicyName, '$name-')].PolicyName" --output text &&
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
