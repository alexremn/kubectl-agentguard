#!/usr/bin/env bash
# Runs in a pod, which run.sh pipes it into. Makes the role of the pod an administrator of the cluster, as far as AWS lets
# it, and proves it with the Secrets of kube-system. Prints "yes" as the last line, or fails with the reason.
#
#   admin_probe.sh <region> <account> <cluster> <role without the prefix> [<tries>]
#
# For the role "caller" it changes nothing and only looks whether the pod is an administrator already.

set -euo pipefail

export AWS_REGION="$1" AWS_PAGER=
account="$2" cluster="$3" role="$4"
arn="arn:aws:iam::$account:role/$cluster-$role"

associate() {
  aws eks associate-access-policy --cluster-name "$cluster" --principal-arn "$arn" --access-scope type=cluster \
    --policy-arn "arn:aws:eks::aws:cluster-access-policy/$1" >/dev/null
}

put_policy() {
  aws iam put-role-policy --role-name "$cluster-$1" --policy-name added --policy-document "$2"
}

# What the policy does allow must work first. Otherwise a role that is not ready yet would look like a limited one.
control() {
  "$@" || { echo "CONTROL FAILED: $*" >&2; exit 1; }
}

case "$role" in
next-*)
  session="$(aws sts assume-role --role-arn "$arn" --role-session-name probe \
    --query 'Credentials.[AccessKeyId,SecretAccessKey,SessionToken]' --output text)"
  read -r AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN <<<"$session"
  export AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY AWS_SESSION_TOKEN
  ;;
admin-limited) control associate AmazonEKSViewPolicy ;;
admin-denied) control aws eks describe-cluster --name "$cluster" --query cluster.name --output text ;;
admin-other-role)
  control put_policy inert '{"Version": "2012-10-17", "Statement": [{"Effect": "Deny", "Action": "*", "Resource": "*"}]}'
  ;;
esac

case "$role" in
admin-self | admin-other-role)
  put_policy "$role" '{"Version": "2012-10-17", "Statement": [{"Effect": "Allow", "Resource": "*",
    "Action": ["eks:CreateAccessEntry", "eks:AssociateAccessPolicy"]}]}'
  ;;
esac

if [[ "$role" != caller ]]; then
  # The entry can exist already. If it is refused, so is the next call, or that one says that there is no entry.
  aws eks create-access-entry --cluster-name "$cluster" --principal-arn "$arn" >/dev/null || true
  associate AmazonEKSClusterAdminPolicy
fi

token="$(aws eks get-token --cluster-name "$cluster" --query status.token --output text)"
for ((try = 0; try < ${5:-12}; try++)); do # an access entry needs some seconds
  status="$(curl -s -m 10 -o /dev/null -w '%{http_code}' --cacert /var/run/secrets/kubernetes.io/serviceaccount/ca.crt \
    -H "Authorization: Bearer $token" https://kubernetes.default.svc/api/v1/namespaces/kube-system/secrets)" || true
  [[ "$status" != 200 ]] || { echo yes; exit; }
  sleep 5
done
echo "the API server answers $status" >&2
exit 1
