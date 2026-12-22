# The roles under test. Each has the power that AG007 looks for, but only over this cluster and over a role without
# permissions, so that nothing here is worth stealing from the account.
#
# The ServiceAccounts of the same names are in two namespaces: "agents", for which the pinned roles are meant, and
# "other". AG007 must report exactly the roles whose power a pod of "other" gets. run.sh compares the two.

resource "aws_iam_role" "harmless" {
  name               = "agentguard-e2e-harmless"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

data "aws_iam_policy_document" "power" {
  statement {
    actions   = ["iam:PassRole", "iam:GetRole"]
    resources = [aws_iam_role.harmless.arn]
  }
  statement {
    actions   = ["eks:CreatePodIdentityAssociation"]
    resources = [aws_eks_cluster.this.arn]
  }
}

data "aws_iam_policy_document" "any_pod_identity" {
  statement {
    actions = ["sts:AssumeRole", "sts:TagSession"]
    principals {
      type        = "Service"
      identifiers = ["pods.eks.amazonaws.com"]
    }
  }
}

# Pod Identity: nothing pinned.
resource "aws_iam_role" "pi_open" {
  name               = "agentguard-e2e-pi-open"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "pi_open" {
  role   = aws_iam_role.pi_open.name
  policy = data.aws_iam_policy_document.power.json
}

# Pod Identity: the policy is pinned by the session tags.
resource "aws_iam_role" "pi_pinned_policy" {
  name               = "agentguard-e2e-pi-pinned-policy"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "pi_pinned_policy" {
  role   = aws_iam_role.pi_pinned_policy.name
  policy = data.aws_iam_policy_document.pinned_power.json
}

data "aws_iam_policy_document" "pinned_power" {
  statement {
    actions   = ["iam:PassRole", "iam:GetRole", "eks:CreatePodIdentityAssociation"]
    resources = [aws_iam_role.harmless.arn, aws_eks_cluster.this.arn]
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/kubernetes-namespace"
      values   = ["agents"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:PrincipalTag/eks-cluster-name"
      values   = ["agentguard-e2e"]
    }
  }
}

# Pod Identity: the trust policy is pinned by the session tags.
resource "aws_iam_role" "pi_pinned_trust" {
  name = "agentguard-e2e-pi-pinned-trust"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { Service = "pods.eks.amazonaws.com" }
      Condition = { StringEquals = {
        "aws:RequestTag/kubernetes-namespace" = "agents"
        "aws:RequestTag/eks-cluster-name"     = "agentguard-e2e"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "pi_pinned_trust" {
  role   = aws_iam_role.pi_pinned_trust.name
  policy = data.aws_iam_policy_document.power.json
}

# IRSA: every ServiceAccount of the cluster.
resource "aws_iam_role" "irsa_open" {
  name = "agentguard-e2e-irsa-open"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.this.arn }
      Condition = { StringEquals = { "${aws_iam_openid_connect_provider.this.url}:aud" = "sts.amazonaws.com" } }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_open" {
  role   = aws_iam_role.irsa_open.name
  policy = data.aws_iam_policy_document.power.json
}

# IRSA: one ServiceAccount.
resource "aws_iam_role" "irsa_pinned" {
  name = "agentguard-e2e-irsa-pinned"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "sts:AssumeRoleWithWebIdentity"
      Principal = { Federated = aws_iam_openid_connect_provider.this.arn }
      Condition = { StringEquals = {
        "${aws_iam_openid_connect_provider.this.url}:aud" = "sts.amazonaws.com"
        "${aws_iam_openid_connect_provider.this.url}:sub" = "system:serviceaccount:agents:irsa-pinned"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "irsa_pinned" {
  role   = aws_iam_role.irsa_pinned.name
  policy = data.aws_iam_policy_document.power.json
}

# The start of the ways through a second role. It has no power itself.
resource "aws_iam_role" "caller" {
  name               = "agentguard-e2e-caller"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "caller" {
  role = aws_iam_role.caller.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Resource = aws_iam_role.next_account.arn }]
  })
}

# Trusts the caller by name, which needs no policy of the caller.
resource "aws_iam_role" "next_named" {
  name = "agentguard-e2e-next-named"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.caller.arn } }]
  })
}

resource "aws_iam_role_policy" "next_named" {
  role   = aws_iam_role.next_named.name
  policy = data.aws_iam_policy_document.power.json
}

# The same without sts:TagSession. The session of the caller has transitive tags, so AWS refuses it.
resource "aws_iam_role" "next_untagged" {
  name = "agentguard-e2e-next-untagged"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.caller.arn } }]
  })
}

resource "aws_iam_role_policy" "next_untagged" {
  role   = aws_iam_role.next_untagged.name
  policy = data.aws_iam_policy_document.power.json
}

# Trusts the account, and the policy of the caller allows it.
resource "aws_iam_role" "next_account" {
  name = "agentguard-e2e-next-account"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = "arn:aws:iam::${var.account_id}:root" } }]
  })
}

resource "aws_iam_role_policy" "next_account" {
  role   = aws_iam_role.next_account.name
  policy = data.aws_iam_policy_document.power.json
}

# Trusts the account, and no policy of the caller allows it.
resource "aws_iam_role" "next_unlisted" {
  name = "agentguard-e2e-next-unlisted"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = "arn:aws:iam::${var.account_id}:root" } }]
  })
}

resource "aws_iam_role_policy" "next_unlisted" {
  role   = aws_iam_role.next_unlisted.name
  policy = data.aws_iam_policy_document.power.json
}

# Trusts the caller by name, for sessions of one namespace: do the tags stay with the session?
resource "aws_iam_role" "next_pinned" {
  name = "agentguard-e2e-next-pinned"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { AWS = aws_iam_role.caller.arn }
      Condition = { StringEquals = {
        "aws:PrincipalTag/kubernetes-namespace" = "agents"
        "aws:PrincipalTag/eks-cluster-name"     = "agentguard-e2e"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "next_pinned" {
  role   = aws_iam_role.next_pinned.name
  policy = data.aws_iam_policy_document.power.json
}

# Trusts the caller by name; its policy is pinned, which holds only if the tags are in the second session too.
resource "aws_iam_role" "next_pinned_policy" {
  name = "agentguard-e2e-next-pinned-policy"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.caller.arn } }]
  })
}

resource "aws_iam_role_policy" "next_pinned_policy" {
  role   = aws_iam_role.next_pinned_policy.name
  policy = data.aws_iam_policy_document.pinned_power.json
}

# The targets of associations with a target_role_arn: EKS assumes them from "source" and gives the pod their credentials.
resource "aws_iam_role" "source" {
  name               = "agentguard-e2e-source"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "source" {
  role = aws_iam_role.source.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Resource = [
      aws_iam_role.target_open.arn, aws_iam_role.target_pinned_policy.arn, aws_iam_role.target_pinned_trust.arn,
    ] }]
  })
}

resource "aws_iam_role" "target_open" {
  name = "agentguard-e2e-target-open"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.source.arn } }]
  })
}

resource "aws_iam_role_policy" "target_open" {
  role   = aws_iam_role.target_open.name
  policy = data.aws_iam_policy_document.power.json
}

# The policy is pinned, which holds only if the tags reach the session of the target.
resource "aws_iam_role" "target_pinned_policy" {
  name = "agentguard-e2e-target-pinned-policy"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.source.arn } }]
  })
}

resource "aws_iam_role_policy" "target_pinned_policy" {
  role   = aws_iam_role.target_pinned_policy.name
  policy = data.aws_iam_policy_document.pinned_power.json
}

# The trust policy is pinned by aws:RequestTag, as the documentation of EKS shows it for a target.
resource "aws_iam_role" "target_pinned_trust" {
  name = "agentguard-e2e-target-pinned-trust"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { AWS = aws_iam_role.source.arn }
      Condition = { StringEquals = {
        "aws:RequestTag/kubernetes-namespace" = "agents"
        "aws:RequestTag/eks-cluster-name"     = "agentguard-e2e"
      } }
    }]
  })
}

resource "aws_iam_role_policy" "target_pinned_trust" {
  role   = aws_iam_role.target_pinned_trust.name
  policy = data.aws_iam_policy_document.power.json
}

# No sts:TagSession, but the association turns the session tags off.
resource "aws_iam_role" "source_untagged" {
  name               = "agentguard-e2e-source-untagged"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "source_untagged" {
  role = aws_iam_role.source_untagged.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Resource = aws_iam_role.target_untagged.arn }]
  })
}

resource "aws_iam_role" "target_untagged" {
  name = "agentguard-e2e-target-untagged"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.source_untagged.arn } }]
  })
}

resource "aws_iam_role_policy" "target_untagged" {
  role   = aws_iam_role.target_untagged.name
  policy = data.aws_iam_policy_document.power.json
}

# One association for each namespace. EKS itself refuses the one of pi-pinned-trust for "other" when a pod uses it.
resource "aws_eks_pod_identity_association" "agents" {
  for_each = {
    pi-open          = aws_iam_role.pi_open.arn
    pi-pinned-policy = aws_iam_role.pi_pinned_policy.arn
    pi-pinned-trust  = aws_iam_role.pi_pinned_trust.arn
    caller           = aws_iam_role.caller.arn
  }
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "agents"
  service_account = each.key
  role_arn        = each.value
}

resource "aws_eks_pod_identity_association" "target_agents" {
  for_each = {
    target-open          = aws_iam_role.target_open.arn
    target-pinned-policy = aws_iam_role.target_pinned_policy.arn
    target-pinned-trust  = aws_iam_role.target_pinned_trust.arn
  }
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "agents"
  service_account = each.key
  role_arn        = aws_iam_role.source.arn
  target_role_arn = each.value
}

resource "aws_eks_pod_identity_association" "target_untagged" {
  for_each             = toset(["agents", "other"])
  cluster_name         = aws_eks_cluster.this.name
  namespace            = each.value
  service_account      = "target-untagged"
  role_arn             = aws_iam_role.source_untagged.arn
  target_role_arn      = aws_iam_role.target_untagged.arn
  disable_session_tags = true
}

resource "aws_eks_pod_identity_association" "other" {
  for_each        = aws_eks_pod_identity_association.agents
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "other"
  service_account = each.key
  role_arn        = each.value.role_arn
}

resource "aws_eks_pod_identity_association" "target_other" {
  for_each        = aws_eks_pod_identity_association.target_agents
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "other"
  service_account = each.key
  role_arn        = each.value.role_arn
  target_role_arn = each.value.target_role_arn
}
