# The roles for AG009: which of them make a pod an administrator of this cluster? Their policies allow nothing outside of
# it, but an administrator of a cluster can also get the role of its nodes; see run.sh.
# The two that can write IAM policies have a permissions boundary, so that no policy gives them more than that.
#
# The ARNs are written out, because the audit of the *.tf files does not resolve locals or attributes of resources.

data "aws_iam_policy_document" "cluster_admin" {
  statement {
    actions = ["eks:CreateAccessEntry", "eks:AssociateAccessPolicy"]
    resources = [
      "arn:aws:eks:${var.region}:${var.account_id}:cluster/agentguard-e2e",
      "arn:aws:eks:${var.region}:${var.account_id}:access-entry/agentguard-e2e/*",
    ]
  }
}

# AG009 is about what the role can do, so the pinned trust policy, which clears AG007, must not clear it.
resource "aws_iam_role" "admin_eks" {
  name = "agentguard-e2e-admin-eks"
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

resource "aws_iam_role_policy" "admin_eks" {
  role   = aws_iam_role.admin_eks.name
  policy = data.aws_iam_policy_document.cluster_admin.json
}

# Reached from "caller" with sts:AssumeRole.
resource "aws_iam_role" "next_admin" {
  name = "agentguard-e2e-next-admin"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.caller.arn } }]
  })
}

resource "aws_iam_role_policy" "next_admin" {
  role   = aws_iam_role.next_admin.name
  policy = data.aws_iam_policy_document.cluster_admin.json
}

# Only a policy that is harmless may be handed out.
resource "aws_iam_role" "admin_limited" {
  name               = "agentguard-e2e-admin-limited"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "admin_limited" {
  role = aws_iam_role.admin_limited.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = "eks:AssociateAccessPolicy"
      Resource  = "arn:aws:eks:${var.region}:${var.account_id}:access-entry/agentguard-e2e/*"
      Condition = { ArnEquals = { "eks:policyArn" = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy" } }
    }]
  })
}

# A Deny in the same document.
resource "aws_iam_role" "admin_denied" {
  name               = "agentguard-e2e-admin-denied"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_iam_role_policy" "admin_denied" {
  role = aws_iam_role.admin_denied.name
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = ["eks:*Access*", "eks:DescribeCluster"]
        Resource = [
          "arn:aws:eks:${var.region}:${var.account_id}:cluster/agentguard-e2e",
          "arn:aws:eks:${var.region}:${var.account_id}:access-entry/agentguard-e2e/*",
        ]
      },
      { Effect = "Deny", Action = ["eks:CreateAccessEntry", "eks:UpdateAccessEntry", "eks:AssociateAccessPolicy"], Resource = "*" },
    ]
  })
}

# These two may not create an access entry, and without one AWS would refuse a policy for another reason.
resource "aws_eks_access_entry" "limited" {
  for_each      = { limited = aws_iam_role.admin_limited.arn, denied = aws_iam_role.admin_denied.arn }
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = each.value
}

resource "aws_iam_policy" "boundary" {
  name = "agentguard-e2e-boundary"
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect = "Allow"
        Action = "iam:PutRolePolicy"
        # Not "harmless": a role that can create associations could then give a pod whatever policy was added to it.
        Resource = [
          "arn:aws:iam::${var.account_id}:role/agentguard-e2e-admin-self",
          "arn:aws:iam::${var.account_id}:role/agentguard-e2e-inert",
        ]
      },
      {
        Effect = "Allow"
        Action = ["eks:CreateAccessEntry", "eks:AssociateAccessPolicy"]
        Resource = [
          "arn:aws:eks:${var.region}:${var.account_id}:cluster/agentguard-e2e",
          "arn:aws:eks:${var.region}:${var.account_id}:access-entry/agentguard-e2e/*",
        ]
      },
    ]
  })
}

# Can add to its own permissions.
resource "aws_iam_role" "admin_self" {
  name                  = "agentguard-e2e-admin-self"
  assume_role_policy    = data.aws_iam_policy_document.any_pod_identity.json
  permissions_boundary  = aws_iam_policy.boundary.arn
  force_detach_policies = true # deletes the policy that the pod adds
}

resource "aws_iam_role_policy" "admin_self" {
  role = aws_iam_role.admin_self.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PutRolePolicy", Resource = "arn:aws:iam::${var.account_id}:role/agentguard-e2e-admin-self" }]
  })
}

# Can change one other role, which no pod gets.
resource "aws_iam_role" "admin_other_role" {
  name                 = "agentguard-e2e-admin-other-role"
  assume_role_policy   = data.aws_iam_policy_document.any_pod_identity.json
  permissions_boundary = aws_iam_policy.boundary.arn
}

resource "aws_iam_role_policy" "admin_other_role" {
  role = aws_iam_role.admin_other_role.name
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "iam:PutRolePolicy", Resource = "arn:aws:iam::${var.account_id}:role/agentguard-e2e-inert" }]
  })
}

resource "aws_iam_role" "inert" {
  name = "agentguard-e2e-inert"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { Service = "ec2.amazonaws.com" } }]
  })
  permissions_boundary  = aws_iam_policy.boundary.arn
  force_detach_policies = true
}

resource "aws_eks_pod_identity_association" "admin" {
  for_each = {
    admin-eks        = aws_iam_role.admin_eks.arn
    admin-limited    = aws_iam_role.admin_limited.arn
    admin-denied     = aws_iam_role.admin_denied.arn
    admin-self       = aws_iam_role.admin_self.arn
    admin-other-role = aws_iam_role.admin_other_role.arn
  }
  cluster_name    = aws_eks_cluster.this.name
  namespace       = "agents"
  service_account = each.key
  role_arn        = each.value
}
