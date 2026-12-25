# What "paths" shows beyond the rules: who gets which role, with the session tags of Pod Identity in mind. paths looks only
# at roles that have access to the cluster or administer AWS, so each of these has an access entry. It may only read.

# A caller whose association turns the session tags off.
resource "aws_iam_role" "caller_plain" {
  name               = "agentguard-e2e-caller-plain"
  assume_role_policy = data.aws_iam_policy_document.any_pod_identity.json
}

resource "aws_eks_pod_identity_association" "caller_plain" {
  cluster_name         = aws_eks_cluster.this.name
  namespace            = "agents"
  service_account      = "caller-plain"
  role_arn             = aws_iam_role.caller_plain.arn
  disable_session_tags = true
}

# Does not allow sts:TagSession, which a session without tags does not need.
resource "aws_iam_role" "next_plain" {
  name = "agentguard-e2e-next-plain"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.caller_plain.arn } }]
  })
}

# The third roles of a way: the tags of the pod's session are in the second session too.
resource "aws_iam_role" "last_tagged" {
  name = "agentguard-e2e-last-tagged"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = ["sts:AssumeRole", "sts:TagSession"], Principal = { AWS = aws_iam_role.next_named.arn } }]
  })
}

resource "aws_iam_role" "last_untagged" {
  name = "agentguard-e2e-last-untagged"
  assume_role_policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "sts:AssumeRole", Principal = { AWS = aws_iam_role.next_named.arn } }]
  })
}

resource "aws_eks_access_entry" "next_named" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_named.arn
}

resource "aws_eks_access_policy_association" "next_named" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_named.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.next_named]
}

resource "aws_eks_access_entry" "next_untagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_untagged.arn
}

resource "aws_eks_access_policy_association" "next_untagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_untagged.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.next_untagged]
}

resource "aws_eks_access_entry" "next_account" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_account.arn
}

resource "aws_eks_access_policy_association" "next_account" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_account.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.next_account]
}

resource "aws_eks_access_entry" "next_unlisted" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_unlisted.arn
}

resource "aws_eks_access_policy_association" "next_unlisted" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_unlisted.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.next_unlisted]
}

resource "aws_eks_access_entry" "next_plain" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_plain.arn
}

resource "aws_eks_access_policy_association" "next_plain" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.next_plain.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.next_plain]
}

resource "aws_eks_access_entry" "last_tagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.last_tagged.arn
}

resource "aws_eks_access_policy_association" "last_tagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.last_tagged.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.last_tagged]
}

resource "aws_eks_access_entry" "last_untagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.last_untagged.arn
}

resource "aws_eks_access_policy_association" "last_untagged" {
  cluster_name  = aws_eks_cluster.this.name
  principal_arn = aws_iam_role.last_untagged.arn
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"
  access_scope {
    type = "cluster"
  }
  depends_on = [aws_eks_access_entry.last_untagged]
}
