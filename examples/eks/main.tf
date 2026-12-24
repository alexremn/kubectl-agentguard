# Who gets into the cluster of vulnerable-agent.yaml from AWS: an access entry for the role of a CI system, and the role
# of the ServiceAccount cleanup, which aws-auth.yaml maps to system:masters.
#
#   kubectl agentguard paths --to cluster-admin -f examples/eks/aws-auth.yaml -f examples/vulnerable-agent.yaml --iam-dir examples/eks

resource "aws_eks_access_entry" "ci" {
  cluster_name  = "production"
  principal_arn = "arn:aws:iam::111122223333:role/ci-deploy"
}

resource "aws_eks_access_policy_association" "ci" {
  cluster_name  = "production"
  principal_arn = "arn:aws:iam::111122223333:role/ci-deploy"
  policy_arn    = "arn:aws:eks::aws:cluster-access-policy/AmazonEKSEditPolicy"

  access_scope {
    type       = "namespace"
    namespaces = ["agents"]
  }
}

resource "aws_iam_role" "cleanup" {
  name = "cleanup"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Action    = ["sts:AssumeRole", "sts:TagSession"]
      Principal = { Service = "pods.eks.amazonaws.com" }
    }]
  })
}

resource "aws_eks_pod_identity_association" "cleanup" {
  cluster_name    = "production"
  namespace       = "agents"
  service_account = "cleanup"
  role_arn        = aws_iam_role.cleanup.arn
}
