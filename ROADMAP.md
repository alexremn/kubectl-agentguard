# Roadmap

What is planned, in order. There are no dates. An item can change or be dropped; open an issue or a discussion if one matters to you.

Every item keeps two rules: the tool only reads, and what it cannot judge is a warning, never silence.

## v0.2: IAM

- [x] All AWS managed policies are known by their content, so ordinary EKS Terraform passes `--strict`.
- [x] Follow `sts:AssumeRole` from a role that a pod can get to the next roles.
- [x] Report administrative power in AWS, whatever the trust policy of the role says.
- [x] A rule for creating pods and workloads that run as a more privileged ServiceAccount (AG010).
- [x] Tests against a real EKS cluster with IRSA and Pod Identity.

## Later: what related tools can do

The goal is that one tool answers these questions for an agent's identity. The lists are the features of each tool that `kubectl-agentguard` does not have yet, as of December 2026.

### v0.3: attack paths, as in [kubesplaining](https://github.com/0hardik1/kubesplaining)

- [x] Paths of several steps from one identity to a target: cluster-admin, the Secrets of `kube-system`, another subject, administrator access in AWS.
- [x] The step from a privileged pod to its node and to the other pods there, unless Pod Security forbids it.
- [ ] More targets: root on a node, the identity of a node, the traffic of a Service.
- [x] Both directions: what can this identity reach, and who can reach this target.
- [x] The step through Argo CD, from who can write its Applications.
- [x] The step through Flux, from who can write its HelmReleases and Kustomizations.
- [x] The step through Argo Workflows and Tekton, from who can write the objects that they start pods from.
- [x] The step through cert-manager, from who can write its Issuers.
- [x] The step through External Secrets, from who can write its stores.
- [x] The steps through Crossplane, from who can write its Compositions and packages, and the objects of its providers for Kubernetes and Helm.
- [x] What the ProviderConfigs of Crossplane say, so that the steps do not show more than that.
- [x] ObservedObjectCollections of Crossplane's provider for Kubernetes, which read objects of a chosen kind with the login of their ProviderConfig.
- [x] What the projects (AppProjects) of Argo CD allow, so that the step does not show more than that.
- [x] What-if: which paths a manifest would add or remove.
- [x] RBAC rules that were missing here: `nodes/proxy`, approving certificates, mutating admission policies, node changes.
- [x] EKS: the way from an IAM role into the cluster, through `aws-auth` and access entries.
- [x] EKS: who may change `aws-auth` or the access entries.
- [ ] EKS: the node role through the instance metadata service.

### v0.4: data loss, as in [can-i-lose-data](https://github.com/mochiwright/can-i-lose-data)

- [x] Which PersistentVolumeClaims an identity can make unrecoverable, from reclaim policies and VolumeSnapshots.
- [x] The path that proves it, also when it goes through `exec` or through another ServiceAccount.
- [x] The reverse: who can destroy the data of a claim.
- [x] Velero backups, for the volumes that a backup has a copy of.
- [x] Owner references: whoever can change a claim or its owner, or delete that owner, loses the claim to the garbage collector.
- [x] Volumes whose claim is gone: a released volume that is retained is a goal of its own, `pv:<name>`.
- [x] What the hooks of a Velero Backup or Restore reach besides the backups: commands in the pods of other namespaces.
- [x] Rules for `audit` that report who can write Velero Backups, Restores and Schedules (AG014), or download backups with a DownloadRequest (AG015).
- [ ] A summary of every ServiceAccount that can destroy data, worst first.

### v0.5: queries and unused permissions, as in [rbac-tool](https://github.com/alcideio/rbac-tool), [kubectl-rbac-map](https://github.com/hrishin/kubectl-rbacmap) and kubesplaining

- [x] Who can do this: the subjects that have a verb on a resource.
- [ ] Permissions that are granted and not used, from the audit log of the API server, and a `suggest` that leaves them out.
- [ ] A role from the audit log alone, for an identity that has none yet.
- [ ] Roles without wildcards, written out from the resources that the cluster has.
- [ ] Which subject am I; looking up subjects by a pattern; the RBAC subject behind an AWS IAM ARN.
- [ ] A graph of subjects, bindings and roles.
- [ ] Rules for changing networking, Gateway API, CRDs, admission webhooks, OPA Gatekeeper and Kyverno.
- [ ] Markdown, CSV and HTML output.

### v0.6: use in large clusters and in CI, as in kubesplaining

- [ ] Save the state of a cluster to a file without Secret values, and audit the file later.
- [x] A baseline: fail only on findings that are new.
- [x] Exceptions with a reason.
- [x] Your own rules.
- [ ] A patch, and a Kyverno or Gatekeeper policy, for each finding.
- [ ] References to CIS, the NSA hardening guide and MITRE ATT&CK.
- [ ] A container image.

### After that: the rest of a cluster assessment, as in kubesplaining

These are not about the permissions of an identity, so they come last.

- [ ] Pod security: privileged containers, host namespaces, `hostPath`, container sockets, capabilities, seccomp, Pod Security labels.
- [ ] Container hygiene: limits, probes, lifecycle hooks, images without a digest.
- [ ] NetworkPolicy: namespaces without one, broad egress, access to the instance metadata service.
- [ ] Admission: webhooks that fail open, exempted namespaces, no policy engine.
- [ ] Secrets and ServiceAccounts: legacy token Secrets, credentials in ConfigMaps, expiring TLS certificates, the tokens of DaemonSets.
- [ ] CertificateSigningRequests that ask for more than they should.
- [ ] Known Kubernetes CVEs that turn a permission into more than it says.
- [ ] Post-quantum readiness of the keys and certificates of a cluster.

## Not planned

- Changing anything in a cluster or in AWS.
- Watching a cluster. This is a command for a terminal and for CI.
- Velero backups that only have snapshots of volumes, as copies that save a claim: the cluster does not say which volumes they are of.
