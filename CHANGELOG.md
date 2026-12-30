# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## 0.27.0 - 2026-12-31

### Added

- `audit`: AG014 (critical) reports who can create or change the Backups, Restores or Schedules of Velero, which Velero acts on with its own permissions. AG015 (high) reports who can download its backups: `create` on DownloadRequests together with reading them, also as the answer to a `patch` or a `delete`. Both go by the role alone, in whichever namespace it is, and count for AG008, AG010, `explain` and `suggest` like AG011 to AG013. A gate that passed can now fail on such a role; an [exception](README.md#exceptions) or a baseline accepts it.

### Changed

- krew installs the plugin from the index of this project, which every release updates: `kubectl krew index add alexremn https://github.com/alexremn/krew-plugins.git`, then `kubectl krew install alexremn/agentguard`. The plugin is not in krew-index.

## 0.26.0 - 2026-12-30

### Added

- `paths --to data-loss` also looks at the volumes that are left without their claim: against a cluster, each PersistentVolume in the phase `Released` with the reclaim policy `Retain` is a goal of its own, and `--to pv:<name>` asks about one. Whoever can `patch` or `update` it, or `create` PersistentVolumes, reaches it with the step `change-volume`, if they can also destroy its backups: a snapshot of its disk and a Velero backup of the claim that it had count as such. `delete` on it does not count, because the disk stays. A cluster with such volumes now has more goals in `--to data-loss`. With `--with`, a change that gives such a volume another reclaim policy gets a warning.

### Fixed

- A claim that names a PersistentVolume which is bound to another claim by its UID no longer counts as having that volume. Such a claim stays pending in the cluster and has no data. Before, it was a goal of `--to data-loss`, with the ways to the volume of the other claim.

## 0.25.0 - 2026-12-30

### Added

- `paths --to data-loss`, `--to pvc:...` and `who-can` follow the owner references of a claim. The garbage collector deletes a claim whose owner is gone, so the step `delete-volume` is now also there for `patch` or `update` on the claim or on its `status`, which can name an owner that does not exist, for `delete`, `patch` or `update` on an object that the claim names as its owner, and for `delete` on the CustomResourceDefinition of that owner. Against a cluster the tool asks the API server which resource the kind of an owner is; in files it reads that from a CustomResourceDefinition. A kind that it cannot place gives a warning, which counts with `--strict`, and so does a claim with more than one owner, which goes only when all of them are gone.

## 0.24.0 - 2026-12-29

### Added

- `paths` and `who-can` follow ObservedObjectCollections of Crossplane's provider for Kubernetes. A collection makes the provider list objects of a chosen kind with the login of a ProviderConfig and keep them in Objects. So whoever may write one gets the step `crossplane-object`, with a note of its own, if a ProviderConfig that the collection can name gives the provider its own login, if the ProviderConfigs are not known, or if the subject can give it that login: by making a ProviderConfig, changing one that is there, or writing Secrets in the namespace of the Secret with its kubeconfig. Without the provider in the input, collections are named in the warning about objects of Crossplane that no running controller takes, which counts with `--strict`.

### Changed

- For Objects and Releases of Crossplane, the note of `crossplane-object` now says that the subject can write the ProviderConfig too if it may change one that the object can name, or write Secrets in the namespace of the Secret with its kubeconfig. Until now only making a new ProviderConfig counted.

## 0.23.0 - 2026-12-29

### Changed

- `paths` and `who-can` read the ProviderConfigs of Crossplane's providers for Kubernetes and Helm. Where an Object or a Release has no ProviderConfig to name and the subject cannot make one, the step `crossplane-object` is no longer there, because the provider does nothing with such an object. Otherwise the note of the step now says what the ProviderConfig means: the provider's own login (`InjectedIdentity`), with the name of the ProviderConfig, or another login, with which the provider still reads what the object refers to with its own permissions. Where the ProviderConfigs are not known, the step stays as it was.
- Against a cluster in which one of these providers runs, `paths` and `who-can` now also list `providerconfigs` and `clusterproviderconfigs` of its API groups. Without that permission there is a warning, which counts with `--strict`, and the step stays as it was. The README has the rule.

## 0.22.0 - 2026-12-29

### Added

- `paths` and `who-can` follow Crossplane, which makes what others describe with its own permissions. Whoever may `create`, `patch` or `update` its objects gets the step `crossplane-object` (Objects and Releases of its providers for Kubernetes and Helm), `crossplane-compose` (Compositions, and Operations if they are switched on) or `crossplane-package` (Configurations, Providers, Functions, and what decides which of them run and how).

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects, by a rule that names them or their API group, and nothing in the input takes them.

## 0.21.0 - 2026-12-28

### Added

- `paths` and `who-can` read the projects (AppProjects) of Argo CD. The step `argocd-app` leads to the ServiceAccount of the application controller only if a project allows that much. If the projects allow only some namespaces, it leads to what can be reached there, and if they allow nothing in this cluster that gives more permissions, there is no step. All projects count together, because a global project can add to the others. Where a project allows everything, as the one named `default` does until somebody changes it, the paths stay as they were.
- Whoever may write Applications in another namespace than that of Argo CD gets the step too if a project takes them from there. Before, there was only a warning. Whether Argo CD itself is set to do so is not known, and the note of the step says that.

### Changed

- Against a cluster in which Argo CD runs, `paths` and `who-can` now also list `appprojects.argoproj.io`. Without that permission there is a warning, and the projects count as open, as before.
- The note of the step `argocd-app` says which project allows it.

## 0.20.0 - 2026-12-28

### Added

- `paths` and `who-can` follow the stores of External Secrets, which can log in to a server that a store names with the token of its own ServiceAccount. Whoever may `create`, `patch` or `update` SecretStores, ClusterSecretStores, VaultDynamicSecrets or ClusterGenerators gets the step `secret-store` to that ServiceAccount. Up to version 2.15, the Helm chart of External Secrets gives this to everybody with the role `edit` or `admin` in a namespace, so there the lists of `paths` and `who-can` get longer.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects, by a rule that names them or their API group, and no running controller in the input takes them.

## 0.19.0 - 2026-12-27

### Added

- `paths` and `who-can` follow the Issuers and ClusterIssuers of cert-manager, which sends a Secret that they name to a server that they name. Whoever may `create`, `patch` or `update` them gets the step `cert-issuer` to the Secrets that cert-manager may read there: with Issuers those of their namespace, with ClusterIssuers those of the namespace that cert-manager is set to. If RBAC lets cert-manager make a token of a ServiceAccount there, the step leads to that one too. `paths --to data-loss` and `--with` follow the step as well.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects, by a rule that names them or their API group, and no running controller in the input that may read Secrets takes them.

## 0.18.1 - 2026-12-27

### Fixed

- `paths` and `who-can` no longer warn that the server of Argo CD can write Argo Workflows without a running controller for them. The installer of Argo CD gives its server that permission, so every default installation had the warning where there is no Argo Workflows.

## 0.18.0 - 2026-12-27

### Added

- `paths` and `who-can` follow the objects from which Argo Workflows and Tekton start pods. Whoever may `create` Workflows, CronWorkflows, TaskRuns or PipelineRuns, or `patch` or `update` the first two, gets the step `run-workflow` to the ServiceAccounts of the namespace if a running controller takes the objects from there, as whoever may create pods there already did with `run-as`. A controller that is limited to one namespace counts only there. `paths --to data-loss` and `--with` follow the step too.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects where the input has no running controller for them. A rule for everything in `tekton.dev` counts for it, one for everything in `argoproj.io` does not, because Argo CD has that API group too.

## 0.17.0 - 2026-12-27

### Added

- `paths` and `who-can` follow the HelmReleases and Kustomizations of Flux. Whoever may `create`, `patch` or `update` them in a namespace that Flux watches, which is every one by default, or controls such a namespace, gets the step `flux-apply` to the ServiceAccount of the controller, which is `cluster-admin` in a default installation. If Flux is locked down with `--default-service-account`, the step leads to the ServiceAccounts of the namespace of the object instead. The installer of Flux adds these permissions to the roles `edit` and `admin`, so on a cluster with a default installation everybody who has one of them is listed. `paths --to data-loss` and `--with` follow the step too.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects, by a rule that names them or their API group, and the input has no running controller of Flux for them.

### Fixed

- The entries for 0.14.0, 0.15.0 and 0.16.0 said that `--strict` can fail on their new warnings. It cannot: only `audit` has that option, and these warnings are in `paths` and `who-can`.

## 0.16.0 - 2026-12-27

### Added

- `paths` and `who-can` follow the Applications of Argo CD. Whoever may `create`, `patch` or `update` Applications or ApplicationSets in the namespace of a running application controller gets the step `argocd-app` to the ServiceAccount of that controller, which may do everything in a default installation. A project (AppProject) can forbid it. The tool does not read projects, so the note of the step says so. `paths --to data-loss` and `--with` follow it too, so they can list more than before.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects, by a rule that names them or their API group, and the input has no running controller of Argo CD, or only one in another namespace.

## 0.15.0 - 2026-12-26

### Added

- `paths` and `who-can` follow the hooks of Velero. Whoever may `create`, `patch` or `update` Backups, Restores or Schedules in the namespace of a running Velero server gets the step `velero-hook` to the ServiceAccount of that server, if that one may create `pods/exec`, or pods for a Restore. In a default installation it is `cluster-admin`. `paths --to data-loss` and `--with` follow it too, so they can list more than before.

### Changed

- `paths` and `who-can` have a new warning if somebody may write these objects in a namespace where the input has no running Velero server.

## 0.14.0 - 2026-12-26

### Added

- `paths --to data-loss` counts a copy in a Velero backup as a backup of a claim, if the cluster has a completed PodVolumeBackup or DataUpload of that very claim. As with a snapshot, it saves the data only from those who cannot destroy it too: by a DeleteBackupRequest, a ConfigMap for the data mover, a Backup, Restore or Schedule, whose hooks run commands and which say when a backup expires, the Secret for the storage or the one with the password, a pod or a command in the namespace of Velero, that namespace itself, or the records of the copies. A location that is `ReadOnly` is taken into account. The step names the backup and its day. Only the backups in the namespace `velero` count, or in the one that the new flag `--velero-namespace` names. Backups that only have snapshots of volumes do not count, and a warning names them.

### Changed

- Against a cluster, `paths --to data-loss` and `--to pvc:...` also need `list` on backups, backupstoragelocations, podvolumebackups and datauploads of `velero.io`. Without it there is a new warning in a cluster that has Velero, until the ClusterRole has the rule from the README. A cluster without Velero needs no new rule and gives no new warning.
- The warning about backups that are not looked at has another text, as it no longer names Velero.

## 0.13.1 - 2026-12-26

### Fixed

- `paths --to data-loss` no longer says that a right to delete VolumeSnapshotContents, or that type, is enough to destroy a snapshot. The snapshot controller keeps the stored snapshot until its VolumeSnapshot is deleted. It still counts for a content that no VolumeSnapshot is bound to, or whose VolumeSnapshot is being deleted.

## 0.13.0 - 2026-12-26

### Added

- `paths --to data-loss` shows for each PersistentVolumeClaim who can destroy its data for good, over any number of steps: by deleting the claim, its namespace or its StatefulSet, by changing the volume or making another one for the same disk, or by overwriting it from a pod. `--to pvc:<namespace>/<name>` asks about one claim. A volume that is kept (`Retain`) and a snapshot count as safe only from those who cannot change that. Works with files, a cluster and `--with`, which also shows the workloads that can write to a claim only since the change. Backups outside the cluster's snapshots, such as those of Velero, are not looked at.
- Against a cluster, these goals need `list` on persistentvolumeclaims, persistentvolumes and volumesnapshotcontents. Nothing else asks for them.

## 0.12.1 - 2026-12-26

### Fixed

- Against a cluster, `paths` and `who-can` no longer lead over a pod or Job that has finished. Its token is no longer on the node, and no command runs in it. Such false ways were there since 0.4.0. With `paths --with`, a new Job for the same ServiceAccount can therefore add a path.

## 0.12.0 - 2026-12-25

### Changed

- Against a cluster, `paths`, `who-can` and `audit --all-subjects` leave out the users and groups that EKS makes for itself, such as `eks:node-manager` and `eks:addon-manager`, as they do with those of Kubernetes. One that has another binding, or a binding to another role, than EKS gives it is shown. So is a way over such an identity, and `paths user:eks:node-manager` shows where it gets. Nothing changes for the files of `-f` and for `paths --with`.
- An entry of `--exceptions` for one of these identities now matches no finding in `audit -A --all-subjects` against a cluster. That is a warning, so `--strict` fails until the entry is removed.

## 0.11.2 - 2026-12-25

### Fixed

- A trust policy that names a role by its ID (`AROA...`) is followed, if the JSON of the Terraform state or of `aws iam` has the ID of that role. AWS shows the ID for a while after the role was made, and Terraform keeps it in its state. Before, AG007, AG009 and `paths` missed such a way.

## 0.11.1 - 2026-12-25

### Fixed

- `paths` no longer shows a way from a role of Pod Identity to a role that does not allow `sts:TagSession`. AWS refuses that step, unless the association turns the session tags off. If the files do not tell, the way is still shown.

### Changed

- The warning of `audit` about a role that does not allow `sts:TagSession` says "AG007 and AG009 do not follow it" instead of "not followed", because `paths` can show that way.

## 0.11.0 - 2026-12-25

On EKS, `paths` can show more with this version, and a change that passed `paths --with` can fail: see below.

### Added

- `paths` shows who can let itself into an EKS cluster as its administrator. `edit-aws-auth`: whoever may change ConfigMaps in `kube-system`, or controls that namespace, can change `aws-auth`. `grant-access`: an IAM role that administers AWS can make an access entry, so a pod with such a role gets to `cluster-admin` and not only to `aws-admin`.
- `paths --to aws-admin` also lists the IAM roles themselves that a pod or a role with access to the cluster gets, with the step `iam-policy`.

## 0.10.0 - 2026-12-24

If your files have EKS access entries or the ConfigMap `aws-auth`, `paths` can show more with this version, and a change that passed `paths --with` can fail: see below.

### Added

- `paths` follows IAM roles and users into an EKS cluster: by access entries and access policies in `--iam-dir`, and by the ConfigMap `aws-auth` in `-f`, `--with` or `--iam-dir`. It shows pods that get to a goal with their IAM role, and roles outside of the cluster that do, such as that of a CI system. A change of `aws-auth` that adds a path makes `paths --with` exit with 2.
- `paths --eks-cluster` names the cluster if the access entries are for several. Without it, that is an error.
- `iamrole:<name>` and `iamuser:<name>` as subjects of `paths`. Of several roles with the same name, all but the first have the number of their AWS account in front.

## 0.9.0 - 2026-12-24

A change that passed `paths --with` can fail with this version, and on clusters of kubeadm, k3s or RKE2 AG008 can report more: see below.

### Changed

- `paths --with` also shows pods that reach a goal only with the change, although their ServiceAccount did before: under `added for pods` in the table and `addedForPods` in JSON and YAML. The exit code is 2 for them too, so a change that passed can fail: one with a new workload that runs as a ServiceAccount with a path. A new version of a workload that reached the goal already still passes.

### Fixed

- A projected token counts as one for the API server also with the audience that kubeadm, k3s and RKE2 use, such as `https://kubernetes.default.svc.cluster.local`. Before, a pod that turned automounting off and projected such a token was taken for one without a token, by AG008 too.

## 0.8.0 - 2026-12-24

Update if `audit -f` or the Action is a gate for you: before this version, a manifest could hide a grant from it, see "Fixed". An audit that passed can fail now, because it sees such grants.

### Added

- `paths --with` shows which paths a change would add or remove before it is applied. It takes manifests and lays them over the cluster, or over the files of `-f`, in memory. The exit code is 2 if the change adds a path, so it can gate a pull request. Without `--with`, `paths` works as before.

### Fixed

- Objects in the `items` of an object whose kind does not end in `List` are read. `kubectl apply` creates them, but `-f` skipped them without a warning, so a manifest could hide a grant from every command.
- If the files define a ClusterRole more than once, or a default one of Kubernetes again, an aggregated ClusterRole can select it by the labels of all definitions together, as `kubectl apply` merges them.
- A Pod, ServiceAccount or list without `apiVersion` is read too, as `kubectl` does.

## 0.7.0 - 2026-12-23

An audit that passed can fail with this version, because it reports permissions that no rule knew before. To accept the known ones, use `--baseline` or `--exceptions`.

### Added

- AG011 (critical): `nodes/proxy`, the API of the kubelet. `get` is enough to run commands in every container of a node, also when it was meant for metrics.
- AG012 (critical): approving client certificates for the API server, which takes `update` or `patch` on `certificatesigningrequests/approval` and `approve` on a signer for client certificates, or on every signer.
- AG013 (high): changing or deleting nodes.
- These three count for AG008 and AG010 like AG001 to AG006, and `suggest` removes what they flag. It keeps `approve` on signers of your own. `paths` and `who-can` do not follow them.

### Changed

- AG004 also reports writes to mutating and validating admission policies and their bindings, and `explain` shows them as the escalation path `admission-control`. The title of AG004 changed for it.

## 0.6.0 - 2026-12-23

### Added

- `audit`, `explain` and `suggest` take `--rules`, a YAML file with rules of your own. A rule names permissions, such as `create` on `applications.argoproj.io`, and reports whoever holds one of them, with your title, severity and advice. Baselines, exceptions and SARIF work for them as for the built-in rules, and those with the severity `high` or `critical` count for AG008 and AG010. The Action has the input `rules`.
- `who-can` and `paths` know the types `limitranges`, `resourcequotas`, `podtemplates`, `bindings` and `componentstatuses`, so there is no warning about them any more.

## 0.5.0 - 2026-12-22

### Added

- `audit --exceptions` takes a YAML file with findings that are accepted, each with a reason and, if you want, a last day. A finding is left out only as long as its grants stay what was accepted. An exception that has expired, no longer fits or matches nothing is a warning. The Action has the input `exceptions`.

### Fixed

- AG007 and AG009 now report every statement of a role that is reached through another role. Several statements about the same action in one policy were reported as one, so `--baseline` did not see a wider one that was added.
- A list in an IAM policy whose entry holds a comma or a space is no longer written like a list of several entries, which `--baseline` took for the same policy. Fingerprints change only for findings with such an entry or with the statements above.

## 0.4.0 - 2026-12-22

### Added

- `paths` and `who-can` follow a privileged pod to its node and to the ServiceAccounts and IAM roles of the other pods there. That is open to whoever can run pods in a namespace or add ephemeral containers to those there, unless Pod Security forbids privileged pods and the subject cannot change the label of the namespace, to whoever gets into a pod that has access to its node, and to such a pod itself. They find more paths than before.
- For this they also ask for `list` on namespaces. It is optional: without it there is a warning, and the steps that Pod Security could forbid say so.
- `audit` does not follow this step, so its verdicts and exit codes stay as they are. With the table output it says so in a note on stderr.

## 0.3.1 - 2026-12-22

### Fixed

- AG007 reported the target role of a Pod Identity association, or another further role, although its trust policy pins the cluster and the namespace by `aws:RequestTag/...`, as the documentation of EKS shows it. AWS refuses other namespaces there, which a run on a real cluster confirmed. The finding stays when the session has no session tags, because its caller can choose them. If the files do not tell whether the tags are on, it is now a warning.

## 0.3.0 - 2026-12-22

### Added

- `paths`: how an identity gets to cluster-admin, to every Secret, to administrator access in AWS or to another subject, over any number of steps, with the grant behind each step. `paths --to` answers the reverse, who reaches it.
- `who-can`: who has a permission, and who can get to it over other identities.
- `audit --baseline`: leaves out the findings of an earlier audit, so only new or more severe ones fail the run.
- The evidence of AG007 and AG009 has the resources and conditions of the IAM statement, the `Deny` statements next to it and the trust policy of the role in JSON and YAML.
- `suggest --iam-dir`: with the IAM files, `suggest` also removes the pod and workload access that AG010 flags because of the AWS role of another ServiceAccount. In 0.2.2 it kept that access, and the entry below that rebinding leaves no finding was wrong for it. Without `--iam-dir` the notes say that those roles were not checked, and a bound ServiceAccount is a warning.
- A warning when a Pod Identity association has a `target_role_arn` that is not statically known, is known only after apply, names no role of `--iam-dir`, or could also be a powerful role of another directory. The pod gets the credentials of that role, and before it was left out without a word. With `--strict` the warning makes the exit code 1 where it was 0.
- A target role that trusts its whole account is followed also when the files do not show the policy that allows the step, because the association proves it. An audit can therefore fail where it passed.

### Changed

- The SARIF fingerprint of AG007 and AG009 includes the trust policies, the resources, the conditions and the `Deny` statements next to it, so a dismissed alert no longer hides a widened statement. GitHub opens the alerts of these two rules once more. The key is now `agentguard/v3`.

### Fixed

- AG010 and the escalation path `run-as` missed `patch` and `update` limited by `resourceNames`. A change of one named Deployment, StatefulSet, DaemonSet, ReplicaSet, ReplicationController or CronJob is enough to run a pod as another ServiceAccount. An audit can therefore fail where it passed.
- AG010 and `run-as` missed `create` together with `patch` on a named pod or Job. Server-side apply creates the object with these two, with any ServiceAccount.
- `suggest` for a group no longer removes workload access only because the members of the group have the permissions of the group itself.
- AG010 and `run-as` no longer count `patch` and `update` on Jobs, because the API server refuses to change their pod template.
- `patch` and `update` on pods can replace the image and not the ServiceAccount. AG010 now says so, and `explain` shows them as the path `exec-into` and not as `run-as`.
- In SARIF the rule AG010 has the score of a critical one, so GitHub no longer shows its CRITICAL results as high. It shows the HIGH ones as critical too, because the score belongs to the rule.
- An audit in which very many ServiceAccounts can run pods in each other's place is much faster.

## 0.2.2 - 2026-12-21

### Added

- AG010 (HIGH or CRITICAL): creating or changing pods or workloads where another ServiceAccount has an AG001-AG007 or AG009 finding that the subject lacks. A pod can run as any ServiceAccount of its namespace, so before such an agent passed a gate while its blast radius was CRITICAL. The finding has the severity of the highest finding it reaches, so `--fail-on critical` catches an agent that can run pods as an AWS administrator. Creating pods without such a gain is still no finding. An audit can therefore fail where it passed.
- `suggest` also removes the pod and workload access that AG010 flags, so rebinding to its roles still leaves no finding.

## 0.2.1 - 2026-12-21

### Added

- A warning when an audit of one namespace leaves out AG007 or AG009 findings of ServiceAccounts in other namespaces. Such a role is reported for its ServiceAccount, not on its own, so before it was left out without a word. This includes a live audit without `-A`, which covers the namespace of the kubeconfig. With `--strict` the warning makes the exit code 1 where it was 0.

## 0.2.0 - 2026-12-20

### Added

- AG009 (CRITICAL): an IAM role that has administrator access, or can give it to itself, is a finding whatever its trust policy says. Before, a role with `AdministratorAccess` behind a trust policy that names one ServiceAccount had no finding at all. An audit with `--iam-dir` can therefore fail where it passed.
- `explain` lists the IAM roles of a ServiceAccount and says which of them were not assessed, and why. In JSON and YAML that is the new list `iamRoles`.
- The summary line of `audit` says how many subjects were skipped only because they do not look like an agent, and points to `--all-subjects`.
- A warning when an IAM action that leads to administrator access is allowed with a `Resource` or a condition value that only Terraform knows. With `--strict` it makes the exit code 1 where it was 0.
- AG007 and AG009 follow `sts:AssumeRole` from the role of a pod to the next roles, over any number of steps, and name the way: `can assume IAM role deployer, through agent`. A role on the way that `--iam-dir` does not contain is a warning. A session from EKS Pod Identity is followed only to roles whose trust policy allows `sts:TagSession`, because AWS refuses the others, unless the association may turn the session tags off.
- All AWS managed policies are known and audited by their content. Before, only three were, and each of the others was a warning. Ordinary EKS Terraform now passes `--strict`, and a policy that allows `iam:PassRole`, such as `AmazonEKSComputePolicy`, is a finding.
- `each.key` and `each.value` are resolved in the `policy_arn` of an attachment when `for_each` is a literal map or `toset` of a literal list.

### Changed

- AG007 no longer reports a policy that only users or groups have: no pod gets their permissions.
- `explain` prints `no rule matched, which is not proof of safety` in place of the blast radius `LOW`. In JSON and YAML `blastRadius` is still `LOW`.
- The warnings about IAM roles that were not evaluated name AG009 too.
- **Breaking:** the GitHub Action moved to the root of the repository. Change `uses: alexremn/kubectl-agentguard/action@v0.1.0` to `uses: alexremn/kubectl-agentguard@v0.2.0`. Workflows that stay on v0.1.0 keep working, but a Dependabot update keeps the old path, which later releases do not have.

### Documentation

- The README says which IAM permissions are not assessed, lists more RBAC permissions that no rule covers, and says in the quick start that `audit -A` audits only subjects that look like an agent.

## 0.1.0 - 2026-12-19

First release.
