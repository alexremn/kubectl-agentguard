# kubectl-agentguard

Audit Kubernetes RBAC and EKS IAM for what a prompt-injected or buggy AI agent could do with the permissions it holds.

`kubectl agentguard` reads ServiceAccounts, roles, bindings and workloads, from a cluster or from local manifests, and reports grants that let an identity read Secrets, run commands in pods, escalate its own privileges or delete stateful resources. It explains where a permission comes from, shows who gets to it or to an administrator in Kubernetes and AWS over several steps, and proposes a narrower role.

What it is:

- A static audit of declared permissions, with fifteen rules (AG001-AG015).
- Read-only. Against a cluster it sends `list` requests, and for the question about data loss it asks the API server which resources it serves. It sends nothing else, and it never reads Secrets.
- One binary that runs as a `kubectl` plugin, on its own, or as a GitHub Action.

What it is not:

- It does not watch a cluster, and it does not know which permissions a workload really uses.
- It does not block or change anything. `suggest` prints a proposal; you decide whether to apply it.
- It does not find every dangerous permission, and of IAM it knows only what makes an administrator or hands out roles. Access to data, such as S3, Secrets Manager or RDS, is not assessed. Read [Limits](#limits) before you rely on a clean result.

Status: v0.26.0 is the latest release. [CHANGELOG.md](CHANGELOG.md) says what changed.

![audit, explain and suggest on the examples](docs/demo.gif)

## Install

```sh
# Homebrew
brew install alexremn/tap/kubectl-agentguard

# krew, from the index of this project
kubectl krew index add alexremn https://github.com/alexremn/krew-plugins.git
kubectl krew install alexremn/agentguard

# Go 1.27 or later; a binary built this way reports its version as "dev"
go install github.com/alexremn/kubectl-agentguard/cmd/kubectl-agentguard@latest
```

A release also carries static binaries for Linux, macOS and Windows (amd64 and arm64), SBOMs, and a `checksums.txt` signed with cosign. Unpack an archive and put `kubectl-agentguard` on your `PATH`. To check where an archive was built:

```sh
gh attestation verify kubectl-agentguard_linux_amd64.tar.gz --repo alexremn/kubectl-agentguard
```

From source, with Docker and `make` and without Go:

```sh
git clone https://github.com/alexremn/kubectl-agentguard
cd kubectl-agentguard
make build
export PATH="$PWD/bin:$PATH"
kubectl agentguard version
```

`kubectl` finds any `kubectl-agentguard` on the `PATH` as a plugin, so `kubectl agentguard ...` and `kubectl-agentguard ...` are the same command.

## Quick start

No cluster is needed. [examples/vulnerable-agent.yaml](examples/vulnerable-agent.yaml) breaks, together with the IAM policies in `examples/iam`, every rule at least once:

```sh
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects
```

The output, with some rows left out (all of it is in [examples/expected/audit.txt](examples/expected/audit.txt)):

```
SEVERITY  RULE   SUBJECT                                         SCOPE   FINDING
CRITICAL  AG009  ServiceAccount/agents/ag009-aws-admin-agent     -       can assume IAM role ag009-aws-admin-agent: policy arn:aws:iam::aws:policy/AdministratorAccess allows *, which is or leads to administrator access (role trust policy: pod-identity)
CRITICAL  AG002  ServiceAccount/agents/ai-agent                  agents  can use pods/exec and read Secrets: create on pods/exec in namespace agents, through RoleBinding/agents/ag002-exec-into-pods to Role/agents/ag002-exec-into-pods
[...]
CRITICAL  AG010  ServiceAccount/agents/deploy-agent              agents  can run pods as ServiceAccount/agents/ag009-aws-admin-agent and so get its AG009 (and 8 more ServiceAccounts): create, patch on deployments (API group apps) in namespace agents, through RoleBinding/agents/ag010-deploy-anything to Role/agents/ag010-deploy-anything
[...]
HIGH      AG007  ServiceAccount/agents/ag007-pod-identity-agent  -       can assume IAM role ag007-pod-identity-agent: policy aws_iam_role_policy.ag007_pod_identity (statement ProvisionAgents) allows eks:CreatePodIdentityAssociation, iam:PassRole without a condition on eks-cluster-name, kubernetes-namespace (role trust policy: pod-identity)
HIGH      AG005  ServiceAccount/agents/ai-agent                  agents  can read Secrets without a name restriction: get, list on secrets in namespace agents, through RoleBinding/agents/ag005-read-every-secret to Role/agents/ag005-read-every-secret
[...]
MEDIUM    AG008  ServiceAccount/agents/ai-agent                  -       its token is mounted into Deployment/agents/ag008-mounts-the-token, which gives it the permissions behind AG002, AG005; whether a workload uses the token cannot be determined statically

15 findings (9 critical, 5 high, 1 medium, 0 low) in 10 of 10 audited subjects; 0 subjects skipped
```

The exit code is 2, because there are findings. The same agent with only what it needs passes with exit code 0:

```sh
kubectl agentguard audit -f examples/fixed-agent.yaml --all-subjects
```

```
No findings in 1 audited subject; 0 subjects skipped
```

Against the cluster of your current kubeconfig context:

```sh
kubectl agentguard audit -A                  # only the subjects that look like an agent or automation
kubectl agentguard audit -A --all-subjects   # everything
```

Without `--all-subjects` a ServiceAccount called `web` is skipped, also when it is bound to `cluster-admin`. The last line of the output says how many subjects were skipped for their name. See [Which subjects are audited](#which-subjects-are-audited).

## Commands

### audit

Reports every finding for the selected subjects.

| Flag | Meaning |
|---|---|
| `-f`, `--filename` | Manifest file or directory to read instead of a cluster. Repeatable; `-` is standard input. |
| `-n`, `--namespace` | Audit one namespace. See [Which subjects are audited](#which-subjects-are-audited). |
| `-A`, `--all-namespaces` | Audit every namespace. Wins over `-n`; the default with `-f`. |
| `--all-subjects` | Audit every subject, not only those that look like an agent or automation. Against a cluster, most identities of the components of Kubernetes and EKS themselves are skipped; those that an installer such as kubeadm binds itself are reported. |
| `--agent-label` | Audit the ServiceAccounts that match a label selector, or whose workloads do. |
| `--subject` | Audit only this subject. Repeatable. |
| `--iam-dir` | Directory with Terraform or JSON IAM policies, for AG007 and AG009. |
| `--rules` | YAML file with rules of your own, to check besides the built-in ones. See [Your own rules](#your-own-rules). |
| `--fail-on` | Lowest severity that makes the exit code 2: `low` (default), `medium`, `high`, `critical`. Findings below it are still printed. |
| `--baseline` | Output of an earlier `audit -o json`. Its findings are left out, so only new ones are reported and fail the run. See [A baseline](#a-baseline). |
| `--exceptions` | YAML file with findings that are accepted, each with a reason. They are left out as long as their grants stay the same. See [Exceptions](#exceptions). |
| `--strict` | Exit with 1 when there is a warning, which means that some input could not be audited or an exception does not hold. |
| `-o`, `--output` | `table` (default), `json`, `yaml`, `sarif`. |

`--subject`, `--agent-label` and `--all-subjects` exclude each other.

#### A baseline

```sh
kubectl agentguard audit -f manifests/ --all-subjects -o json > baseline.json || [ $? -eq 2 ]
kubectl agentguard audit -f manifests/ --all-subjects --baseline baseline.json
```

A finding is known when the baseline has the same rule and subject with the same grants, and at least the same severity. A grant that became wider is a new finding, also when it is the `Resource` or a condition of an IAM statement, a `Deny` of the same policy, or the trust policy of the role or of one that leads to it (a value that only Terraform knows is not seen, except a reference to a role), and so is one that now reaches more severe power. An AG010 that reaches one more ServiceAccount without a higher severity is not, but the finding that this ServiceAccount has itself is new. Use `--all-subjects`, so that it is audited. Standard error says how many findings were left out. The output of a run with `--baseline` has only the new ones, so do not use it as the next baseline. In a gate, take the file from the target branch: whoever can change it can hide a finding.

#### Exceptions

A baseline hides what was there before. An exception says why one finding is accepted, and for how long:

```yaml
exceptions:
- rule: AG006
  subject: agents/cleanup
  reason: The nightly job deletes the volumes of closed test environments.
  grants: g1-db13f40ba03cb8e66ac2e0dd54d20daf
  expires: 2099-12-31
```

```sh
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects --exceptions examples/exceptions.yaml
```

- `rule`, `subject` and `reason` are required. The subject is written as in [Subjects](#subjects) or as a finding shows it, such as `IAMRole/deployer`.
- `grants` is a code for the grants that were accepted and the severity of the finding. Leave it out at first: the finding stays, and a warning gives the code for the present grants. When a grant becomes wider, or changes in any other way that a [baseline](#a-baseline) sees, the code no longer fits and the finding is back. A new version of the tool can also change it. An accepted AG010 also covers one more ServiceAccount of the same severity that the subject can run pods as. That ServiceAccount has a finding of its own, so use `--all-subjects`.
- `expires` is optional: the last day, in UTC, on which the exception holds. After it the finding is back, unless a baseline has it.

Every accepted finding is printed on standard error with its reason, and is in the list `accepted` of the JSON and YAML output. SARIF does not have it. An exception that has expired, that no longer fits or that matches no finding is a warning, so `--strict` fails on it. There is no warning when the rule or the subject was not audited in this run. A ServiceAccount that is gone or misspelt is only noticed with `--all-subjects`, and a user or group only without `-n` too. Whatever is wrong with the file, such as a misspelt field or a missing reason, is an error. The code depends on the input, so use the same `-f` and `--iam-dir` as in the run that printed it. Exceptions are applied before a baseline.

Whoever can change the file can hide a finding. In a gate, take it from the target branch, or list it in `CODEOWNERS` and require the review of code owners in the branch protection.

### explain

```sh
kubectl agentguard explain agents/ai-agent -f examples/vulnerable-agent.yaml
```

Shows one subject: its workloads, the chain from subject to binding to role, its effective permissions including those inherited from groups, its escalation paths, its blast radius and its findings. From the output of this command:

```
Subject:       ServiceAccount/agents/ai-agent
Blast radius:  CRITICAL

[...]

Bindings:
  ServiceAccount/agents/ai-agent -> RoleBinding/agents/ag002-exec-into-pods -> Role/agents/ag002-exec-into-pods  (scope agents)
  ServiceAccount/agents/ai-agent -> RoleBinding/agents/ag005-read-every-secret -> Role/agents/ag005-read-every-secret  (scope agents)

[...]

Escalation paths:
  exec-into: can run commands in pods in namespace agents and use their ServiceAccount tokens
    through RoleBinding/agents/ag002-exec-into-pods -> Role/agents/ag002-exec-into-pods  (scope agents)
    reaches ServiceAccount/agents/cleanup (HIGH)
    reaches ServiceAccount/agents/debug-agent (CRITICAL)
    reaches ServiceAccount/agents/gitops-bot (CRITICAL)
    reaches ServiceAccount/agents/ops-agent (CRITICAL)
```

The blast radius is the highest of three things: the severity of the subject's findings, MEDIUM if it has any escalation path, and the highest finding, from HIGH up and other than AG008, of the ServiceAccounts that those paths reach in one step.

A subject without any of these gets no level but the line `no rule matched, which is not proof of safety`. In JSON and YAML its `blastRadius` is `LOW`, which means the same: nothing matched, not that the subject is harmless. For a ServiceAccount with an IAM role there is a line `IAM role:` that says whether the role was checked for AG007 and AG009, or why not; in JSON and YAML that is `iamRoles`.

Flags: `-f`, `--iam-dir`, `--rules`, `-o table|json|yaml`.

### paths

```sh
kubectl agentguard paths agents/ai-agent -f examples/vulnerable-agent.yaml --iam-dir examples/iam
kubectl agentguard paths --to cluster-admin
```

Shows how an identity gets to more power over any number of steps, with the grant behind each step. With a subject it shows what that one reaches, with `--to` who reaches a goal, with both only that. From the output of the first command:

```
aws-admin: reached by 1 of 1 subject
  ServiceAccount/agents/ai-agent, 2 steps
    1. exec-into -> ServiceAccount/agents/ag009-aws-admin-agent: create on pods/exec in namespace agents, through [...]
    2. iam-role -> aws-admin: policy arn:aws:iam::aws:policy/AdministratorAccess allows *, which is or leads to [...]
```

| Goal | Meaning |
|---|---|
| `cluster-admin` | Full control of the cluster. |
| `secrets` | Reading every Secret, or those of `kube-system`, also by running a pod that mounts them or [through cert-manager](#through-cert-manager). |
| `aws-admin` | An IAM role with a policy that AG009 looks for, its own or one that it can assume. Needs `--iam-dir`. |
| `data-loss` | Destroying the data of a PersistentVolumeClaim for good, for each claim, and for each volume that is left without its claim. See [Losing data](#losing-data). |
| `pvc:<namespace>/<name>` | The same for one claim. |
| `pv:<name>` | The same for one volume whose claim is gone. |
| a subject | Acting as it, written as in [Subjects](#subjects). |

The steps are running a pod as a ServiceAccount, getting into its pods, minting its token, a privileged pod, impersonation, `bind` and `escalate`, mutating admission webhooks, full control of a namespace, [the hooks of Velero](#through-velero), [the Applications of Argo CD](#through-argo-cd), [the HelmReleases and Kustomizations of Flux](#through-flux), [the pods of Argo Workflows and Tekton](#through-argo-workflows-and-tekton), [the Issuers of cert-manager](#through-cert-manager), [the stores of External Secrets](#through-external-secrets), [the objects of Crossplane](#through-crossplane), IAM roles, and on EKS [the way from an IAM role into the cluster](#from-aws-into-the-cluster). Impersonation gives no credentials, so it does not lead on to the IAM role of a ServiceAccount or to a second impersonation. Without `--to`, the goals are the first three. Only a shortest path for each subject and goal is shown. In a cluster the whole cluster is read, also with `-n`, because a path can lead through any namespace. No path is not proof of safety: see [Limits](#limits).

#### From AWS into the cluster

```sh
kubectl agentguard paths --to cluster-admin -f examples/eks/aws-auth.yaml -f examples/vulnerable-agent.yaml --iam-dir examples/eks
```

On EKS, an IAM role can have power in the cluster too. A pod with such a role gets it, whatever RBAC says about its ServiceAccount, and so does a CI system or a person in AWS:

```
  ServiceAccount/agents/cleanup, 2 steps
    1. iam-role -> IAMRole/cleanup: Pod Identity association with IAM role cleanup
    2. eks-access -> cluster-admin: group system:masters, through aws-auth
```

`paths` follows the IAM roles and users that have an access entry or a line in the ConfigMap `aws-auth`, and the roles that can assume those. `iamrole:<name>` and `iamuser:<name>` name one, also after `--to`.

- Access entries and their access policies come from `--iam-dir`: from Terraform (`aws_eks_access_entry`, `aws_eks_access_policy_association`), the JSON of a plan, or the output of `aws eks describe-access-entry` and `aws eks list-associated-access-policies`. For entries that a module makes, give the plan.
- `aws-auth` comes from the manifests of `-f` and `--with`, or as JSON from `--iam-dir`: `kubectl get configmap aws-auth -n kube-system -o json > iam/aws-auth.json`. It is not read from the cluster, so that the audit needs no permission for ConfigMaps.
- The permissions of the access policies are those of the EKS user guide, as of the date in `pkg/eks/access_policies.json`. A policy that is not in the list is a warning.
- If the access entries are for several clusters, name one with `--eks-cluster`. That also leaves out the Pod Identity associations of the others. An entry or association whose cluster is not statically known counts for each.
- Roles of the same name in several accounts are told apart: the first one goes by its name, the others have their account in front, `iamrole:<account>:<name>`. With `--with`, a role of an account that is new next to such a name is a new one, so a change that lets it in adds a path. If the account of a role is not known, as in Terraform code, it can be any of them.
- With a username or group such as `{{SessionName}}`, whoever gets the role chooses the name, so the role leads to every user or group in the input that fits, and to `system:masters` if that does. For a role of IAM Identity Center, AWS sets that name, so it holds only for that person.
- A pod with a role from Pod Identity goes on to another role only if that one allows `sts:TagSession`, as for [AG007 and AG009](#ag007-what-counts-as-a-condition). If the files do not tell whether the association turns the session tags off, `paths` shows the way, unlike those rules. A way that begins at a role is taken to begin without tags, unless the trust policy of that role lets in nobody but Pod Identity.
- Whoever can change who gets in gets in too:
  - `edit-aws-auth`: with `update` or `patch` on ConfigMaps in `kube-system`, or `delete` and `create`, one can write oneself into `aws-auth`. So can whoever controls that namespace. `create` alone does not count, because a cluster that reads `aws-auth` has one. The tool does not know whether the cluster still reads it, and the step says so. It is only there if the input shows a cluster of EKS: by `aws-auth`, an access entry, a Pod Identity association, a ServiceAccount with an IAM role, or the ServiceAccount `kube-system/aws-node`.
  - `grant-access`: an IAM role with a policy that AG009 looks for can make an access entry for itself, or become an administrator who can. Such a role is listed only if a pod or one of the roles above gets it, and in the second case also when no pod could, so that `audit` does not report it. `iam-policy` is its step to `aws-admin`.
- If a role has both an access entry and a line in `aws-auth`, both count.

#### Through Velero

A [Velero](https://velero.io) Backup can name commands that Velero runs in pods, its hooks. A Schedule makes Backups, and a Restore starts pods with the containers that it names. Velero does this with its own permissions, not with those of whoever wrote the object, and its installer makes it `cluster-admin`. So whoever may `create`, `patch` or `update` Backups, Schedules or Restores in the namespace of Velero gets the step `velero-hook`:

```
  ServiceAccount/agents/backup-agent, 2 steps
    1. velero-hook -> ServiceAccount/velero/velero: create on backups (API group velero.io) in namespace velero, through [...]
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through [...]
```

- The step leads to the ServiceAccount of Velero if that one may create `pods/exec`, or pods for a Restore. If it may not do so in its own namespace, a hook gets only into the pods of others, not to all that Velero may do. The note of the step says so.
- The server of Velero is known by its command, `velero server`, which the installer and the Helm chart give it. A container without a command counts if its image is named `velero` and its first argument is `server`. If somebody may write these objects in a namespace where the input has no such workload, there is a warning, because then it is not known what the hooks reach. For whoever may write them in every namespace, there is one only if no such workload is known at all, and a rule for all resources of all API groups gives none.
- Commands in the annotations of a pod are not followed: whoever may change the pod gets into that one anyway. Nor is it looked at whether a namespace is left out of backups by its label.

To let somebody make backups without this, let them ask for one in another way than by writing a Backup, or check the hooks with an admission policy.

#### Through Argo CD

[Argo CD](https://argo-cd.readthedocs.io) deploys what an Application names, and an ApplicationSet makes Applications. Its application controller does this with its own permissions, not with those of whoever wrote the object, and the default installation gives it everything. So whoever may `create`, `patch` or `update` Applications or ApplicationSets in the namespace of Argo CD gets the step `argocd-app` to the ServiceAccount of that controller:

```
  ServiceAccount/agents/deploy-agent, 2 steps
    1. argocd-app -> ServiceAccount/argocd/argocd-application-controller: create on applications (API group argoproj.io) in namespace argocd, through [...]
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through [...]
```

- The project (AppProject) of an Application can limit what it deploys and where to. In the namespace of Argo CD an Application can choose any project, so one that allows everything is enough, and the one named `default` does so until somebody changes it. The step leads to the ServiceAccount of the controller if a project allows the namespace of Argo CD, or a kind without a namespace that can give power over the cluster, such as a ClusterRoleBinding. If the projects allow only other namespaces, it leads to what somebody gets who may start pods there, and to full control of the namespace if they allow Roles or RoleBindings too. That includes the way [over a node](#over-a-node), unless Pod Security forbids privileged pods there. A pattern such as `team-*` also stands for a namespace that is not there yet, if the project allows Namespaces, because a new one has no label. If they allow nothing in this cluster that gives more permissions, there is no step.
- The projects count as open where they are not known: without the permission to list them, which gives a warning, and if the input has none named `default`, because Argo CD makes that one itself. So does whatever in a project the tool cannot tell for sure, such as a cluster that is given only by a name or a pattern with braces. A project in a file that does not name its namespace counts for every Argo CD, and with thousands of projects and namespaces, which would take too long to compare, there is a warning and they count as open. For whoever may write the projects too they are no limit. The notes of the step say what it depends on.
- If the controller may not start pods in its own namespace, an Application does not get all of its permissions. The step leads to its ServiceAccount also then, and the note of the step says so.
- The controller is known by its command, `argocd-application-controller`, which the installer, the Helm chart and the operator give it. If somebody may write these objects and no such workload is in the input, there is a warning. That is so too where Argo CD runs outside the cluster. An ApplicationSet needs a controller of its own, and whether that one runs is not looked at.
- Argo CD can take Applications from other namespaces, and these can name only a project that has their namespace in its `sourceNamespaces`. Whoever may write Applications in such a namespace gets the step to what these projects allow. Argo CD must be set to take them from there too, which the tool does not read, so the note of the step says that. If the projects are not known, there is one warning instead, which names all of these namespaces.
- Neither warning about who may write these objects is given for a rule that allows all resources without naming the API group `argoproj.io`. So the administrator of a single namespace, with `*` on everything there, is not in it, although Argo CD may take Applications from that namespace.
- The settings of Argo CD can allow more than a project says: global projects, which are in a ConfigMap, and clusters registered for one project, which are in Secrets. The tool reads neither. For Applications in the namespace of Argo CD it takes all projects together, so a global project hides nothing there. That can show more than there is, such as where one project allows everything in another cluster and a second one allows ConfigMaps in this one; the note of the step says then that it needs a global project. For those in other namespaces, and for such a cluster, a path can be missing.
- Not followed: writing only the projects, or the ConfigMaps and Secrets of Argo CD, an Application that deploys an object of another operator or another Application, deleting an Application, which can delete what it deployed, the accounts of Argo CD itself for its UI and API, and other clusters that it manages. If Argo CD is set to deploy as another ServiceAccount (`application.sync.impersonation.enabled`), the step shows more than an Application gets.

#### Through Flux

[Flux](https://fluxcd.io) deploys what a HelmRelease or a Kustomization names, from every namespace. In a default installation its controllers do this with their own permissions, which are `cluster-admin`, and not with those of whoever wrote the object. So whoever may `create`, `patch` or `update` HelmReleases or Kustomizations in any namespace, or controls one, gets the step `flux-apply` to the ServiceAccount of the controller:

```
  ServiceAccount/shop/deploy-agent, 2 steps
    1. flux-apply -> ServiceAccount/flux-system/helm-controller: create on helmreleases (API group helm.toolkit.fluxcd.io) in namespace shop, through [...]
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through [...]
```

The installer of Flux also adds these permissions to the roles `edit` and `admin` of Kubernetes, by the ClusterRole `flux-edit`. So on such a cluster everybody who has one of them in any namespace is listed.

- If Flux is [locked down](https://fluxcd.io/flux/installation/configuration/multitenancy/) with `--default-service-account`, it deploys only as a ServiceAccount from the namespace of the object, and the author can name any of them. The step then leads to those, and like impersonation it gives no credentials of them. The setting is read from the arguments of the controller. While one controller for such objects runs without it, the step to that one stays.
- A controller with `--watch-all-namespaces=false` takes objects only from its own namespace.
- Flux needs a source for what it deploys, such as a HelmRepository. The tool does not read sources: it shows the step also for those who cannot write one, because an object can use one that is there. The note of the step says so.
- If the controller may not start pods in its own namespace, an object does not get all of its permissions. The step leads to its ServiceAccount also then, and the note of the step says so.
- The controllers are known by their command, `helm-controller` and `kustomize-controller`, or by the name of the image if the container has no command, as the installer writes it. Their arguments are read as they are written, without the variables in them. If somebody may write these objects, by a rule that names them or their API group, and no such workload is in the input, there is a warning. If only one of the two is there, there is one for the objects of the other only if the rule names their type, because `flux-edit` allows also those that are not installed.
- After a step to a ServiceAccount of a Flux that is locked down, the way goes on as for somebody who acts as that one. Flux itself only applies objects, so a next step that needs another request, such as `exec-into` or `mint-token`, shows more than an object gets.
- Not followed: the Secrets and ConfigMaps that an object names for its values, which Flux reads in the namespace of the object with its own permissions, also when it is locked down; writing the sources, or what is in them, such as the Git repository; deleting an object, which can delete what it deployed; other clusters that Flux manages, or another way into this one, by a kubeconfig; the other controllers of Flux; and the FluxInstances of the Flux Operator. The labels by which a controller chooses its objects (`--watch-label-selector`) are not looked at, because the author writes them.

#### Through Argo Workflows and Tekton

[Argo Workflows](https://argo-workflows.readthedocs.io) and [Tekton](https://tekton.dev) start pods with the containers that an object describes, as the ServiceAccount of its namespace that it names. So whoever may write such an object can do what somebody who may create pods there can, also without that permission, and gets the step `run-workflow` to the ServiceAccounts of the namespace:

```
  ServiceAccount/shop/ai-agent, 2 steps
    1. run-workflow -> ServiceAccount/shop/deployer: create on workflows (API group argoproj.io) in namespace shop, through [...]
    2. full-control -> cluster-admin: * on * (API group *) cluster-wide, through [...]
```

- That is `create` on Workflows, CronWorkflows, TaskRuns and PipelineRuns, and `patch` or `update` on CronWorkflows and Workflows. For a change there must be one to change, and the note of the step says so. In Argo Workflows 4.1 a change of a Workflow that has ended starts nothing; other versions were not tried. Tekton refuses to change a run.
- As with a new pod, the step also leads to the Secrets and the PersistentVolumeClaims of the namespace.
- Both can be set to run only what is there already: Argo Workflows with `workflowRestrictions`, Tekton with `disable-inline-spec`. These settings are in ConfigMaps, which the tool does not read, so it shows the step also then, and the note of the step says so.
- A controller of Argo Workflows with `--namespaced`, or one of Tekton with `-namespace`, takes objects only from one namespace. Only the arguments are read, not the variables of the environment that can stand for them. If the namespace in them cannot be read, such as `$(NAMESPACE)`, the controller counts for every one.
- The controller of Argo Workflows is known by its command, `workflow-controller`, that of Tekton by its image or by the name of its container, `tekton-pipelines-controller`. If somebody may write these objects in a namespace from which no such workload takes them, there is a warning. For whoever may write them in every namespace, there is one only if no controller of that system is known at all. A rule for everything in the API group `argoproj.io` gives none, because Argo CD has that group too. Nor does the right to write Workflows of the ServiceAccount that `argocd-server` runs as: the installer of Argo CD gives it that, also where there is no Argo Workflows.
- Not followed: a privileged pod that is made in this way, and so the way [over a node](#over-a-node); changing the templates, Tasks and Pipelines that somebody else runs; Argo Events, the WorkflowEventBindings of Argo Workflows and Tekton Triggers; and the accounts of Argo Workflows itself for its UI and API. `audit`, `explain` and `suggest` do not count these objects as pods.

#### Through cert-manager

An Issuer of [cert-manager](https://cert-manager.io) names a server and a Secret of its namespace, and cert-manager sends the one to the other. So the [threat model of cert-manager](https://cert-manager.io/docs/devops-tips/threat-modelling/) says that whoever may create or edit Issuers may as well read the Secrets of that namespace. Whoever may `create`, `patch` or `update` them gets the step `cert-issuer`:

```
  ServiceAccount/agents/cert-agent, 1 step
    1. cert-issuer -> secrets: create on issuers (API group cert-manager.io) cluster-wide, through [...]
```

- Issuers in every namespace, or in `kube-system`, lead to the goal `secrets`. Those in another namespace count for `who-can get secrets` there. A ClusterIssuer names Secrets in one namespace, that of cert-manager in a default installation (`--cluster-resource-namespace`), so it counts there.
- An Issuer can name a ServiceAccount instead, and cert-manager sends a token of it. The step leads to that ServiceAccount only if RBAC lets cert-manager make the token. The installer of 1.22 allows none. That of 1.20 allows one of cert-manager itself, which reads every Secret, so there a ClusterIssuer leads to `secrets` too.
- The step is only there for what the ServiceAccount of cert-manager may read or make a token of itself.
- For a change there must be an Issuer to change, and the note of the step says so.
- The controller is known by its image or the name of its container, `cert-manager-controller`. With `--namespace` it takes Issuers only from that namespace, and no ClusterIssuers. These two settings are read from its arguments, also if they are variables with a text or the namespace of the pod, but not from the file of `--config`. If a namespace in them cannot be read, `--namespace` counts as not set, and that of ClusterIssuers as the one of cert-manager.
- If somebody may write these objects, by a rule that names them or their API group, and no such workload in the input takes them, or it may read no Secrets according to the input, there is a warning. For whoever may write Issuers in every namespace, there is one only if no such workload is known at all. The ServiceAccount of cert-manager itself is not in it: it changes the status of all of them.
- The installer of cert-manager adds Issuers to the roles `edit` and `admin` of Kubernetes, but not ClusterIssuers. Whoever has one of these in a namespace can read the Secrets there anyway.
- Not followed: what an Issuer signs, and so who trusts its certificates; Certificates, which can overwrite a Secret; Orders and Challenges; issuers of others, which have a controller of their own; and limits on where cert-manager can send something, by a NetworkPolicy or an admission policy. `audit`, `explain` and `suggest` do not count Issuers as access to Secrets.

#### Through External Secrets

A SecretStore of [External Secrets](https://external-secrets.io) names a server and how to log in to it. For a Vault server, for example, that can be the token of External Secrets itself, which it sends as soon as it checks the store. By default this ServiceAccount reads every Secret and makes tokens of every ServiceAccount. So the [guide to version 3.0](https://external-secrets.io/latest/guides/migration-3.0/#rbac-changes-for-your-users) calls writing stores an administrative permission. Whoever may `create`, `patch` or `update` them gets the step `secret-store`:

```
  ServiceAccount/shop/agent, 2 steps
    1. secret-store -> ServiceAccount/external-secrets/external-secrets: create on secretstores (API group external-secrets.io) in namespace shop, through [...]
    2. read-secrets -> secrets: get,list,watch on secrets cluster-wide, through [...]
```

- Up to 2.15, the Helm chart adds stores to the roles `edit` and `admin` of Kubernetes, so everybody with one of these in any namespace gets the step. Version 3.0 takes them out. With an older one, `rbac.aggregateToEdit=false` and `rbac.aggregateToAdmin=false` do so.
- SecretStores count in every namespace, and ClusterSecretStores too. VaultDynamicSecrets and ClusterGenerators log in the same way, but only if an ExternalSecret or a PushSecret uses them, and the note of the step says so. For a change there must be an object to change.
- The token is for the API server, not for AWS. An IAM role of External Secrets follows only if RBAC gives it a way there, such as making another token of itself, which it may by default.
- The controller is known by its image or the name of its container, `external-secrets`. Three settings are read from its arguments: with `--namespace` it takes SecretStores only from that namespace, with `--enable-cluster-store-reconciler=false` no ClusterSecretStores, and with `--enable-secret-store-reconciler=false` it logs in for a SecretStore only if something uses it, which the note says. What RBAC lets it read is not looked at, so with `scopedRBAC` of the chart, ClusterSecretStores and ClusterGenerators count although it cannot see them.
- If somebody may write these objects, by a rule that names them or their API group, and no such workload in the input takes them, there is a warning. The ServiceAccount of External Secrets itself is not in it: it changes the status of all of them.
- Not followed: ExternalSecrets and PushSecrets that use a store which is there already, because stores are not read; what the server behind a store has; the cloud identity of External Secrets, where a store uses it directly; and limits on where External Secrets can send something, by a NetworkPolicy or an admission policy, or by an image without the providers that can do this. `audit`, `explain` and `suggest` do not count stores as access to Secrets.

#### Through Crossplane

[Crossplane](https://www.crossplane.io) and its providers make what others describe, with their own permissions, whoever wrote it. By default, the ServiceAccount of Crossplane reads and writes every Secret and writes Deployments everywhere. Whoever may `create`, `patch` or `update` its objects gets one of three steps:

| Step | Through | To |
|---|---|---|
| `crossplane-object` | Objects and ObservedObjectCollections of provider-kubernetes, Releases of provider-helm | the ServiceAccount of that provider |
| `crossplane-compose` | Compositions and new revisions of them, and Operations, CronOperations and WatchOperations if Crossplane runs with `--enable-operations` | the ServiceAccount of Crossplane |
| `crossplane-package` | Configurations, Providers, Functions, their revisions, the Lock, ImageConfigs, DeploymentRuntimeConfigs and ControllerConfigs | the ServiceAccounts that packages run as, that of Crossplane, and every Secret if the RBAC manager runs |

- The note of each step says what else it takes, such as a composite resource that uses the Composition, or a package that uses the runtime config. The tool does not read these objects, so a step can show too much.
- An Object or a Release needs a ProviderConfig that it can name: without one the provider does nothing with it, so `crossplane-object` is not there. An object without a namespace can name any ProviderConfig of its API group. One in a namespace can name a ProviderConfig of that namespace and any ClusterProviderConfig. If the subject may make a ProviderConfig that fits, the step is there too.
- The note says what the ProviderConfig means. With `credentials.source: InjectedIdentity` and no `identity`, the provider makes what the object describes as its own ServiceAccount in this cluster, and the note names that ProviderConfig. Any other source is a kubeconfig, in a Secret, a variable or a file that the tool does not read, so where the object itself lands is not known.
- The step stays with a kubeconfig too. The provider reads what the object refers to (`references` of an Object, `valuesFrom` and `patchesFrom` of a Release) with its own ServiceAccount, whatever the ProviderConfig says. So here the step shows more than the object can do: it reads with the permissions of the provider, and does not make things with them.
- Whoever may make a ProviderConfig that fits, change one that is there, or write Secrets in the namespace of the Secret with its kubeconfig, can give the provider its own login. Then the note says that the subject can write it too. The names in a rule are not looked at here: a rule for one ProviderConfig or one Secret counts for all of its namespace.
- A new ProviderConfig counts only if the same subject may write the object. If one identity may write Objects and another one that it can act as may make ProviderConfigs, neither gets the step from that.
- An ObservedObjectCollection of the provider for Kubernetes makes it list objects of a chosen kind, in any namespace, with the login of a ProviderConfig, and keep each one in an Object. So whoever may write a collection gets `crossplane-object` too, with a note that says so, if a ProviderConfig that it can name gives the provider its own login, if the subject can give it that login as above, or if the ProviderConfigs are not known. A ProviderConfig with a kubeconfig or with the login of a cloud counts as another login, and with that there is no step. The tool reads neither the kubeconfig nor the Secret of a cloud login: a kubeconfig that leads back to this cluster is not followed, and whoever may write the Secret of a cloud login is not counted. This step shows more than a collection gives: the provider only reads for it, so what follows from other permissions of the provider does not follow from a collection, and the result is only for whoever may read Objects. Where the provider runs with `--sanitize-secrets`, it keeps the data of Secrets out of Objects; the tool does not read that flag.
- Where the ProviderConfigs are not known, the step stays, and its note says `if the ProviderConfig says so`. That is so against a cluster in which they cannot be listed or the provider is too old to have that kind, and in files that have no ProviderConfig of that provider at all. Files with one are taken to have all of that provider.
- An Object or a Release in a namespace is not limited to that namespace. Whoever may write a Provider or a Function, or change a revision of one, and may also write a runtime config chooses the ServiceAccount of the package, among those of the namespace in which packages run. A runtime config alone counts only where there is one to change. A changed revision leads to the packages of its kind that run, of the revisions that the rule names if it names any, and to the ServiceAccounts that a runtime config names.
- Crossplane is known by its arguments `core start`, the RBAC manager by `rbac start`, and the two providers by the name of their image, or by the label `pkg.crossplane.io/provider` on a pod whose container is named `package-runtime`, as Crossplane writes it. A flag with a value of its own before `core` hides Crossplane. The namespace in which packages run is read from `--namespace` or `POD_NAMESPACE`. With `--package-runtime=External`, Crossplane runs no packages.
- If somebody may write these objects, by a rule that names them or their API group, and the input has no running Crossplane, or no such provider for Objects, ObservedObjectCollections and Releases, there is a warning. Where Crossplane runs with Operations switched off, or does not run packages itself, these give neither a step nor a warning.
- Not followed: composite resources and claims, because what they give depends on the Composition; other providers, such as those for AWS, which act outside the cluster; CompositeResourceDefinitions; and the credentials that a function gets. `audit`, `explain` and `suggest` do not count any of this.

#### Over a node

A privileged pod on a Linux node reads the tokens of all pods there, of whichever namespace. Three steps lead over a node:

- `run-privileged`: whoever can run pods in a namespace can run a privileged one, and choose its node by naming it in the pod. So it gets to every ServiceAccount that a pod in the input runs as, unless Pod Security forbids privileged pods in that namespace (`pod-security.kubernetes.io/enforce` with `baseline` or `restricted`) and the subject cannot change the label. Full control of a namespace can change it. If the labels are not known, the step says `unless Pod Security forbids privileged pods`.
  Whoever may only add ephemeral containers (`pods/ephemeralcontainers`) gets the same step in a pod that runs already, so not on a node of its choice.
- `exec-into` a pod that has access to its node already. Pod Security does not stop a command in it (`pods/exec`), but it does stop a change of such a pod, so for that its label counts too.
- `privileged-pod`: a pod of the subject itself has that access. Somebody who only has a token of the subject does not get this step.

Against a cluster, a pod or Job that has finished does not count here: its token is no longer on the node, and no command runs in it. In the files of `-f` and `--with` its `status` is not believed, because nobody applies that.

From a pod that runs already the way leads only to pods on the same node. The tool does not look at which node a pod is on, so these steps say `if a pod of the next one is on the same node`. A pod has access to its node if one of its containers

- is privileged and may run as root,
- mounts the directory of the kubelet's pods, the socket of the container engine, or a directory above them, and may run as root or in the group of root, which is what a container with only `runAsUser` or `runAsNonRoot` gets, or
- sees the processes of the node, through `hostPID` or a mounted `/proc`, and may run as root. The exception is one that drops all capabilities and does not add `SYS_PTRACE` or `SYS_ADMIN`.

#### Losing data

```sh
kubectl agentguard paths --to data-loss -f examples/data-loss.yaml
kubectl agentguard paths shop/coding-agent --to data-loss
```

Shows for each PersistentVolumeClaim who can destroy its data so that nothing in the cluster brings it back:

```
pvc:shop/data-orders-db-0: reached by 1 of 3 subjects
  ServiceAccount/shop/debug-agent, 1 step
    1. exec-into -> pvc:shop/data-orders-db-0: create on pods/exec named orders-db-0 in namespace shop, through [...]

pvc:shop/uploads: reached by 2 of 3 subjects
  ServiceAccount/shop/coding-agent, 1 step
    1. delete-volume -> pvc:shop/uploads: delete on persistentvolumeclaims in namespace shop, through [...]
[...]
```

The last step is one of these. The steps before it are those of the other goals.

- `delete-volume`: deleting the claim, its namespace, or a StatefulSet that deletes its claims (`persistentVolumeClaimRetentionPolicy`), or scaling that one down. This counts only if the volume goes with the claim. With the reclaim policy `Retain` it stays.
  - The garbage collector of Kubernetes deletes an object whose owner is gone, so these count in the same way, each with a note that says so: `patch` or `update` on the claim or on its `status`, which can then name an owner that does not exist; `delete` on an object that the claim names as its owner, such as the Cluster of a database operator; `patch` or `update` on that owner, or on the `status` of one of a built-in kind other than a Pod, which can be given an owner that does not exist; and `delete` on the CustomResourceDefinition of that owner.
  - An owner reference names a kind, and an RBAC rule a resource. Against a cluster the tool asks the API server which resource the kind is, which every user may do. It asks only about API versions that the cluster serves. In files it takes that from a CustomResourceDefinition in the files, also in those of `--with`, and knows the built-in kinds, which count as having a namespace. Two definitions that disagree leave the kind unknown, but a change of `--with` cannot say otherwise what is known already. Against a cluster, a kind that only a change of `--with` names is not asked for: put its CustomResourceDefinition in the change. Every kind that is not built in is taken to have a CustomResourceDefinition. For a kind that it cannot place there is a warning, and who can delete or change such an owner is not looked at.
  - A claim with more than one owner goes only when all of them are gone. Who can bring that about is not looked at: a warning counts such claims, and for them only a change of the claim itself counts.
  - The owner itself is not read, so the owner of an owner is not followed. Where the admission plugin `OwnerReferencesPermissionEnforcement` is on, as in OpenShift, changing the owners of an object needs `delete` on it anyway. The tool does not see admission plugins and counts the change.
- `change-volume`: `patch` or `update` on the PersistentVolume, or `create` on PersistentVolumes. Each is enough to destroy the data, also with `Retain`: a new PersistentVolume can name the same disk and delete it.
- `mount-volume`: running a pod in the namespace of the claim. It can mount the claim and overwrite what is there.
- `exec-into`: a command, another image or a new container in a running pod that can write to the claim.
- `run-privileged` and `privileged-pod`: root on the node of a pod that uses the claim, as in [Over a node](#over-a-node).
- `full-control` and the like, of the namespace or the cluster.

If another claim or PersistentVolume is for the same disk, all of this through that one counts as well, and the step names it.

A volume with the reclaim policy `Retain` stays when its claim is deleted, and is then often the only copy of the data. Against a cluster, each PersistentVolume in the phase `Released` with that policy is a goal of its own, `pv:<name>`, unless a claim has its disk through another volume: then it counts for that claim.

- Its last step is `change-volume`, or `full-control` of the cluster. Whoever can change the volume can give it the policy `Delete`, and the cluster then deletes its disk if the storage can do that.
- `delete` on the volume does not count: with `Retain` the disk stays. Rights on claims, pods and namespaces do not count either: nobody can bind such a volume without changing it first.
- A snapshot of its disk, and a Velero backup of the claim that it had, save it as they save a claim.
- A volume that names a claim by its UID is the volume of no other claim: a new claim of the old name, or one that names the volume, stays without it and has no data. With `--with`, a claim of the change counts for such a volume only if the change also has a new PersistentVolume for the same disk, and there is a warning about that volume. A change that gives the released volume another reclaim policy leaves it a goal, with a warning that the cluster then destroys its data. A change that takes the claim reference off such a volume, so that a claim can bind it again, is not seen as that.
- Not looked at: a volume in the phase `Available` or `Failed`; a released volume with another policy, which the cluster is deleting already; a volume in a file, whose phase says nothing about a cluster; the node of a local volume.

A snapshot saves the data, but only from those who cannot destroy it too. So a subject is listed if it can also destroy every snapshot of the claim, over any number of steps, and the last step says how. A snapshot goes with its VolumeSnapshot, the namespace of that, or the type VolumeSnapshot in the cluster, unless its content has the deletion policy `Retain`. Deleting only the VolumeSnapshotContent, or that type, destroys nothing while a VolumeSnapshot holds it, so it counts only if none is bound to it or if that one is being deleted. Whoever may change or create VolumeSnapshotContents counts as able to destroy it in any case.

A copy in a [Velero](https://velero.io) backup saves the data in the same way. It counts for a claim only if the cluster has a completed PodVolumeBackup or DataUpload of that very claim, by its UID, in a backup that is finished, has not expired, and whose location is available. So a volume that a backup left out is not taken for saved, and neither is a claim that was made again under the same name. The step names the backup and its day, because what was written since then is lost anyway, and at most three backups: the newest ones. Only the backups in the namespace of Velero count: `velero`, or the one that `--velero-namespace` names. Anybody with a namespace of their own can write such objects there, so backups elsewhere give a warning and do not count. Whoever can do one of these in the namespace of Velero counts as able to destroy the copy:

- Make Velero delete it: `create`, `patch` or `update` on DeleteBackupRequests, or on ConfigMaps, from which the data mover of Velero takes the copies to delete. Velero refuses these while the location is `ReadOnly`. Then they count only together with the right to change that BackupStorageLocation or to create one.
- Get at its storage: read the Secret that the location names, or one that a pod in that namespace uses, or any Secret there if no such pod is known, where `patch` counts as reading because the answer has the Secret; run a pod there, or a command in one, also with a grant for pods by their names.
- Make Velero act for it: `create`, `patch` or `update` on Backups, Restores or Schedules. Their hooks name commands and pods that Velero runs, also in its own pod. A Schedule makes Backups, one that is changed to be new can run again, and a Backup says in its own status when Velero deletes it.
- Take the password: `patch`, `update` or `delete` on the Secret `velero-repo-credentials`, which the copies are encrypted with, or `delete` on the namespace, which takes the Secret with it. That loses them unless it is the password that Velero starts with or somebody has it.
- Change what the cluster says about it: `create`, `patch` or `update` on PodVolumeBackups or DataUploads, or `delete` on PodVolumeBackups or on their CustomResourceDefinition. With another label a copy belongs to another backup, and a restore leaves out a volume whose PodVolumeBackup is gone.
- Control the namespace or the cluster.

Deleting only the Backup destroys nothing, because Velero reads it from the storage again. Against Velero 1.19 these were tried: a new DeleteBackupRequest and a changed one, the expiry of a Backup, a new ConfigMap, a new Backup with hooks, and another label on a PodVolumeBackup. The others count by what the code and the documentation of Velero say.

- Only snapshots that the cluster reports as ready count, and only if they are of the present volume. Those in the files of `-f` do not, because their status says nothing about a cluster. How old a snapshot is does not matter here.
- Of Velero, only copies that a backup has of the claim itself count. A backup that only has snapshots of volumes, of CSI or of a cloud without the data mover, does not: the cluster does not say which volumes they are of. A warning names such backups. Nor does a backup in the files of `-f`, or one whose location Velero does not get to.
- The tool reads what Velero has recorded. Whether a copy is still in the storage, and whether a restore would work, is not known. Whoever can write the objects of Velero in its namespace, or give it another location to read backups from, can make it look as if a copy is there. A location with an `s3Url` can store in the cluster itself, where whoever can delete the claim of that storage has the backups too: this is not looked at, and a warning names the location. Access to a node counts through the ServiceAccount of the pods of Velero there, not through the credentials that these pods have mounted. Who can get at that storage from outside the cluster, such as with IAM, is not looked at, nor whether the storage locks its objects. A warning says so.
- **Other backups are not looked at**, such as those of the database itself. A warning says so.
- In files, the reclaim policy comes from the PersistentVolume or the StorageClass. If neither is there, the step says that it is not known. A StatefulSet has the claims of its replicas, up to 100 for each template and 10,000 in all; a warning says when there are more.
- With `--with`, the claims are those from before the change, because a new one has no data yet. A change of the reclaim policy of a PersistentVolume counts, and so does one of the deletion policy of a VolumeSnapshotContent, or of its VolumeSnapshot. A snapshot that only the change has does not. Of Velero, a BackupStorageLocation that the change no longer calls read-only counts as open, and a Secret that it names counts besides the old one. What else an object of Velero in a change does to the backups is not looked at, so each one gives a warning, also a ConfigMap for its data mover and the Secret `velero-repo-credentials`. A new PersistentVolume or VolumeSnapshotContent for a disk or a stored snapshot that is there already gives a warning, because to apply it can be enough to lose the data. If more than 100 volumes or claims are for the same disk, only that many are looked at, with a warning; a change that adds to them is an error.
- With `--with`, a workload that can write to a claim only since the change is in `added for pods` as `mount-volume`, also without a token and also if it is meant to be there: whoever wrote its manifest decides what it does to the data. It is not there if its pods reached the goal before, or if there is a snapshot that they cannot destroy.
- Against a cluster this needs `list` on three more resources, see [Live](#live). They are only read for these goals.

#### What a change would do

```sh
kubectl agentguard paths --to cluster-admin -f examples/vulnerable-agent.yaml --with examples/change.yaml
```

`--with` takes the manifests of a change and shows only the paths that come or go with it. The change is laid over the cluster, or over the files of `-f`, in memory: nothing is applied, and the cluster gets the same `list` requests as without the flag. Here a job that cleans up shall also start Jobs:

```
added: 1 path
  cluster-admin: ServiceAccount/agents/cleanup, 2 steps
    1. run-as -> ServiceAccount/agents/gitops-bot: create on jobs (API group batch) in namespace agents, through [...]
    2. impersonate -> cluster-admin: impersonate on groups cluster-wide, through [...]
removed: none
added for pods: none
```

The exit code is 2 if the change adds a path, for a subject or for pods, also when it removes others, else 0. A subject and `--to` narrow the question as above; without them it is about every subject and every goal.

- An added path is one that is there when the old objects still count besides the new ones, as if the change took nothing away. The API server can refuse a part of a change, `kubectl apply` leaves what a manifest omits, and default roles come back. So nothing that a change takes away can hide what it adds. The price: a change that narrows a role and binds somebody new to it in one go is reported with what the role had before.
- A removed path is one that is gone when each object of the change has taken the place of the old one as a whole. That is what the change says, not what is certain: a label, an annotation or a field that the manifest omits may stay in the cluster.
- With `-f`, a Namespace that only the change defines is taken for a new one, with the Pod Security label that it has there.
- Nothing is deleted: that an object is missing in the change does not say that it goes away.
- A path is who gets to which goal. Another way to a goal that the subject reaches anyway is not shown.
- `added for pods` has the workloads whose pods reach a goal only now, although their ServiceAccount did before: whoever wrote such a manifest now acts as that ServiceAccount. It can be a new workload, or one that gets there only now because of another ServiceAccount, the token or access to its node. A new version of a workload that reached the goal already is not in it, nor is a pod without a token, unless it gets there with an IAM role or over its node. If the cluster does not let you list workloads, those of the change count as new. With `--to` and a ServiceAccount, a new pod that runs as that one itself is not shown.
- The identities of Kubernetes and EKS themselves, which `paths` else leaves out, are looked at like all others.
- A symbolic link in a directory of the change is an error, because `kubectl apply` would read it. Warnings, for example about a role that is not in the input, do not change the exit code.
- With `-f` on files that were written from a cluster, an aggregated ClusterRole keeps the rules that are in the file. Then a change that narrows one of its parts does not show as removed.
- A Job that the cluster has run already is not news by itself if `--with` has it again for the same ServiceAccount. If the change also lets somebody run privileged pods, the way to that ServiceAccount is shown as added, as if the Job ran again.
- `--iam-dir` counts for both sides, so a change of IAM policies or access entries does not show. A change of `aws-auth` does, if its manifest is in `--with`. Against a cluster, everybody in it counts as new, because the one of the cluster is not read.
- A way over a change of `aws-auth` (`edit-aws-auth`) that was there does not hide a new one that needs no `aws-auth`: the cluster may no longer read it.
- Manifests without a namespace get that of `-n`, and against a cluster else that of the kubeconfig, as with `kubectl apply`. A project (AppProject) of Argo CD without one counts for every Argo CD instead.
- A ProviderConfig of Crossplane in the change counts only where those of its provider are known before it: listed from the cluster, or in the files of `-f`. Else the step through an Object is there already, on both sides. Where they are known, it adds a path only if it is the first one that the object can name. A second one changes the note at most.

Flags: `-f`, `--iam-dir`, `--eks-cluster`, `--to`, `--with`, `--velero-namespace`, `-o table|json|yaml`.

### who-can

```sh
kubectl agentguard who-can delete persistentvolumeclaims -n agents -f examples/vulnerable-agent.yaml
```

Shows who has a permission, and who can get to it over other identities, with the steps. `holds` marks those that have it themselves. Whoever can run a pod where a Secret or ConfigMap is can mount it, so that counts for `get` on these. Types are written as for `kubectl`, `TYPE[.GROUP][/NAME]`; give the group for custom resources, which are taken to belong to a namespace. `-n` asks about one namespace, without it any namespace counts. Against a cluster, the identities of Kubernetes and EKS themselves are left out, as by `paths`; the first line says how many.

Flags: `-f`, `-n`, `--subresource`, `-o table|json|yaml`.

### suggest

```sh
kubectl agentguard suggest agents/ai-agent -f examples/vulnerable-agent.yaml
```

Prints Role and ClusterRole YAML that keeps what the subject is granted directly, minus what AG001-AG006, AG010-AG015 and, with `--rules`, [your own rules](#your-own-rules) flag. AG010 is also about the AWS roles of other ServiceAccounts, so give the same `--iam-dir` as for `audit`; without it the notes say that those roles were not checked. `get` on all Secrets becomes `get` on the Secrets that the subject's workloads reference, wildcard resources and API groups become what the built-in read-only `view` rules allow of them, and wildcard verbs become `get`, `list`, `watch` (`get` for `nonResourceURLs`). Comments at the top say what was removed and why, and which old bindings to delete:

```
# Removed:
# - AG002, scope agents: verbs create; resources pods/exec; API groups ""
#   why: Pod exec/attach/port-forward combined with secret access or multi-namespace scope
# - AG005, scope agents: verbs get,list; resources secrets; API groups ""
#   why: Unscoped secret access or ServiceAccount token minting
#   replaced by: get on secrets named llm-api-key, vector-db-login in namespace agents
#
# Notes:
# - Replaced by this proposal: RoleBinding/agents/ag002-exec-into-pods (to Role/agents/ag002-exec-into-pods). Delete it.
# - Replaced by this proposal: RoleBinding/agents/ag005-read-every-secret (to Role/agents/ag005-read-every-secret). Delete it.
```

Nothing is written to the cluster. The proposal also cannot tell which of the remaining permissions are unused. Review it before you apply it: an agent that needs a removed permission stops working.

Flags: `-f`, `--iam-dir`, `--rules`, `-o yaml|json`.

### version

Prints the version, commit, build date and Go version. `--version` prints only the line with the version.

### Subjects

`explain`, `suggest` and `--subject` take a ServiceAccount as `agents/ai-agent`, `sa:agents/ai-agent`, `serviceaccount:agents/ai-agent` or `system:serviceaccount:agents:ai-agent`; a user as `user:NAME`; a group as `group:NAME`.

### Global flags

The standard `kubectl` connection flags work on every command, such as `--kubeconfig`, `--context`, `-n`, `--as` and `--request-timeout`. `explain` and `suggest` take the namespace from the subject; there, `-n` only places manifests that have no namespace. `--no-color` turns off the colors of the table. They are also off when the output is not a terminal or `NO_COLOR` is set. `kubectl-agentguard completion --help` explains shell completion.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | No findings at or above `--fail-on`. Without `--strict`, there may still be warnings. |
| `2` | `audit`: findings at or above `--fail-on`. Wins over `--strict`. `paths --with`: the change adds a path, for a subject or for pods. |
| `1` | An error: bad usage, unreadable input, no access to the cluster. Also `audit --strict` with warnings and no such findings. |

`explain`, `who-can`, `suggest` and `paths` without `--with` exit with 0 or 1, whatever they find.

A warning means that the tool could not resolve something: a role that is not in the files, a policy that Terraform computes, a symbolic link that was not followed. Without `--strict` a warning does not change the exit code, so whatever causes one is a way past a gate.

## Output formats

- `table`: for people. Warnings go to standard error.
- `json`, `yaml`: the whole report, with the evidence behind every finding, the subjects and the warnings in the document. `schemaVersion` is `v1`.
- `sarif`: SARIF 2.1.0. GitHub ranks results by the rule and not by the finding, so it shows every AG010 as critical; the property `severity` of the result has the real one. AG001-AG006, AG010-AG015 and your own rules point at the file and line of the role, or of the binding when the role is a built-in one, AG007 and AG009 at the IAM policy, and AG008 at the workload. Kubernetes objects from a cluster or from standard input have no file location. With `-f <(command)` the location is a temporary path, so write the manifests to a file first. Warnings go to standard error.

## Live and offline mode

With `-f` the tool works offline: it reads only the paths given to its flags, such as `-f` and `--iam-dir`, loads no kubeconfig and uses no network. Without `-f` it lists from the cluster. `--iam-dir` works in both modes.

### Offline

- A directory is read recursively: `*.yaml`, `*.yml` and `*.json`, up to 20 MiB per file. `.git` is skipped, other dot-directories are not.
- Symbolic links are not followed. One found inside a directory gives a warning if it could hide a manifest; one given as the path itself is an error. Links among the parent directories of a given path are followed. `-f <(command)` works.
- Objects without `metadata.namespace` are placed in the namespace of `-n`, or else in `default` with a warning.
- Roles must be in the input. Seven Kubernetes default ClusterRoles are built in: `admin`, `cluster-admin`, `edit`, `view` and the three `system:aggregate-to-*` roles behind them. Any other missing role is a warning.

To audit a chart, render it first:

```sh
helm template RELEASE ./chart --namespace NAMESPACE | kubectl agentguard audit -f - --all-subjects
```

In bash and zsh, process substitution works too: `-f <(helm template RELEASE ./chart)`.

Many charts leave out `metadata.namespace`, because `helm install` fills it in. Without `-n` such objects count as being in `default`, so a grant can be reported in the wrong namespace. `-n NAMESPACE` puts them in the right one, but it also limits the audit to that namespace (see [Which subjects are audited](#which-subjects-are-audited)).

### Live

A live audit needs `list` on these resources:

```yaml
apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
metadata:
  name: agentguard
rules:
- apiGroups: [rbac.authorization.k8s.io]
  resources: [roles, rolebindings, clusterroles, clusterrolebindings]
  verbs: [list]
- apiGroups: [""]
  resources: [serviceaccounts, pods, namespaces]
  verbs: [list]
- apiGroups: [apps]
  resources: [deployments, statefulsets, daemonsets, replicasets]
  verbs: [list]
- apiGroups: [batch]
  resources: [jobs, cronjobs]
  verbs: [list]
```

Where Argo CD runs, `paths` and `who-can` also list its projects. Without this rule there is a warning, and the projects count as open:

```yaml
- apiGroups: [argoproj.io]
  resources: [appprojects]
  verbs: [list]
```

Where provider-kubernetes or provider-helm of Crossplane runs, they also list its ProviderConfigs. Without this rule there is a warning, and the step through an Object or a Release stays as if a ProviderConfig allowed it:

```yaml
- apiGroups: [kubernetes.crossplane.io, kubernetes.m.crossplane.io, helm.crossplane.io, helm.m.crossplane.io]
  resources: [providerconfigs, clusterproviderconfigs]
  verbs: [list]
```

For `paths --to data-loss` and `--to pvc:...` it also needs these. Without the second rule there is a warning, and no snapshot counts. Without the third there is a warning, and no Velero backup counts. A cluster without Velero needs no such rule and gives no such warning: the tool first asks which API groups the cluster has, which everybody may.

```yaml
- apiGroups: [""]
  resources: [persistentvolumeclaims, persistentvolumes]
  verbs: [list]
- apiGroups: [snapshot.storage.k8s.io]
  resources: [volumesnapshotcontents]
  verbs: [list]
- apiGroups: [velero.io]
  resources: [backups, backupstoragelocations, podvolumebackups, datauploads]
  verbs: [list]
```

The integration tests run the tool as a user that has exactly these permissions, against Kubernetes 1.34 and 1.37.

- RBAC objects are always listed in the whole cluster. ServiceAccounts and workloads are listed in the audited namespace only, or everywhere with `-A`. If any of the RBAC objects or the ServiceAccounts cannot be listed, the audit stops with exit code 1.
- Access to namespaces is optional, and only `paths` and `who-can` ask for it. Without it there is a warning, and the steps that Pod Security could forbid say so.
- Access to workloads is optional. Without it there is a warning, AG008 is incomplete, and subjects are not recognized by their workloads.
- Without `-A` and `-n`, the namespace of the kubeconfig context is audited.

## Rules

The rules look at what the subject is granted directly and through the groups that Kubernetes puts it in.

| ID | Severity | What triggers it |
|---|---|---|
| AG001 | CRITICAL | `create`, `patch` or `update` on `pods/dynamic` (Kubernetes 1.38) or `pods/ephemeralcontainers`. The API server accepts only `patch` and `update` there; a grant of `create` alone is flagged, and the message says that it has no effect today. |
| AG002 | CRITICAL | `create` or `get` on `pods/exec`, `pods/attach` or `pods/portforward`, when the subject also has `get`, `list` or `watch` on any Secret, or when that pod access is cluster-wide or exists in two or more namespaces. |
| AG003 | CRITICAL | `*` in the verbs, resources or API groups of a rule (rules for `nonResourceURLs` alone do not count), or a binding to `cluster-admin`. The default binding of `cluster-admin` to `system:masters` is exempt, and nothing else is. |
| AG004 | CRITICAL | `bind` or `escalate` on roles or clusterroles; `impersonate` on users, groups or serviceaccounts; the constrained impersonation verbs `impersonate:user-info`, `impersonate:serviceaccount`, `impersonate:arbitrary-node` and `impersonate:associated-node`; `create`, `update`, `patch`, `delete` or `deletecollection` on mutating or validating webhook configurations, on mutating or validating admission policies, or on the bindings of these policies. Each counts only where it has an effect: a RoleBinding cannot grant impersonation of users, for example. |
| AG005 | HIGH | `get`, `list` or `watch` on Secrets without `resourceNames`, or `create` on `serviceaccounts/token`. |
| AG006 | HIGH | `delete` or `deletecollection` on statefulsets, persistentvolumeclaims, namespaces or customresourcedefinitions, or on a custom resource that looks like a database by its name. |
| AG007 | HIGH | Needs `--iam-dir`. An IAM statement that allows `iam:PassRole` or `eks:CreatePodIdentityAssociation` without conditions on both the EKS cluster and the Kubernetes namespace. |
| AG008 | MEDIUM | A workload that gets the token of a ServiceAccount with its own finding of AG001-AG006, AG011-AG015 or of a `high` or `critical` [rule of your own](#your-own-rules): the pod sets `automountServiceAccountToken: true`, or leaves it unset and the ServiceAccount does not set it to `false`, or it mounts a token for the API server through a projected volume. The tool cannot tell whether the workload uses the token. |
| AG009 | CRITICAL | Needs `--iam-dir`. An IAM statement that makes the holder of a role an administrator of AWS or of an EKS cluster, or lets it become one, whatever the trust policy of the role says. See [below](#ag009-what-counts-as-administrator-access). |
| AG010 | HIGH or CRITICAL | `create` on pods or Jobs, or `create`, `patch` or `update` on Deployments, StatefulSets, DaemonSets, ReplicaSets, CronJobs or ReplicationControllers, also when `resourceNames` limits the change to one of them, `create` and `patch` on one named pod or Job, or `patch` or `update` on pods, where another ServiceAccount has an AG001-AG007, AG009 or AG011-AG015 finding, or one of a `high` or `critical` [rule of your own](#your-own-rules), that the subject lacks. A pod can run as any ServiceAccount of its namespace, so the subject can get that power. The severity is that of the highest finding reached. See [below](#ag010-what-counts-as-more-power). |
| AG011 | CRITICAL | `create`, `delete`, `get`, `patch` or `update` on `nodes/proxy`, the API of the kubelet. `get` is enough to run commands in every container of the node. |
| AG012 | CRITICAL | `patch` or `update` on `certificatesigningrequests/approval` together with `approve` on a signer whose certificates the API server accepts from clients: `kubernetes.io/kube-apiserver-client`, `kubernetes.io/kube-apiserver-client-kubelet`, `kubernetes.io/*`, or no `resourceNames` at all. |
| AG013 | HIGH | `delete`, `deletecollection`, `patch` or `update` on nodes. Labels and taints decide which pods run where, and a deleted node takes its pods with it. |
| AG014 | CRITICAL | `create`, `patch` or `update` on the Backups, Restores or Schedules of Velero (`velero.io`). Velero runs the commands and pods that they name with its own permissions. See [below](#ag014-and-ag015-the-rights-on-velero). |
| AG015 | HIGH | `create` on the DownloadRequests of Velero together with `get`, `list`, `watch`, `patch` or `delete` on them in the same place. Velero answers with a URL for a backup, which has the Secrets of the namespaces that it covers. |

A grant of all verbs on all resources in all API groups is reported by AG003, not by every rule it would match. AG010 is the exception: such a grant can still run pods as a ServiceAccount with an IAM role.

Some details that are easy to miss:

- AG004 flags every `bind`, also one limited by `resourceNames`. The named role can be as powerful as `cluster-admin`; the evidence names it.
- AG007 leaves out roles that a pod cannot get by their trust policy, and roles whose trust policy is pinned. Such a role can still have AG009: the trust policy limits who gets the role, not what a hijacked agent does with it.
- AG008 also covers the `default` ServiceAccount.
- AG011 also finds what was only meant to read metrics. For that `get` on `nodes/metrics`, `nodes/stats` or `nodes/log` is enough, and where the kubelet has the feature `KubeletFineGrainedAuthz` also on `nodes/healthz`, `nodes/configz` and `nodes/pods`.
- AG012 needs both permissions, because the API server asks for both. It does not look at `create` on `certificatesigningrequests`: a request can come from somebody else.

### Your own rules

`audit`, `explain` and `suggest` take a file with rules of your own. A rule names permissions, and whoever holds at least one of them gets the finding:

```yaml
rules:
- id: GITOPS-1
  severity: high
  title: Can deploy through Argo CD or Flux
  rationale: The controller applies what these objects say with its own permissions, which are wider than those of the agent.
  remediation: Let the deployment pipeline create these objects, not the agent.
  anyOf:
  - verbs: [create, update, patch]
    resource: applications.argoproj.io
  - verbs: [create, update, patch]
    resource: kustomizations.kustomize.toolkit.fluxcd.io
```

```sh
kubectl agentguard audit -f examples/vulnerable-agent.yaml --iam-dir examples/iam --all-subjects --rules examples/rules.yaml
```

- Every field is required. An `id` is a letter and then letters, digits, dots, dashes or underscores; `AG` and a number is for the built-in rules.
- `resource` is `TYPE[.GROUP][/SUBRESOURCE]`, such as `nodes/proxy`. The types of Kubernetes that [who-can](#who-can) knows need no group, custom resources do.
- There are no wildcards in a rule, but a wildcard in a role matches, such as `create` on `*` in `argoproj.io`. Full control of everything stays with AG003 and is not reported again by each of your rules.
- A role that is limited by `resourceNames` counts too, and the evidence names the objects. `create` limited to a name counts only together with `patch` on the same name, as server-side apply needs it.
- A rule with the severity `high` or `critical` counts like the built-in ones for AG008, for AG010 and for the blast radius of others that reach the subject. One with `low` or `medium` is only reported for the subject itself. For AG010, whoever holds one permission of a rule is taken to have the whole rule there, so give permissions of different power rules of their own.
- The findings work with `--fail-on`, a [baseline](#a-baseline) and [exceptions](#exceptions) like the others. An exception for a rule of your own needs `--rules` in the same run. When you change the permissions of a rule, or add a `high` one that an AG010 now includes, a finding that was accepted can come back.
- Whatever is wrong with the file is an error. A verb, a subresource or the API group of a Kubernetes type that looks misspelt is a note on standard error, because it can be meant. The names and groups of custom resources are not checked: write the plural name as a role has it, and try the rule on a manifest that it should report.

A rule is about RBAC only. It cannot name IAM actions or `nonResourceURLs`, ask for several permissions together, or change a built-in rule. The tool does not know which custom resources have no namespace, so it also reports a RoleBinding to one of those, which has no effect.

Whoever can change the file can take a rule away. In a gate, protect it like a file of [exceptions](#exceptions).

### AG010: what counts as more power

Creating pods is not a finding by itself, because most automation needs it. AG010 fires only when it gains the subject something. For each ServiceAccount in a namespace where the subject can create or change pods or workloads (every namespace for a cluster-wide grant), the tool takes its AG001-AG007, AG009 and AG011-AG015 findings, inherited ones included, and asks for each whether the subject already has the same rule in the same place:

- For AG001-AG006, AG014 and AG015 the place is the namespace, for AG011-AG013 always the whole cluster, and a finding of the same rule cluster-wide covers it. Full control (`*` on `*`) of a namespace or of the cluster covers every one of them there.
- Within AG004, writes to admission policies count apart from the rest. Otherwise whoever has one permission of a rule in a place is taken to have the whole rule there.
- For AG007 and AG009 the place is the IAM role. Only having the same role covers it, so cluster-admin still gains a ServiceAccount's AWS role.

What counts as a way to run as another ServiceAccount is what the API server accepts. A change of one named Deployment is enough, because its pod template names the ServiceAccount. The pod template of a Job cannot be changed, so only `create` counts there. A change of a pod can replace its image but not its ServiceAccount; the finding then says `can change the image of pods that run as`, and it does not check whether such a pod exists. A change of the image of pods that is limited by `resourceNames` is not a finding. `create` limited to a name counts only together with `patch` on the same name, in any of the grants: that is what server-side apply needs to create the object.

The finding names the ServiceAccount with the highest gain first, with the rules it would get, and counts the others. It looks one step ahead: what a reached ServiceAccount could reach in turn is not counted.

### AG014 and AG015: the rights on Velero

[Velero](https://velero.io) acts with its own permissions on what a Backup, a Restore or a Schedule says, and its installer makes it `cluster-admin`. AG014 reports whoever can write these, and AG015 whoever can download a backup. [`paths`](#through-velero) shows where the first leads in a cluster.

- AG014 does not count `delete`, because Velero reads a Backup from the storage again, and not `create` that is limited by `resourceNames` alone: the API server allows it only together with `patch` on that name, which counts by itself.
- AG015 needs both permissions in one place: in the same namespace, or one of them in every namespace. A request alone gets no URL. `patch` and `delete` count as reading, because their answer is the request. `update` and `deletecollection` do not. Reading alone is not reported, though it shows the URLs of the requests that others make until they expire. Nor is `patch` or `update` without `create`: changing a request that is there does not count as making one.
- Both go by the role alone. They do not know where Velero runs, what its ServiceAccount may do, or whether a backup has Secrets in it. Velero looks only at the objects in its own namespace, so a role in another namespace is reported as well and has no effect there.
- Only a role that names `velero.io` or one of these types counts. `create` on `*` in `*` is no sign that the cluster has Velero, and AG003 reports it. For AG015 one of the two permissions has to name it: the other can come from a role that reads or creates everything.
- For AG010 each of the two permissions of AG015 has its own place. Where they come from a namespace and from the whole cluster, AG010 can take AG015 for held, or for gained, in the wrong one of the two.
- Making Velero delete backups is not part of these rules. [`paths --to data-loss`](#losing-data) follows it for the volumes that a backup has a copy of.

### AG006: names that look like a database

Custom resources named `databases` or `database`, `clusters` in `postgresql.cnpg.io`, and resources whose name contains postgres, mysql, mariadb, mongo, redis, kafka, elasticsearch, opensearch, cassandra, clickhouse, cockroach, dbcluster or dbinstance. API groups that end in `.k8s.io` do not count.

### AG007: what counts as a condition

- On the statement: `aws:PrincipalTag/kubernetes-namespace` together with `aws:PrincipalTag/eks-cluster-name` or `aws:PrincipalTag/eks-cluster-arn`, as a condition key or as a policy variable.
- On the trust policy of a Pod Identity role: the same tags as `aws:RequestTag/...`.
- On the trust policy of an IRSA role: a `:sub` condition that names its namespaces. IRSA sessions have no session tags.

Only `StringEquals`, `StringEqualsIgnoreCase` and `StringLike` count for tags, also with `ForAnyValue:`. For `:sub` it is `StringEquals` and `StringLike`. A role is left out when its trust policy was read completely and either every `Allow` statement in it is pinned like this, or none lets a pod in (a role for Lambda, or for a CI service such as GitHub Actions or GitLab, for example). A pinned statement next to one for another service is therefore reported. A role that trusts EC2 is reported: it can be the role of a node, which pods can get from the instance metadata service unless access to it is blocked. Roles with a missing or partly read trust policy are reported, and so are policies that are attached to nobody. A policy that only users or groups have, by the files, is not reported.

The managed policies of AWS are known by their content, as of the date in `pkg/eks/managed_policies.json`, and audited like your own: `AmazonEKSWorkerNodePolicy` gives no finding, `AmazonEKSComputePolicy` gives one because it allows `iam:PassRole`. A policy of your own that is attached by an ARN and is not in the directory is a warning, and so is an AWS policy that is newer than the list or was retired before it.

Roles that a pod gets in further steps, with `sts:AssumeRole`, are audited too, and the finding names the way: `can assume IAM role deployer, through agent`. A step counts when the trust policy of the next role names the role before it, or when it names the account and a policy of the role before it allows `sts:AssumeRole` on the next one. The session tags of Pod Identity stay with the session, so `aws:PrincipalTag/...` conditions as above, in the policy or in the trust policy of the next role, stop it. So does a pinned trust policy of the first role. `aws:RequestTag/...` conditions in the trust policy of the next role, as AWS shows them for a `target_role_arn`, stop only a session that has the tags, because AWS refuses a tag that the session already has. Any other session can choose them. If the files do not tell whether the tags are on, that is a warning. A role that a pod may assume and that is not in the directory is a warning. AG009 follows the same steps, but nothing of this stops it.

For both rules a step also needs `sts:TagSession` in the trust policy of the next role if the pod has its first role from Pod Identity: AWS refuses a session with transitive tags otherwise. That holds for every further step. It does not hold for IRSA, for a role that pods can also get in another way, or when a Pod Identity association has `disable_session_tags`. If such a step leads to a role with power and the files do not tell whether the tags are on, that is a warning: they have no association of the first role, or a plan shows the setting as known only after apply.

A `policy_arn` that is just `each.key` or `each.value` is resolved when `for_each` is a literal map or `toset` of a literal list. Anything else with `each` in it is a warning.

A `Deny` without conditions, on all resources, clears only what the same policy document allows. A `Deny` in another policy of the role does not count, because the files do not prove that the role has it. To clear a finding with a `Deny`, put it into the document that has the `Allow`.

The finding is reported on the ServiceAccounts linked to the role, by a Pod Identity association or the `eks.amazonaws.com/role-arn` annotation. With a `target_role_arn`, EKS assumes the target from the role of the association, so the findings of the target say `through` that role. That also holds when the target trusts the whole account and the files do not show the policy that allows the step. A target that is not statically known, is known only after apply, or names no role of `--iam-dir` is a warning. So is one that could also be a powerful role of another directory: Terraform files do not say which account a role is in. Without such a link it is reported on `IAMRole/...` or `IAMPolicy/...`.

`--iam-dir` reads `*.tf`, `*.tofu` and `*.json` files recursively, except in `.git` and `.terraform`. JSON can be a policy document, the output of `aws iam` commands such as `get-account-authorization-details`, or the output of `terraform show -json`. Every directory is a scope of its own: names and addresses resolve only within it. A symbolic link given as `--iam-dir` is refused. Two things to know:

- `*.tf.json` is not supported and gives a warning.
- A `*.json` file that is not valid JSON, such as a `tsconfig.json` with comments, is an error. Point `--iam-dir` at a directory that holds only Terraform and policies.

### AG009: what counts as administrator access

A statement that allows one of these actions, by name, with a wildcard or through `NotAction`:

- every action (`*`), or every IAM action (`iam:*`);
- on roles: `iam:AttachRolePolicy`, `iam:PutRolePolicy`, `iam:UpdateAssumeRolePolicy`;
- on policies: `iam:CreatePolicyVersion`, `iam:SetDefaultPolicyVersion`;
- on users and groups: `iam:CreateAccessKey`, `iam:CreateLoginProfile`, `iam:UpdateLoginProfile`, `iam:AttachUserPolicy`, `iam:PutUserPolicy`, `iam:AddUserToGroup`, `iam:AttachGroupPolicy`, `iam:PutGroupPolicy`;
- on EKS: `eks:CreateAccessEntry`, `eks:UpdateAccessEntry`, `eks:AssociateAccessPolicy`.

The IAM actions count when `Resource` covers every object of the type, such as `*` or `arn:aws:iam::123456789012:role/*`, and the two that add a policy to a role also when it covers the role itself. The EKS actions count on any cluster, because the agent runs in one. A `Deny` counts as it does for AG007.

A condition clears a statement only if it limits what can be changed or handed out, and only with an operator that is false when the key is absent, so not with `...IfExists` or `ForAllValues:`:

- `iam:PolicyARN`, `iam:PermissionsBoundary` and `eks:policyArn`, if no value can match an administrative policy. An AWS managed policy that is named in full is judged by its content. A value with a wildcard is compared with `AdministratorAccess`, `IAMFullAccess`, `PowerUserAccess`, `AmazonEKSClusterAdminPolicy` and `AmazonEKSAdminPolicy`: `arn:aws:iam::aws:policy/*` matches them, `arn:aws:iam::aws:policy/ReadOnly*` does not.
- `eks:principalArn`, if every value is a service-linked role (`role/aws-service-role/...`), which only an AWS service can use. With `StringLike` it clears nothing.
- for the IAM actions also a resource tag with a fixed value. `*` is none, and neither is `${aws:PrincipalTag/team}`, because the role itself can have that tag.

Session tags, addresses, regions and `eks:kubernetesGroups` clear nothing.

The finding is reported on the ServiceAccounts linked to the role, whatever its trust policy says. A role without such a link is reported only if its trust policy could let a pod in, and a policy that no role has is reported on `IAMPolicy/...`, because what it is for is not known. A policy that only users or groups have, by the files, is not reported: no pod gets their permissions. A role with AG009 can have AG007 too.

### Terraform in a gate

HCL is read statically. The tool does not run Terraform, so variables, locals, modules and functions other than `jsonencode` stay unresolved, and what depends on them is a warning, not a finding. A gate should therefore also read a plan, in which Terraform has resolved them:

```sh
terraform plan -out=tfplan
mkdir -p plan-json
terraform show -json tfplan > plan-json/plan.json
kubectl agentguard audit -f manifests/ --iam-dir . --all-subjects # in the directory of the Terraform files
```

Give the tool the plan and the `*.tf` files, as `--iam-dir .` does here, not the plan alone. In a plan, everything that depends on the ARN of a resource that does not exist yet is unknown. A policy that allows `iam:PassRole` on a role created by the same plan is then only a warning, while the `*.tf` file shows it. The same problem can be reported once for each source. `--strict` fails on whatever either source leaves unresolved, so it fits only a configuration without such warnings; one with a `module` block always has one. A plan can contain sensitive values, so do not publish the JSON.

## Which subjects are audited

By default `audit` selects subjects that look like an AI agent or automation. That is a keyword heuristic on the name of the subject and, for a ServiceAccount, on its namespace, its labels, and the names and label values of its workloads:

- Whole words: ai, rag, bot, bots, ci, cd, cicd, argo, flux, n8n, aider, devin.
- Anywhere in the text: agent, llm, gpt, mcp, codex, cursor, openhands, ollama, copilot, assistant, openai, anthropic, claude, gemini, bedrock, langchain, langgraph, crewai, autogen, genai, automation, runner, pipeline, deployer, jenkins, tekton, atlantis, terraform, argocd, gitlab, github, airflow, workflow.

The summary line says how many subjects were skipped, and how many of them only because of this heuristic. To choose otherwise:

- `--all-subjects` audits everything. Against a cluster it skips the identities of Kubernetes' own components that it recognizes by their names and default bindings, and the users and groups that EKS makes for itself, such as `eks:node-manager`, as long as they have only the bindings and roles, by their names, that EKS gives them. These are the 17 of EKS 1.37; another version can have some that are reported. Some remain, such as `kubeadm:cluster-admins` and `kube-apiserver-kubelet-client` in a cluster made by kubeadm. Offline it skips nothing.
- `--agent-label app.kubernetes.io/component=agent` audits the ServiceAccounts whose labels, or whose workloads' labels, match the selector. It selects no users or groups.
- `--subject agents/ai-agent` audits only what you name.

Except with `--subject`, these are always audited too, if any binding names them: `system:anonymous`, the groups `system:authenticated`, `system:unauthenticated`, `system:serviceaccounts`, `system:serviceaccounts:<namespace>` and `system:masters`. So are subjects with an AG007 or AG009 finding. A finding that many ServiceAccounts have only through one of these groups is reported once, on the group.

`-n NAMESPACE` limits the ServiceAccounts to those of the namespace and those that a RoleBinding in it names. A ServiceAccount of another namespace that gets its power from a ClusterRoleBinding is then not audited. The groups `system:serviceaccounts:<namespace>` are limited in the same way; users and other groups are not.

An IAM role that a Pod Identity association in `--iam-dir` or an `eks.amazonaws.com/role-arn` annotation links to a ServiceAccount is reported for that ServiceAccount, not on its own. With `-n`, the AG007 and AG009 findings of a ServiceAccount in another namespace are therefore left out, unless a RoleBinding in the namespace names it, and a warning says how many ServiceAccounts that affects. A live audit without `-A` is limited to the namespace of the kubeconfig in the same way. It lists only the ServiceAccounts of that namespace, so a role that an annotation in another namespace links is reported on its own instead.

A gate should use `--all-subjects`. With the heuristic, a pull request passes by calling its ServiceAccount `web`.

## GitHub Action

The Action audits the manifests of a checkout, writes SARIF and fails the job on findings.

```yaml
name: agentguard
on:
  pull_request:

permissions:
  contents: read

jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write # for the upload
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false

      - name: Audit agent permissions
        id: agentguard
        uses: alexremn/kubectl-agentguard@v0.26.0
        with:
          paths: |
            manifests
            deploy/rbac.yaml
          fail-on: high

      - name: Upload the findings to code scanning
        if: ${{ !cancelled() && steps.agentguard.outputs.sarif-file != '' }}
        uses: github/codeql-action/upload-sarif@v4
        with:
          sarif_file: ${{ steps.agentguard.outputs.sarif-file }}
```

Use the latest release in place of `v0.26.0`. Only v0.1.0 has the Action at another path, `alexremn/kubectl-agentguard/action@v0.1.0`. In a private repository, the upload also needs code scanning to be enabled and the permission `actions: read`.

### Inputs

| Input | Default | Meaning |
|---|---|---|
| `paths` | required | Manifest files or directories, one per line. Standard input is not supported. |
| `iam-dir` | | Directory of Terraform or JSON IAM policies. |
| `namespace` | | Audit only this namespace, and place objects without `metadata.namespace` in it. |
| `fail-on` | `low` | Lowest severity that fails the job. |
| `all-subjects` | `true` | Audit every subject. `false` uses the keyword heuristic. |
| `agent-label` | | Label selector of the ServiceAccounts to audit. When set, `all-subjects` is ignored. |
| `rules` | | YAML file with [your own rules](#your-own-rules). |
| `exceptions` | | YAML file with [accepted findings](#exceptions). |
| `strict` | `false` | Also fail the job, with exit code 1, when the audit has warnings, also about an exception that does not hold. |
| `sarif-file` | `agentguard.sarif` | Where to write the SARIF. The directory must exist; an existing file is replaced. |
| `version` | the ref of the Action | Release to install. Set it when you reference the Action by commit SHA or branch. |
| `binary` | | Path of an existing `kubectl-agentguard`; skips the download. |
| `token` | `github.token` | Token for the release download. The audit does not get it. |

### Outputs

| Output | Meaning |
|---|---|
| `exit-code` | Exit code of the audit: 0, 1 or 2. Empty when no audit ran. |
| `sarif-file` | Path of the SARIF result. Empty when the exit code is 1. |

### Using it as a gate

- Reference the Action by a release tag or, better, by the full commit SHA of one, and then set `version` to the tag. A tag can be moved; a commit cannot.
- On `pull_request`, GitHub runs the workflow file of the pull request, so its author can edit the gate away. Run it from a workflow that the pull request cannot rewrite, such as one that an organization ruleset requires, or make the check required and require a review by the owners of `.github/workflows`.
- Set `strict: 'true'` if your manifests resolve without warnings. Otherwise a reference to a role that is not in the files passes. Setting `namespace` avoids the warning about objects without one. A ServiceAccount with an IAM role annotation gives a warning unless `iam-dir` is set.
- Render Helm charts in an earlier step and name the rendered files in `paths`.
- `paths`, `iam-dir`, `rules` and `exceptions` may not contain `..`, and may not lead out of the workspace through a symbolic link. A link given as `paths` or `iam-dir` itself is refused wherever it leads.
- Linux and macOS runners are supported, X64 and ARM64. Windows runners are not.
- The archive is checked against the `checksums.txt` of the same release. That detects a corrupted or swapped archive, not a compromised release.

The upload step can log lines that say "found existing inconsistent fingerprint". They are expected. The tool sets `primaryLocationLineHash` itself, from the rule, the subject and the grants. The uploader would use the source line, and then a grant that becomes wider on the same line would match an alert that was already dismissed.

## Limits

A clean result means that no rule fired on what the tool could read. It does not mean that an agent is safe.

General:

- There is no runtime data. The tool cannot tell which permissions a workload uses, whether it uses its token, or whether a cluster is production.
- **Creating pods is a finding only when it gains more power** (AG010). Whoever can create pods or Jobs, or create or change Deployments and other workloads, can run as any ServiceAccount of the namespace and mount any Secret there. AG010 flags the first only for ServiceAccounts that have findings the subject lacks, and does not flag the Secrets at all, because nearly every subject that creates pods could mount them. `explain` shows every such grant as the escalation path `run-as`. AG010 reaches only the ServiceAccounts the audit knows of: those that the manifests define or that bindings, workloads or Pod Identity associations name, and in a live audit without `-A` only those of the namespace. A binding to a ServiceAccount that no longer exists still counts. It does not read admission policies that restrict `serviceAccountName`, so it can fire where admission would refuse the pod.
- Nor does any rule cover the following. The list is not exhaustive: a permission that is missing here is not thereby safe. A [rule of your own](#your-own-rules) can report the ones that matter to you.
  - Ways to more permissions: writing Roles and bindings without `bind` or `escalate` (Kubernetes limits it to what the subject already holds), `pods/proxy`, `sign` on signers (it takes the key of the CA too), writing ConfigMaps (in EKS clusters that use it, `aws-auth` maps IAM roles to groups such as `system:masters`; [`paths`](#from-aws-into-the-cluster) follows that, `audit` does not report it), creating PersistentVolumes (a `hostPath` volume reaches the files of a node), changing namespaces (their labels steer Pod Security admission), creating nodes and changing `nodes/status`, and APIServices.
  - Custom resources whose controller acts with more permissions than the subject, such as [Argo CD Applications](#through-argo-cd) and [Flux Kustomizations](#through-flux), or that start pods for the subject, such as [Argo Workflows and Tekton PipelineRuns](#through-argo-workflows-and-tekton), or that send Secrets for it, such as [cert-manager Issuers](#through-cert-manager), or their own token, such as [the stores of External Secrets](#through-external-secrets), or that do several of these, such as [Crossplane](#through-crossplane), which `paths` and `who-can` follow, and composite resources of Crossplane and ExternalSecrets.
  - The other objects of Velero, such as BackupStorageLocations, DeleteBackupRequests and PodVolumeBackups. [`paths --to data-loss`](#losing-data) follows them where they destroy a copy.
  - Secrets: creating, changing or deleting them, and reading those named in `resourceNames` (unless it comes with AG002's pod access).
  - Deletion of Pods, Deployments, DaemonSets, Services, ConfigMaps and PersistentVolumes.
  - Workloads that AG008 does not know: ReplicationControllers and pod templates in custom resources.
- Not read: webhook authorizers, ABAC and the Node authorizer. `aws-auth` and EKS access entries are followed by `paths` only, not by the other commands.
- Of the access to an EKS cluster, `paths` does not know whoever created the cluster, who can be its administrator without an entry or a line that shows it, and `mapAccounts`, which is a warning. A permission to change access entries counts whichever cluster it is limited to. Of a plan, it does not say that the groups or the username of an entry are known only after apply. If the access policies have more than 500,000 rules for all principals and namespaces together, `paths` ends with an error. It does not know the `aws-auth` of a live cluster, and says nothing about it.
- The authenticator decides who is in a group, so it is not visible in RBAC. A user or a group is audited with its own bindings and those of `system:authenticated`. Who is in `system:masters` is unknown.
- Exec, attach or port-forward in a single namespace without access to Secrets is not a finding. `explain` shows exec and attach as an escalation path.
- What cannot be resolved is a warning, and a warning changes the exit code only with `--strict`.
- The keyword heuristic, the database names of AG006 and the recognition of the identities of Kubernetes and EKS themselves, in `paths`, `who-can` and `audit --all-subjects` against a cluster, are heuristics on names and labels, which whoever can write roles and bindings controls: rights that somebody adds to a role of EKS itself are not reported for these identities. They can miss and they can match too much.
- The blast radius follows escalation paths for one step only; `paths` follows them all the way.
- `paths` and `who-can` know the steps that [paths](#paths) lists and no others, so what "nor does any rule cover" says above holds for them too. Nor do they follow what AG011, AG012, AG013 and AG015 report, or writes to admission policies: a subject with such a grant can reach more than they say. They take a namespace as a whole: a grant limited to one pod or workload counts as access to every ServiceAccount of its namespace (only the way over a node goes by the name of the pod), and a grant to change one role or binding as access to any. They do not follow constrained impersonation, which is a warning, `bind` on Roles, `bind` limited to ClusterRoles other than `cluster-admin`, `escalate` with only `create` (a new role could be aggregated into one that the subject has), or the way from a pod to the IAM role of its node. They reach the subjects that the input names; of the others only what all ServiceAccounts of a namespace are allowed. An IAM role belongs to the ServiceAccount that has the annotation or the Pod Identity association; one that a role trusts without either is not followed, although its token is enough, and `audit` reports a role on its own if no ServiceAccount is linked to it.
- Of a node, `paths` and `who-can` know only the tokens of the ServiceAccounts and IAM roles of the pods on it. They do not know the Secrets that these pods mount, the identity of the kubelet, or what a control plane node has: there it is cluster-admin. They read the Pod Security labels, but not other admission policies (such as Kyverno, Gatekeeper or ValidatingAdmissionPolicy), the defaults and exemptions in the configuration of the API server, or node types that run no privileged pods, such as EKS Fargate. They miss a pod whose way to the node is a PersistentVolume, an ephemeral container that it already has, or a Windows HostProcess container, and somebody who runs pods with one identity and changes the Pod Security label with another. If a grant names a pod, they find its workload by that name, and miss it when Kubernetes has shortened the name, as it does for a DaemonSet from 58 characters and a Deployment from about 47. In files, a pod that is over counts like one that runs. Against a cluster it does not, nor does a Job that has finished, although it can come back, such as a hook of Helm that is made anew with each upgrade. The tool believes the status there, which whoever can write `pods/status` or `jobs/status` can change. `audit`, `explain` and `suggest` do not follow a pod to its node at all; `audit` says so in a note.
- `paths --to data-loss` does not know every way to lose data. It follows the owner references of a claim one step, to the object that the claim names, and not beyond. Of the volumes without a claim it looks only at those that the cluster calls released and that have the reclaim policy `Retain`. It does not look at object storage, or at what somebody with rights in AWS can do to a disk or a stored snapshot. A snapshot on the same storage as the volume counts as a backup. Whether two volumes are for the same disk is only known for CSI volumes. A claim that can only be read by all its pods (`ReadOnlyMany`) counts like any other.
- `paths` stops with an error when the result would have more than 100,000 steps and resource names. Name a subject then.
- A pod has a token of the API server if it mounts that of its ServiceAccount or projects one with an audience that Kubernetes, kubeadm, k3s or RKE2 use by default. An audience of your own (`--api-audiences`, `--service-account-issuer`) is not known: a pod that turns automounting off and projects a token with it counts as one without a token. Nor does the audit read Secrets: a pod that mounts the Secret with the token of another ServiceAccount does not count as that one, for `paths --with` neither.
- `paths --with` takes the pods of a workload in the change to be what its manifest says. An admission webhook can give them more, and so can fields that the manifest omits and `kubectl apply` therefore leaves: `privileged` from the old one and `runAsUser: 0` from the new one are access to the node only together.
- A pod that belongs to a controller in the input is folded into it. Labels and Secret names that only the pod has are lost, so a label on such a pod alone does not select its ServiceAccount by the heuristic or by `--agent-label`. `--all-subjects` is not affected.
- `pods/dynamic` is alpha in Kubernetes 1.38, and envtest had no API server for 1.38 when this was written. AG001 is tested as an RBAC grant, not against the live subresource. The integration tests are set up for Kubernetes 1.34 and 1.37.

Offline:

- Only roles in the files and the seven built-in ones resolve. A role that aggregates others is a warning if none of them is in the files; if some are, the rest cannot be known.
- A symbolic link is refused only as the last component of a path given to `-f` or `--iam-dir`. A parent directory that is a link is followed. The Action checks the whole path against the workspace.

Live:

- With `-n`, ServiceAccounts and workloads are listed in that namespace only. A ServiceAccount of another namespace that a RoleBinding names is audited for its grants, but without AG008, its IAM role annotation and its labels.

AG007 and AG009:

- **Only administrative IAM permissions are assessed**: the actions that AG007 and AG009 name, and nothing else. A role with `s3:*`, `secretsmanager:*`, `ssm:*`, `rds:*`, `dynamodb:*`, `kms:*`, `lambda:*` or `ec2:*` on everything has no finding, although a hijacked agent could read or delete all of that data. Review those policies yourself.
- Less known ways to administrator access are not assessed either, such as `iam:DeleteRolePermissionsBoundary`, `ssm:SendCommand` to an instance with a stronger role, or changing the code of a Lambda function that has one.
- A role with a pinned trust policy that has only `iam:PassRole` or `eks:CreatePodIdentityAssociation` has no finding, also if it can pass every role.
- AG009 knows what a customer managed policy allows that a condition names (`iam:PolicyARN`, `iam:PermissionsBoundary`) only if a JSON file in `--iam-dir` has the policy with its ARN. Otherwise the condition counts as a limit, also if the policy allows everything. A wildcard that matches only other administrative policies of AWS, such as `AdministratorAccess-*`, counts as a limit too.
- Nor does AG009 know whether the one role, user or policy that a `Resource` or a tag names is powerful, or is a policy of the role itself.
- If a `Resource` or the value of a condition is known only to Terraform, AG009 takes it as a limit, with a warning.
- A Pod Identity association is known only from `--iam-dir`. Without it, neither `audit` nor `explain` can tell that a ServiceAccount has a role through one.
- Terraform is read statically; see [Terraform in a gate](#terraform-in-a-gate). Values known only after apply are missing from a plan.
- A tag condition whose value Terraform computes counts as a condition.
- If an address is defined more than once, for example in an override file, all definitions are audited together without their `Deny` statements, with a warning. Terraform would merge them.
- Permission boundaries and service control policies are not taken into account.
- AWS managed policies are a snapshot from the release. AWS can change one afterwards.
- `sts:AssumeRole` is followed to the roles in `--iam-dir`. A role that trusts a whole account is taken to trust the account of the caller. An ARN means the role of that name in the same directory, if there is one, unless the files say which account each role is in, as the output of `aws iam` does. If a role with power in another directory could be meant, or one whose name only Terraform knows, that is a warning. If a trust policy has the ID of a role (`AROA...`) in place of its ARN, as AWS shows it at times, the role is found only if the JSON of the state or of `aws iam` has that ID; else there is no warning. Conditions other than the session tags, such as `sts:ExternalId`, do not stop it.
- `sts:TagSession` in the trust policy of the next role counts whichever AWS principal its statement names, and a `Deny` of it does not count. A step that AWS refuses for that reason is still reported.
- If the directory has an association of a role that leaves the session tags on, the role is taken to have no other one that turns them off.
- A trust policy whose AWS principal Terraform computes is followed only from a role that a policy allows to assume it. If there is none and the role has permissions that AG007 or AG009 would report, that is a warning.
- AWS managed policies attached to users and groups in JSON input are not read.
- In JSON input, AG007 audits customer managed policies on their own and not through the roles they are attached to, so a pinned trust policy does not clear them. AG009 follows the attachment to the role, except in a plan that also creates the policy, whose ARN is not known yet. Findings from JSON have no useful line number.

Output:

- `-o yaml` and the values in the YAML of `suggest` escape control characters, but they can still carry bidirectional and zero-width characters from names in the input. The table, JSON, SARIF and the comments of `suggest` cannot.

## Design decisions

- Offline, the built-in roles always keep their default rules, even if a manifest defines a smaller `edit`. The input is what a pull request contains, so it is not trusted.
- AG002 reads "multi-namespace" as cluster-wide or two or more namespaces.
- `audit` defaults to the keyword heuristic, the Action to all subjects. Both fail on `low` and above by default.
- Warnings do not fail a run unless `--strict` is set.
- The blast radius counts what the escalation paths reach, which can make it higher than the severity of any finding.
- `suggest` narrows only what a rule flags and never guesses what is unused. It removes an entry such as `*/proxy` as a whole, with everything else that it matches.
- `explain`, `who-can`, `suggest` and `paths` without `--with` do not use exit code 2.
- Windows binaries are built, although the Action does not support Windows runners.

## Development

Everything runs in Docker, so only Docker and `make` are needed.

| Target | What it does |
|---|---|
| `make check` | The gate for a commit: `fmt-check`, `vet`, `lint`, `lint-integration`, `test`, `lint-ci`. Also the default target. |
| `make build`, `make build-linux` | Build `bin/kubectl-agentguard` for the host, or `bin/kubectl-agentguard-linux`. |
| `make test` | Unit tests with the race detector. Narrow with `PKG=./pkg/audit/... RUN=TestName`. |
| `make cover` | The same with a coverage floor of 80%. |
| `make test-integration` | Tests against a real kube-apiserver and etcd (envtest), for each version in `ENVTEST_K8S`. |
| `make e2e` | Runs the built binary on the examples. |
| `make sarif-check SARIF=FILE` | Validates a SARIF file against the 2.1.0 schema. Needs network. |
| `make fmt`, `make fmt-check`, `make vet`, `make lint`, `make lint-integration` | Go formatting and linters. |
| `make lint-ci` | shellcheck and actionlint. |
| `make release-check` | Checks `.goreleaser.yaml`. |
| `make tidy`, `make third-party-licenses`, `make clean` | Housekeeping. |

[docs/architecture.md](docs/architecture.md) describes the code and [examples/README.md](examples/README.md) the examples. Report security problems as [SECURITY.md](SECURITY.md) says.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
