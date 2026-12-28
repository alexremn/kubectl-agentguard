# Architecture

kubectl-agentguard is a pipeline: read everything, resolve who holds what, run the rules, print. No step writes to a cluster, and only the loaders do input.

```
 manifests (-f)      cluster        Terraform / JSON (--iam-dir)
       |                |                     |
 kube.LoadFiles    kube.LoadLive           eks.Load
       \               /                      |
        kube.Snapshot                   eks.Inventory
               \                          /      \
                \                        /     eks.Check, eks.CheckAdmin
                 +-----> resolver <-----+---------+
                            |
        grants, workloads and IAM violations of each subject
                            |
             rules AG001-AG013, escalation paths
              /             |              \
        audit.Report  audit.Explanation  audit.Suggestion
              \             |              /
               render (table, json, yaml, sarif)
                            |
                stdout, stderr, exit code
```

## Packages

| Package | Responsibility |
|---|---|
| `cmd/kubectl-agentguard` | `main`: runs the command, prints the error, maps it to the exit code. Turns a panic into exit code 1, because Go would use 2, the code for findings. |
| `pkg/cmd` | The cobra commands, their flags, the choice between files and a cluster, and the verdicts of `audit` and `paths --with`. |
| `pkg/kube` | Loads manifests or lists from a cluster into a `Snapshot`, and lays a change over one. |
| `pkg/eks` | Loads Terraform and JSON IAM files into an `Inventory` and checks the session-tag conditions for AG007 and the administrative actions for AG009. Knows nothing about Kubernetes objects. |
| `pkg/audit` | The resolver, the rules, subject selection, escalation paths, blast radius, `explain` and `suggest`. Does no input or output. |
| `pkg/render` | Writes the results, and holds the one definition of an unsafe character. |
| `internal/buildinfo` | Version, commit and date, set at build time. |
| `action.yml`, `action` | The composite GitHub Action: its definition, `entrypoint.sh`, and Go tests that run the script. |
| `test` | `integration` runs the CLI against a real kube-apiserver (envtest); `e2e.sh` runs the built binary on the examples. |

## Loading

A `Snapshot` has the ServiceAccounts, Roles, ClusterRoles and bindings as Kubernetes types, and every workload reduced to its ServiceAccount, its automount setting, its labels and the names of the Secrets it references. Offline it also has the file and line of each object.

Both loaders fold a workload into the controller that owns it: the Pods and ReplicaSets of a Deployment are the Deployment. This happens only if the controller was loaded too and has the same ServiceAccount and automount setting, because a manifest can claim any owner. Only the live loader marks pods and Jobs as finished, for the same reason.

The live loader sends `list` requests in pages of 500. A failure on RBAC objects or ServiceAccounts is an error, because the audit would miss grants and still look clean. A forbidden workload resource is a warning.

In an `Inventory`, every directory is a scope of its own. Terraform expressions are never computed: literals, templates and `jsonencode` of literals are read, and everything else is marked as unknown. An unknown part is a warning or, in a trust policy, makes the role count as not pinned.

## Resolver

The resolver turns a `Snapshot` into grants: one rule of one role, held by one subject through one binding, in one namespace or cluster-wide.

- Matching of verbs, API groups and resources is ported from `pkg/apis/rbac/v1/evaluation_helpers.go` of Kubernetes v1.38.0 (`match.go`). The port tests one entry at a time, so that a finding can name the entries that matched.
- `resourceNames` follow the API server: a request without a name, such as `create` on a resource or `deletecollection`, is not allowed by a rule that is limited to names.
- A RoleBinding to a ClusterRole grants its rules in the namespace of the binding. Cluster-scoped resources do not count there.
- Aggregated ClusterRoles are resolved by the tool, also transitively, since no controller does it for files.
- Offline, seven default ClusterRoles of Kubernetes v1.38.0 are embedded. They are always combined with a definition of the same name in the files, because a manifest cannot shrink them: the API server restores the default permissions when it starts.
- A role that is defined more than once counts with the rules of all definitions, with a warning. A role that is missing is a warning.
- A ServiceAccount inherits from `system:serviceaccounts`, `system:serviceaccounts:<namespace>` and `system:authenticated`, a user from `system:authenticated`, and `system:anonymous` from `system:unauthenticated`. Other memberships are not visible in RBAC. A user named `system:serviceaccount:<namespace>:<name>` is that ServiceAccount.
- The default binding of `cluster-admin` to `system:masters` is the only grant that is left out.

## Rules, findings and blast radius

AG001-AG006 and AG011-AG013 are functions over the grants of a subject (`rbacRules` in `rules.go`). Most are lists of probes, such as "create or get on pods/exec". The entries of a grant that answer a probe become the evidence of the finding. AG007 and AG009 take the violations that `eks.Check` and `eks.CheckAdmin` found and assign them to the ServiceAccounts linked to the role. AG007 asks who can get the role, so a pinned trust policy clears it. AG009 asks what the role can do, so nothing about the trust policy does. AG008 looks at the workloads of a subject that has a finding of `rbacRules` of its own. AG010 (`rule_ag010.go`) takes the grants of the `run-as` path, and those that change the image of a pod, and compares the findings of the ServiceAccounts in their scope with the subject's own, by rule and place. The findings of the accounts are collected once per scope, with a number for every place. Each subject is then compared with every account of its scopes by those numbers, which stays cheap for thousands of accounts.

A subject has at most one finding per rule, with all the evidence in it. A finding that rests on one broad group alone is reported on the group, if the group is audited too.

Escalation paths answer what the subject could do next: take full control, run a pod as another ServiceAccount, run commands in its pods, mint its token, impersonate, get around the RBAC escalation check, or change admission webhooks and policies. The first four list the ServiceAccounts they reach whose blast radius is HIGH or above. The blast radius of a subject is the highest of its findings, MEDIUM if it has a path, and the highest finding, from HIGH up and other than AG008, of the reached accounts, one step deep. It is information: the exit code depends on findings only.

## paths and who-can

`Paths` builds one graph of all steps and searches it backwards from the goal, breadth first, so the way it finds is a shortest one. A step does not lead to every ServiceAccount of a namespace but to one key that stands for them. That keeps the graph linear in the grants and the subjects, also where everybody reaches everybody. A new kind of step belongs in `newReach`. Some steps go through a controller that acts with its own permissions: `veleroServers` (`velero_hooks.go`) finds the ServiceAccounts of the Velero servers and whether they may run commands or pods, and whoever may write their objects gets a step to those that may. `argoCDs` (`argocd.go`) does the same for the application controllers of Argo CD. What its projects allow (`reachedBy` in `argocd_places.go`) decides whether the step leads to the ServiceAccount or only to the keys of some namespaces. What is not known about a project counts as allowed. These steps can have many keys, one or two for each namespace, so each project is compared once and the results are sets of bits, and beyond a limit the projects count as open. `fluxControllers` (`flux.go`) finds the controllers of Flux, whose step only acts as an account if Flux is locked down. Argo Workflows and Tekton (`workflows.go`) are different: they start the pod that the author describes, so the step leads where a new pod does (`newPodKeys`), and the permissions of the controller do not matter. For cert-manager (`certmanager.go`) both matter: an Issuer leads to the Secrets, and the ServiceAccounts, of its namespace that the controller may read or make a token of. A store of External Secrets (`externalsecrets.go`) leads to the ServiceAccount of the controller. If that has an IAM role, the step only acts as it, because the token that a store gets is of no use for AWS. `who-can` is the same search with a permission as the goal; an integration test compares its direct holders with the answers of the API server.

The loss of a claim (`data_loss.go`) is a goal like the others, with a set of keys that depends on the claim: its reclaim policy, who mounts it, its StatefulSet. Many claims have the same keys, so `lossWays` searches once for each set. That a snapshot must be destroyed too is no step but a second question about the same subject: it reaches the loss if there is a way to the claim and one to each snapshot and each copy in a Velero backup (`destroysBackups`). For a copy in a location that is read-only it takes two ways, one to open the location and one to make Velero delete (`velero.go`). `claimUses` finds what mounts each claim before the graph is made, so that a permission on a named pod gets keys only for workloads that matter. `Snapshot.Volumes` is nil unless one of these goals was asked for, or the input is files.

`paths --with` lays the manifests of a change over the snapshot (`Snapshot.With`) and compares the paths (`ComparePaths`). Whoever writes the change may want to hide something. So a path counts as added if it is there with the old and the new objects side by side, which the resolver reads as their union: nothing that a change seems to take away can hide what it adds, whatever `kubectl apply`, the API server or a controller makes of it. What a change removes comes from the state in which each new object replaces the old one. There, the rules that a controller of the cluster filled into aggregated ClusterRoles are resolved again, because the roles they come from can have changed. The comparison leaves out no identity of Kubernetes or EKS, a workload of the change does not disappear behind the owner that it names, and a symbolic link that `kubectl apply` would read is an error. Users and groups count on both sides if either names them, since they are no objects that a change creates. A path belongs to a subject, not to its pods, so the comparison looks at the pods on their own as well (`podWays`): a pod reaches what its ServiceAccount does only if it gets a token of it, and more over its node if it is privileged.

On EKS, IAM roles and users are subjects of `Paths` too (`addClusterAccess`). `pkg/eks` reads who gets into the cluster, from access entries and `aws-auth`, and keeps its warnings about that apart (`AccessWarnings`), so that `audit --strict` does not fail on them. The rules of an access policy become grants of the principal, and from there on everything is as for the others. A pod gets the token for its IAM role also when it mounts none of its ServiceAccount, so the comparison looks at that way on its own (`throughPodRole`). Roles that administer AWS are in the graph as well, because they can make an access entry, but only those that a pod or a listed role gets stay in it (`dropUnreached`). The session of a role has the tags of Pod Identity or not, and with them it gets only roles that allow `sts:TagSession`; so a role is two places in the search (`statesOf`). Whether a cluster still reads `aws-auth` is not known, so `ComparePaths` compares a second time without the steps over a change of it, and adds what only that finds.

## suggest

`suggest` has no opinion of its own about what is dangerous. It starts with the direct grants of the subject and asks the same functions that `audit` uses, `evaluateRBAC` and then `runAsFinding` for AG010, what they flag. For the IAM roles that AG010 looks at it needs `--iam-dir`, as `audit` does. It removes exactly that evidence, or replaces it with a narrower grant, and asks again until no finding is left. Wildcards go first, because what they stand for is known only once they are gone. The loop is bounded, and not converging is an error, not a result with findings in it.

A new rule in `rbacRules` is therefore covered by `suggest` without a change there.

## Trust boundaries

**Offline input is hostile.** In CI it is what a pull request contains.

- Content is parsed, never executed. Files are limited to 20 MiB and nested lists to eight levels. HCL that nests deep enough to exhaust the parser is rejected.
- What a parser would silently drop from a manifest is an error: duplicate keys, and content after the end of a YAML document.
- Symbolic links found in a directory are not followed. Manifests in a directory are opened through `os.Root`, so a link that appears during the walk cannot lead out of it. A link as the last component of a given path is refused, but links among its parent directories are followed.
- Names cannot exempt anything: the embedded roles cannot be redefined, and `--all-subjects` skips no identity.
- The table, the comments of `suggest` and the tool's own messages on standard error replace control, bidirectional, zero-width and similar characters with `?`. JSON and SARIF escape them. YAML escapes control characters only.

**The cluster is trusted to answer honestly**, but its names go through the same output functions.

**The GitHub Action** adds its own checks. Inputs reach the script through the environment, never as part of its text. `paths` and `iam-dir` may not contain `..`, and a path that goes through the workspace must end in it once all links are resolved; the latter holds for `sarif-file` too. The archive is verified against the `checksums.txt` of its release before it is unpacked. The token goes to `gh` only. Workflow commands are disabled while the tool prints.

## Output

Output is deterministic: everything is sorted, so the same input gives the same bytes. `examples/expected` holds the output for the examples, and a test compares it.

SARIF results carry two fingerprints with the same hash of the rule, the subject and the grants: `agentguard/v3`, and `primaryLocationLineHash`, which is the one GitHub reads. A grant that becomes wider is a new alert, also where the old one was dismissed. Moving a role to another line or file is not.

## Exit codes

| Code | When |
|---|---|
| 0 | No error, and for `audit` no finding at or above `--fail-on`. |
| 1 | Any error, including usage errors and panics, and `audit --strict` with warnings but no such finding. |
| 2 | `audit` with a finding at or above `--fail-on`. |

`pkg/cmd` returns an `ExitError` for code 2. `main` is the only place that calls `os.Exit`.
