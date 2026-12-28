# Security Policy

## Supported versions

kubectl-agentguard is pre-1.0; only the latest released minor receives fixes.

## Reporting a vulnerability

Please report security issues **privately** via a GitHub Security Advisory:

https://github.com/alexremn/kubectl-agentguard/security/advisories/new

or by email to **security@doneright.dev**.

Do **not** open a public issue for a suspected vulnerability.

You will get an answer as early as possible, within a week at the latest. A
remediation plan or fix timeline follows shortly after triage.

## Scope

### Live mode: list requests only

Without `-f`, every command that reads a cluster sends only `list` requests, and
only to the API server named in your kubeconfig: Roles, ClusterRoles,
RoleBindings, ClusterRoleBindings, ServiceAccounts, Pods, Deployments,
StatefulSets, DaemonSets, ReplicaSets, Jobs and CronJobs, and for `paths` and
`who-can` Namespaces and, where Argo CD runs, its AppProjects. Only `paths --to data-loss` and `--to pvc:...` also list
PersistentVolumeClaims, PersistentVolumes, VolumeSnapshotContents and, of
Velero, Backups, BackupStorageLocations, PodVolumeBackups and DataUploads, but
never what is stored in a volume or in a backup. No command reads Secrets or creates, changes or deletes
anything. There is no telemetry and no background service. A credential plugin
configured in your kubeconfig runs as it does for `kubectl`.

The ServiceAccount or user that runs a live audit needs `list` on these
resources and nothing else; the README has the ClusterRole. If RBAC objects or
ServiceAccounts cannot be listed, the audit fails. If a workload kind cannot be
listed, the audit goes on with a warning and AG008 is incomplete. If namespaces
cannot be listed, `paths` and `who-can` go on with a warning. The same holds for
AppProjects, VolumeSnapshotContents and the objects of Velero, but not for the volumes and
claims.

`suggest` prints a proposed role to standard output. It applies nothing; review
the proposal before you do.

### Offline mode: untrusted manifests, no network

With `-f`, the tool reads only the files and directories given to `-f`, `--with`
and `--iam-dir`, and the files given to `--baseline`, `--exceptions` and
`--rules`, which it trusts: they decide which findings there are. It does not
load a kubeconfig and makes no network calls. `paths --with` without `-f` reads
the files of a change and the cluster, and still sends only `list` requests.

Those files are treated as hostile, because in a pull request anyone can write
them:

- Their content is parsed, never executed. Terraform is not run, and a file
  named by a manifest or a Terraform file is not read.
- A symbolic link found inside a given directory is not followed. There is a
  warning, for manifests only if the link could hide one. For `--with` it is an
  error.
- A path given to `-f`, `--with` or `--iam-dir` that is itself a symbolic link to a file
  or directory is refused with an error. This applies to the last component of
  the path only: a parent directory that is a link is followed. A link to a pipe
  is read by `-f` and `--with`, so that `-f <(command)` works.
- `.git` is skipped, and under `--iam-dir` also `.terraform`. Every other
  dot-directory is read.
- A file larger than 20 MiB is an error.

Control, bidirectional, zero-width and similar characters in names are replaced
with `?` in the table, in the comments that `suggest` writes and in the tool's
own messages on standard error, and escaped in JSON and SARIF. The YAML output (`-o yaml`,
and the values in the YAML of `suggest`) escapes control characters, but can
still carry bidirectional and zero-width characters from the input.

What the tool cannot resolve is a warning, and a warning does not change the
exit code unless `--strict` is set.

### GitHub Action

The Action downloads a release with `gh` from this repository and verifies the
archive against the `checksums.txt` of the same release before it unpacks it.
That detects a corrupted or swapped archive, not a compromised release: whoever
can replace the archive there can replace `checksums.txt` too. With the `binary`
input nothing is downloaded or verified. The token goes to `gh` only, not to the
audit.

`paths` and `iam-dir` may not contain `..`. They and `sarif-file` may not lead
out of the workspace through a symbolic link, wherever in the path it is. A path
outside of the workspace that never enters it is the choice of the workflow's
author and is allowed. The checks cover links that are in the checkout; a link
that an earlier step of the job creates outside of the workspace is not covered.

While the tool prints, workflow commands are disabled, so text in a manifest
cannot act as one.

On `pull_request`, GitHub runs the workflow file of the pull request. The Action
cannot protect a gate that the author of a pull request can edit; the README
says how to.

### What we want to hear about

- Any request to a cluster other than `list`, or any read of a Secret.
- Any path where the tool sends data **anywhere other than** the configured API
  server, or uses the network in offline mode.
- Manifest, Terraform or JSON input that makes the tool execute something, read
  a file outside the given paths, crash, or run without bound.
- Input that injects terminal escape sequences, GitHub workflow commands, or
  YAML beyond the proposed roles into the output.
- Leakage of credentials, tokens or kubeconfig contents into output, logs or
  error messages.
- A way around the Action's input validation or checksum verification.
- A dangerous permission that a rule (AG001-AG013) documents but misses, where
  the manifest is written to evade it: for a gate, a false negative is a
  security bug. The gaps listed under "Limits" in the README are known.
