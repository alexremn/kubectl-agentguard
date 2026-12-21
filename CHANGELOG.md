# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- A warning when a Pod Identity association has a `target_role_arn` that is not statically known or not a role of `--iam-dir`. The pod gets the credentials of that role, and before it was left out without a word. With `--strict` the warning makes the exit code 1 where it was 0.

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
