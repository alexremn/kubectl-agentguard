# Changelog

All notable changes to this project are documented in this file. The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project follows [Semantic Versioning](https://semver.org/).

## Unreleased

### Added

- AG009 (CRITICAL): an IAM role that has administrator access, or can give it to itself, is a finding whatever its trust policy says. Before, a role with `AdministratorAccess` behind a trust policy that names one ServiceAccount had no finding at all. An audit with `--iam-dir` can therefore fail where it passed.
- `explain` lists the IAM roles of a ServiceAccount and says which of them were not assessed, and why. In JSON and YAML that is the new list `iamRoles`.
- The summary line of `audit` says how many subjects were skipped only because they do not look like an agent, and points to `--all-subjects`.
- A warning when an IAM action that leads to administrator access is allowed with a `Resource` or a condition value that only Terraform knows. With `--strict` it makes the exit code 1 where it was 0.

### Changed

- `explain` prints `no rule matched, which is not proof of safety` in place of the blast radius `LOW`. In JSON and YAML `blastRadius` is still `LOW`.
- The warnings about IAM roles that were not evaluated name AG009 too.
- **Breaking:** the GitHub Action moved to the root of the repository. Change `uses: alexremn/kubectl-agentguard/action@v0.1.0` to `uses: alexremn/kubectl-agentguard@vX.Y.Z`. Workflows that stay on v0.1.0 keep working, but a Dependabot update keeps the old path, which later releases do not have.

### Documentation

- The README says which IAM permissions are not assessed, lists more RBAC permissions that no rule covers, and says in the quick start that `audit -A` audits only subjects that look like an agent.

## 0.1.0 - 2026-12-19

First release.
