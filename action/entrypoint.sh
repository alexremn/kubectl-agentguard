#!/usr/bin/env bash
# The script of the composite action in action.yml: installs the released
# kubectl-agentguard (or takes the binary it is given), writes the audit as
# SARIF to a file and prints it as a table to the log. Exits with the exit
# code of the audit: 0 clean, 2 findings at or above fail-on, 1 error (or, with
# strict, warnings).
#
# Environment: the AGENTGUARD_* variables and GH_TOKEN from action.yml, and
# the runner's RUNNER_OS, RUNNER_ARCH, RUNNER_TEMP, GITHUB_WORKSPACE and
# GITHUB_OUTPUT.
# Runs on the bash 3.2 of macOS runners too.

set -euo pipefail

# The token is for the download alone: no other program gets it.
gh_token="${GH_TOKEN:-}"
unset GH_TOKEN GH_ENTERPRISE_TOKEN

work=
trap '[[ -z "$work" ]] || rm -rf "$work"' EXIT

# esc keeps untrusted text inside one workflow command: the runner reads
# every output line that starts with "::" as a command.
esc() {
  local s="${1//%/%25}"
  s="${s//$'\r'/%0D}"
  printf '%s' "${s//$'\n'/%0A}"
}

fail() {
  printf '::error::%s\n' "$(esc "$*")"
  exit 1
}

boolean() {
  [[ "$2" == true || "$2" == false ]] || fail "input $1 must be true or false, not '$2'"
}

# parse_inputs checks the inputs and fills args, the arguments of both runs.
parse_inputs() {
  local path paths=0 dir workspace
  physical "$GITHUB_WORKSPACE" || fail "the workspace '$GITHUB_WORKSPACE' is not a directory"
  workspace="$dir"
  args=(audit)
  while IFS= read -r path; do
    [[ "$path" =~ [^[:space:]] ]] || continue
    [[ "$path" != - ]] || fail "input paths must name files or directories: '-' (standard input) is not supported"
    check_read_path paths "$path"
    args+=(-f "$path")
    paths=$((paths + 1))
  done <<<"$AGENTGUARD_PATHS"
  ((paths > 0)) || fail "input paths is empty: name at least one manifest file or directory"

  if [[ -n "$AGENTGUARD_IAM_DIR" ]]; then
    check_read_path iam-dir "$AGENTGUARD_IAM_DIR"
    args+=(--iam-dir "$AGENTGUARD_IAM_DIR")
  fi
  if [[ -n "$AGENTGUARD_RULES" ]]; then
    check_read_path rules "$AGENTGUARD_RULES"
    args+=(--rules "$AGENTGUARD_RULES")
  fi
  if [[ -n "$AGENTGUARD_EXCEPTIONS" ]]; then
    check_read_path exceptions "$AGENTGUARD_EXCEPTIONS"
    args+=(--exceptions "$AGENTGUARD_EXCEPTIONS")
  fi
  [[ -z "$AGENTGUARD_NAMESPACE" ]] || args+=(-n "$AGENTGUARD_NAMESPACE")

  boolean all-subjects "$AGENTGUARD_ALL_SUBJECTS"
  # The tool accepts only one of the two, and all-subjects is on by default.
  if [[ -n "$AGENTGUARD_AGENT_LABEL" ]]; then
    args+=(--agent-label "$AGENTGUARD_AGENT_LABEL")
  elif [[ "$AGENTGUARD_ALL_SUBJECTS" == true ]]; then
    args+=(--all-subjects)
  fi

  case "$AGENTGUARD_FAIL_ON" in
    low | medium | high | critical) args+=(--fail-on "$AGENTGUARD_FAIL_ON") ;;
    *) fail "input fail-on must be low, medium, high or critical, not '$AGENTGUARD_FAIL_ON'" ;;
  esac
  boolean strict "$AGENTGUARD_STRICT"
  [[ "$AGENTGUARD_STRICT" == false ]] || args+=(--strict)

  # A line break would add an output of its own to $GITHUB_OUTPUT.
  [[ -n "$AGENTGUARD_SARIF_FILE" && "$AGENTGUARD_SARIF_FILE" != *[$'\n\r']* ]] ||
    fail "input sarif-file must be a path on one line"
  resolve_sarif_file
}

# physical sets dir to the directory $1 with every link resolved. The "." at
# the end keeps line breaks in a name, which $(...) drops from the end. bash
# keeps a "//" at the start of a path, which is "/" on Linux and macOS.
physical() {
  dir="$(cd -P -- "$1" 2>/dev/null && pwd -P && echo .)" || return 1
  dir="${dir%$'\n'.}"
  [[ "$dir" != //* ]] || dir="${dir#/}"
}

# stay_in_workspace <input> <given> <path> <resolved> fails when <path>, the
# absolute form of what was <given>, goes through the workspace to a place
# outside of it; <resolved> is the physical directory it ends in.
#
# The rule: when any directory on the way, resolved, is the workspace or lies
# below it, the end must be in the workspace too. The links a pull request
# commits are all in the workspace, so a path has to enter it to go through
# one, however the path is spelled. A path that never enters it is the choice
# of the workflow's author.
stay_in_workspace() {
  local input="$1" given="$2" ancestor="${3%/*}" resolved="$4" dir
  while [[ -n "$ancestor" ]]; do
    physical "$ancestor" || fail "input $input: could not resolve '$ancestor', a directory of '$given'"
    if [[ "$dir/" == "$workspace"/* ]]; then
      [[ "$resolved/" == "$workspace"/* ]] || fail "input $input '$given' leaves the workspace"
      return 0
    fi
    ancestor="${ancestor%/*}"
  done
}

# check_read_path <input> <given> applies the rule to a file or directory the
# tool will read. A path with nothing at its end is left for the tool to report.
# That holds only without "..": the tool removes "missing/.." from a path as
# text, so it can find something where the shell finds nothing.
check_read_path() {
  local input="$1" given="$2" path end target dir
  [[ "/$given/" != */../* ]] || fail "input $input '$given' must be written without '..'"
  path="$given"
  [[ "$path" == /* ]] || path="$PWD/$path"
  [[ -e "$path" ]] || return 0
  # A file can be a link itself. The chain ends, because the file exists.
  end="$path"
  while [[ ! -d "$end" && -L "$end" ]]; do
    target="$(readlink -n "$end" && echo .)" || fail "input $input: could not resolve '$given'"
    target="${target%.}"
    [[ "$target" == /* ]] || target="${end%/*}/$target"
    end="$target"
  done
  [[ -d "$end" ]] || end="${end%/*}/"
  physical "$end" || fail "input $input: could not resolve '$given'"
  stay_in_workspace "$input" "$given" "$path" "$dir"
}

# resolve_sarif_file sets sarif_path, where the result is written: the input
# with the links in its directory resolved, which must follow the same rule.
resolve_sarif_file() {
  local given="$AGENTGUARD_SARIF_FILE" path dir
  path="$given"
  [[ "$path" == /* ]] || path="$PWD/$path"
  physical "${path%/*}/" || fail "input sarif-file: the directory of '$given' does not exist"
  stay_in_workspace sarif-file "$given" "$path" "$dir"
  sarif_path="$dir/${path##*/}"
  [[ ! -d "$sarif_path" ]] || fail "input sarif-file '$given' is a directory"
}

# use_given_binary takes a relative path from the workspace and never looks
# it up in PATH, so the file checked here is the file that runs.
use_given_binary() {
  bin="$AGENTGUARD_BINARY"
  [[ "$bin" == /* ]] || bin="$PWD/$bin"
  [[ -f "$bin" && -x "$bin" ]] || fail "input binary: '$AGENTGUARD_BINARY' is not an executable file"
}

# detect_platform sets os, arch and sha256 for the runner.
detect_platform() {
  case "${RUNNER_OS:-}" in
    Linux)
      os=linux
      sha256=(sha256sum)
      ;;
    macOS)
      os=darwin
      sha256=(shasum -a 256)
      ;;
    *) fail "unsupported runner OS '${RUNNER_OS:-}'; supported: Linux, macOS" ;;
  esac
  case "${RUNNER_ARCH:-}" in
    X64) arch=amd64 ;;
    ARM64) arch=arm64 ;;
    *) fail "unsupported runner architecture '${RUNNER_ARCH:-}'; supported: X64, ARM64" ;;
  esac
}

# download fetches one archive and checksums.txt of the release into $work
# and verifies the archive before anything is extracted.
#
# That detects an archive that was corrupted or swapped relative to
# checksums.txt. It does not detect a compromised release: whoever can
# replace the archive there can replace checksums.txt too.
download() {
  local version="$1" archive="$2" repo="$AGENTGUARD_REPOSITORY" server="$AGENTGUARD_SERVER_URL"
  local repo_re='^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$' server_re='^https://[A-Za-z0-9][A-Za-z0-9.-]*$'
  local expected actual
  [[ "$repo" =~ $repo_re ]] || fail "repository '$repo' is not owner/name"
  [[ "$server" =~ $server_re ]] || fail "server URL '$server' is not https://<host>"

  # gh talks to github.com unless GH_HOST names another host, and reads the
  # token of a GitHub Enterprise Server host from GH_ENTERPRISE_TOKEN. The
  # token belongs to the instance this runner serves, so it goes only there.
  GH_HOST="${server#https://}" GH_TOKEN="$gh_token" GH_ENTERPRISE_TOKEN="$gh_token" \
    gh release download "$version" --repo "$repo" --pattern "$archive" --pattern checksums.txt --dir "$work" ||
    fail "could not download $archive and checksums.txt from release $version of $repo"
  # gh succeeds when any one pattern matches.
  [[ -f "$work/$archive" && -f "$work/checksums.txt" ]] || fail "release $version lacks $archive or checksums.txt"

  # The name is compared as a string with the second field, so a line for
  # another file whose name contains this one cannot match.
  expected="$(awk -v name="$archive" '$2 == name { n++; hash = $1 } END { if (n == 1) print hash }' "$work/checksums.txt")"
  [[ "$expected" =~ ^[0-9a-f]{64}$ ]] ||
    fail "checksums.txt of $version must list $archive exactly once with a SHA-256"
  actual="$("${sha256[@]}" <"$work/$archive")"
  [[ "${actual%% *}" == "$expected" ]] || fail "the SHA-256 of $archive does not match checksums.txt of $version"
}

# install_release installs the release for this job step and sets bin.
install_release() {
  local version="$AGENTGUARD_VERSION" archive printed
  # The tags the release workflow publishes: vMAJOR.MINOR.PATCH[-prerelease].
  local version_re='^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z]+(\.[0-9A-Za-z]+)*)?$'
  [[ "$version" =~ $version_re ]] ||
    fail "version '$version' is not a release tag like v1.2.3: set the version input (its default, the ref the action is used at, is no release tag when that ref is a branch or a commit)"
  detect_platform
  archive="kubectl-agentguard_${os}_${arch}.tar.gz"
  download "$version" "$archive"

  mkdir "$work/bin"
  bin="$work/bin/kubectl-agentguard"
  tar -xzf "$work/$archive" -C "$work/bin" kubectl-agentguard || fail "$archive holds no kubectl-agentguard"
  # tar extracts a link as a link, and running it would follow it.
  [[ -f "$bin" && ! -L "$bin" ]] || fail "the kubectl-agentguard in $archive is not a regular file"
  printed="$("$bin" version)" || fail "the kubectl-agentguard of $archive does not run on this runner"
  printed="${printed%%$'\n'*}"
  [[ "$printed" == "kubectl-agentguard ${version#v}" ]] ||
    fail "the kubectl-agentguard of $archive reports '$printed' instead of ${version#v}"
  echo "installed kubectl-agentguard $version"
}

# without_commands runs a command with both streams in the log while the
# runner ignores workflow commands: the tool prints names from the manifests,
# which the author of a pull request chooses. The token that enables commands
# again must be unguessable.
without_commands() {
  local token code=0
  token="$(od -An -N16 -tx1 /dev/urandom | tr -d ' \n')"
  [[ "$token" =~ ^[0-9a-f]{32}$ ]] || fail "could not read a random token from /dev/urandom"
  echo "::stop-commands::$token"
  "$@" 2>&1 || code=$?
  # The leading line break keeps the marker on a line of its own.
  printf '\n::%s::\n' "$token"
  return "$code"
}

audit_failed() {
  echo "exit-code=1" >>"$GITHUB_OUTPUT"
  fail "$*"
}

parse_inputs
# A file that is already there is not this run's result, whatever happens
# next. The directory of sarif_path is resolved and checked, and a link at
# sarif_path itself is removed here, not followed, so no link in the checkout
# redirects this or the write below.
rm -f -- "$sarif_path" || fail "could not replace '$AGENTGUARD_SARIF_FILE'"
work="$(mktemp -d "$RUNNER_TEMP/agentguard.XXXXXX")"
if [[ -n "$AGENTGUARD_BINARY" ]]; then
  use_given_binary
else
  install_release
fi

sarif=0 table=0
"$bin" "${args[@]}" -o sarif >"$work/result.sarif" 2>"$work/stderr" || sarif=$?
if [[ "$sarif" != 0 && "$sarif" != 2 ]]; then
  without_commands cat "$work/stderr"
  # Not "the audit failed": with --strict this can be a complete report with warnings.
  audit_failed "kubectl-agentguard exited with code $sarif; its message is above"
fi
# This run repeats the warnings of the first one, so those are not shown twice.
without_commands "$bin" "${args[@]}" -o table || table=$?
[[ "$table" == "$sarif" ]] ||
  audit_failed "the two runs of the audit disagree (exit codes: sarif $sarif, table $table)"

mv -f -- "$work/result.sarif" "$sarif_path" || audit_failed "could not write '$AGENTGUARD_SARIF_FILE'"
{
  echo "exit-code=$sarif"
  echo "sarif-file=$AGENTGUARD_SARIF_FILE"
} >>"$GITHUB_OUTPUT"
exit "$sarif"
