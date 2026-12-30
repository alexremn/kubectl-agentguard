# Everything runs in Docker by default so the host needs no Go toolchain.
# NATIVE=1 runs the same commands on the host (CI runners, or inside a container).

MODULE := github.com/alexremn/kubectl-agentguard
BINARY := kubectl-agentguard

GO_IMAGE         ?= golang:1.27.5
LINT_IMAGE       ?= golangci/golangci-lint:v2.15.0
SHELLCHECK_IMAGE ?= koalaman/shellcheck:v0.11.0
ACTIONLINT_IMAGE ?= rhysd/actionlint:1.7.12
GORELEASER_IMAGE ?= goreleaser/goreleaser:v2.20.6
PYTHON_IMAGE     ?= python:3.13-alpine
GO_LICENSES      ?= github.com/google/go-licenses/v2@v2.0.1
GOVULNCHECK      ?= golang.org/x/vuln/cmd/govulncheck@v1.11.0
JSONSCHEMA       ?= jsonschema==4.26.0

# Hashes are cut to a fixed 12 digits: git's default abbreviation grows with
# the repository, which would change the stamped strings of one commit.
VERSION ?= $(shell git describe --tags --always --dirty --abbrev=12 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short=12 HEAD 2>/dev/null || echo none)
# Build time = commit time, so builds of one commit are reproducible.
DATE    := $(shell TZ=UTC git log -1 --format=%cd --date=format-local:%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo unknown)
LDFLAGS := -s -w \
	-X $(MODULE)/internal/buildinfo.Version=$(VERSION) \
	-X $(MODULE)/internal/buildinfo.Commit=$(COMMIT) \
	-X $(MODULE)/internal/buildinfo.Date=$(DATE)

# Build for the host platform even though the compiler runs in a Linux container.
GOOS   ?= $(shell uname -s | tr '[:upper:]' '[:lower:]')
GOARCH ?= $(shell uname -m | sed -e 's/x86_64/amd64/' -e 's/aarch64/arm64/')

# Narrow a run: make test PKG=./pkg/audit/... RUN=TestParseSubject
#               make fmt-check FMT_PATH=pkg/audit
PKG       ?= ./...
RUN       ?=
FMT_PATH  ?= .
COVER_MIN ?= 80

# Kubernetes versions of the envtest suite: the newest envtest release and the documented floor.
ENVTEST_K8S ?= 1.37.0 1.34.1

ifdef NATIVE
GO_RUN      :=
ENVTEST_RUN :=
LINT_RUN    :=
PYTHON_RUN  :=
SHELLCHECK  := shellcheck
ACTIONLINT  := actionlint
GORELEASER  := goreleaser
else
DOCKER      := docker run --rm -v "$(CURDIR)":/src -w /src \
	-v kubectl-agentguard-gomod:/go/pkg/mod \
	-v kubectl-agentguard-gocache:/root/.cache/go-build \
	-e GOFLAGS=-buildvcs=false
GO_RUN      := $(DOCKER) $(GO_IMAGE)
# ENVTEST_DIR is where setup-envtest keeps the control-plane binaries (its own default when unset).
ENVTEST_RUN := $(DOCKER) -v kubectl-agentguard-envtest:/envtest -e ENVTEST_DIR=/envtest $(GO_IMAGE)
LINT_RUN    := $(DOCKER) -v kubectl-agentguard-lintcache:/root/.cache/golangci-lint $(LINT_IMAGE)
DOCKER_RO   := docker run --rm -v "$(CURDIR)":/src:ro -w /src
PYTHON_RUN  := $(DOCKER_RO) $(PYTHON_IMAGE)
SHELLCHECK  := $(DOCKER_RO) $(SHELLCHECK_IMAGE)
ACTIONLINT  := $(DOCKER_RO) $(ACTIONLINT_IMAGE)
GORELEASER  := $(DOCKER_RO) $(GORELEASER_IMAGE)
endif

.PHONY: check build build-linux test cover vet fmt fmt-check lint lint-integration \
	test-integration lint-ci vuln tidy-check release-check release-dry-run e2e sarif-check tidy \
	third-party-licenses managed-policies access-policies clean

# The gate for every commit.
check: fmt-check vet lint lint-integration test lint-ci

build:
	$(GO_RUN) env CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BINARY) ./cmd/$(BINARY)

# For the containers of this Makefile, whatever the host is.
build-linux:
	$(GO_RUN) env CGO_ENABLED=0 GOOS=linux \
		go build -trimpath -ldflags '$(LDFLAGS)' -o bin/$(BINARY)-linux ./cmd/$(BINARY)

test:
	$(GO_RUN) go test -race -count=1 $(if $(RUN),-run '$(RUN)') $(PKG)

cover:
	$(GO_RUN) sh -c 'go test -race -count=1 -coverprofile=coverage.txt $(PKG) && \
		go tool cover -func=coverage.txt | awk -v min=$(COVER_MIN) \
		"/^total:/ { sub(\"%\", \"\", \$$3); printf \"coverage: %s%% (floor %s%%)\n\", \$$3, min; exit (\$$3 + 0 < min + 0) }"'

vet:
	$(GO_RUN) go vet $(PKG)

fmt:
	$(GO_RUN) gofmt -w $(FMT_PATH)

fmt-check:
	$(GO_RUN) sh -c 'out=$$(gofmt -l $(FMT_PATH)) || exit 1; if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi'

lint:
	$(LINT_RUN) golangci-lint run $(PKG)

lint-integration:
	$(LINT_RUN) golangci-lint run --build-tags integration $(PKG)

# The envtest suite against a real kube-apiserver and etcd, once per version in
# ENVTEST_K8S. Every version runs, and any failing one fails the target.
# setup-envtest is installed at the controller-runtime version of go.mod.
test-integration:
	$(ENVTEST_RUN) sh -ec 'version=$$(go list -m -f "{{ .Version }}" sigs.k8s.io/controller-runtime); \
		go install sigs.k8s.io/controller-runtime/tools/setup-envtest@$$version; \
		setup=$$(go env GOPATH)/bin/setup-envtest; \
		rc=0; for k8s in $(ENVTEST_K8S); do \
			echo "== envtest $$k8s"; \
			assets=$$("$$setup" use $$k8s $${ENVTEST_DIR:+--bin-dir "$$ENVTEST_DIR"} -p path) || { rc=1; continue; }; \
			KUBEBUILDER_ASSETS=$$assets go test -race -count=1 -tags integration "$$@" ./test/integration/ || rc=1; \
		done; exit $$rc' sh $(if $(RUN),-run '$(RUN)')

# The shell scripts of the Action and the tests, and the workflow files.
SHELL_SCRIPTS := $(wildcard action/*.sh test/*.sh test/eks/*.sh)
WORKFLOWS     := $(wildcard .github/workflows/*.yml)

lint-ci:
	$(if $(SHELL_SCRIPTS),$(SHELLCHECK) $(SHELL_SCRIPTS),@echo "lint-ci: no shell scripts in action/ or test/: shellcheck skipped")
	$(if $(WORKFLOWS),$(ACTIONLINT) $(WORKFLOWS),@echo "lint-ci: no workflows in .github/workflows/: actionlint skipped")

release-check:
	$(GORELEASER) check .goreleaser.yaml

# Archives, SBOMs, checksums, the Homebrew cask and the krew manifest in dist/, as a release
# builds them. Nothing is signed or published. Always in the container. git
# refuses a checkout of another user, which is what a CI runner mounts.
release-dry-run: third-party-licenses
	docker run --rm -v "$(CURDIR)":/src -w /src -e HOMEBREW_TAP_GITHUB_TOKEN=unused -e KREW_INDEX_GITHUB_TOKEN=unused \
		-v kubectl-agentguard-gomod:/go/pkg/mod -v kubectl-agentguard-gocache:/root/.cache/go-build \
		-e GIT_CONFIG_COUNT=1 -e GIT_CONFIG_KEY_0=safe.directory -e GIT_CONFIG_VALUE_0=/src \
		$(GORELEASER_IMAGE) release --snapshot --clean --skip=sign
	cd dist && shasum -a 256 -c checksums.txt

# Known vulnerabilities in the code paths the tool uses.
vuln:
	$(GO_RUN) go run $(GOVULNCHECK) ./...

# End-to-end run of the built binary on the examples; the script gets its path as the first argument.
e2e: build-linux
	$(GO_RUN) bash test/e2e.sh bin/$(BINARY)-linux

# Validate a SARIF file against the 2.1.0 schema: make sarif-check SARIF=path/in/the/repo.sarif
SARIF ?=

define SARIF_PY
import json, sys, urllib.request
from jsonschema.validators import validator_for

URL = "https://docs.oasis-open.org/sarif/sarif/v2.1.0/errata01/os/schemas/sarif-schema-2.1.0.json"
with open(sys.argv[1], encoding="utf-8") as f:
    log = json.load(f)
with urllib.request.urlopen(URL, timeout=60) as r:
    schema = json.load(r)
errors = sorted(validator_for(schema)(schema).iter_errors(log), key=lambda e: e.json_path)
for e in errors:
    print(f"{e.json_path}: {e.message}")
if errors:
    sys.exit(f"sarif-check: {len(errors)} schema violations in {sys.argv[1]}")
print(f"sarif-check: {sys.argv[1]} is valid SARIF 2.1.0")
endef
export SARIF_PY

sarif-check:
	$(if $(SARIF),,$(error sarif-check: set SARIF to the file to validate))
	$(PYTHON_RUN) sh -ec 'venv=$$(mktemp -d); python3 -m venv "$$venv"; \
		"$$venv/bin/pip" install --quiet --disable-pip-version-check $(JSONSCHEMA); \
		"$$venv/bin/python" -I -c "$$1" "$$2"' sh "$$SARIF_PY" '$(SARIF)'

tidy:
	$(GO_RUN) go mod tidy

tidy-check:
	$(GO_RUN) go mod tidy -diff

# The AWS managed policies that the audit knows, from github.com/iann0036/iam-dataset. Review the diff.
managed-policies:
	rm -rf bin/iam-dataset
	git clone -q --depth 1 --filter=blob:none --sparse https://github.com/iann0036/iam-dataset.git bin/iam-dataset
	git -C bin/iam-dataset sparse-checkout set aws/managedpolicies
	docker run --rm -v "$(CURDIR)":/src -w /src $(PYTHON_IMAGE) python hack/managed-policies.py bin/iam-dataset \
		"$$(git -C bin/iam-dataset log -1 --format='iann0036/iam-dataset %h %cs')" pkg/eks/managed_policies.json
	rm -rf bin/iam-dataset

# The permissions of the EKS access policies, from the user guide of Amazon EKS. Review the diff.
access-policies:
	mkdir -p bin
	curl -fsSL -o bin/access-policies.md https://docs.aws.amazon.com/eks/latest/userguide/access-policy-permissions.md
	docker run --rm -v "$(CURDIR)":/src -w /src $(PYTHON_IMAGE) python hack/access-policies.py bin/access-policies.md \
		"$$(date -u +%F)" pkg/eks/access_policies.json

third-party-licenses:
	$(GO_RUN) sh -c 'go run $(GO_LICENSES) report ./cmd/$(BINARY) > THIRD_PARTY_LICENSES'

clean:
	rm -rf bin dist coverage.txt
