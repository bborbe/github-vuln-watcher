# Changelog

All notable changes to this project will be documented in this file.

Please choose versions by [Semantic Versioning](http://semver.org/).

* MAJOR version when you make incompatible API changes,
* MINOR version when you add functionality in a backwards-compatible manner, and
* PATCH version when you make backwards-compatible bug fixes.

## Unreleased

- chore: update github.com/bborbe/cqrs to v0.6.21, github.com/bborbe/errors to v1.7.5, github.com/bborbe/http to v1.29.3, github.com/bborbe/kafka to v1.31.0, github.com/bborbe/log to v1.7.13, github.com/bborbe/maintainer to v0.56.1, github.com/bborbe/metrics to v0.6.18, github.com/bborbe/run to v1.13.3, github.com/bborbe/sentry to v1.11.4, github.com/bborbe/service to v1.12.5, github.com/onsi/ginkgo/v2 to v2.41.1, github.com/onsi/gomega to v1.47.7

## v0.6.7

- chore: bump github.com/bborbe/agent to v0.159.1 so github.com/bborbe/vault-cli is no longer in go.mod (agent uses github.com/bborbe/vault)

## v0.6.6

- chore: update github.com/bborbe/cqrs to v0.6.20, github.com/bborbe/errors to v1.7.3, github.com/bborbe/http to v1.29.1, github.com/bborbe/kafka to v1.30.6, github.com/bborbe/log to v1.7.12, github.com/bborbe/maintainer to v0.53.1, github.com/bborbe/metrics to v0.6.17, github.com/bborbe/run to v1.13.2, github.com/bborbe/sentry to v1.11.3, github.com/bborbe/service to v1.12.4, github.com/bborbe/time to v1.27.32

## v0.6.5

- chore: update Go to 1.27.5 and github.com/bborbe/agent to v0.151.0, github.com/bborbe/errors to v1.7.2, github.com/bborbe/http to v1.29.0, github.com/bborbe/maintainer to v0.53.0, github.com/bborbe/run to v1.13.1, github.com/bborbe/sentry to v1.11.2, github.com/bborbe/service to v1.12.3, github.com/onsi/ginkgo/v2 to v2.36.0, github.com/onsi/gomega to v1.45.0

## v0.6.4

- chore: update github.com/bborbe/agent to v0.150.0, github.com/bborbe/cqrs to v0.6.19, github.com/bborbe/errors to v1.7.1, github.com/bborbe/http to v1.28.3, github.com/bborbe/kafka to v1.30.5, github.com/bborbe/log to v1.7.11, github.com/bborbe/maintainer to v0.52.2, github.com/bborbe/metrics to v0.6.16, github.com/bborbe/run to v1.13.0, github.com/bborbe/sentry to v1.11.1, github.com/bborbe/service to v1.12.2, github.com/bborbe/time to v1.27.31, github.com/onsi/ginkgo/v2 to v2.35.0

## v0.6.3

- fix: stamp `assignee: vuln-fix-agent` on every emitted task, so vuln findings are claimed by the dedicated vuln lane instead of queueing behind routine dependency updates on `github-update-go-agent`'s single slot

## v0.6.2

- fix: retry GitHub rate-limit responses with a bounded header-aware wait, defer waits over five minutes to the next poll cycle, and cap concurrent GitHub API requests

## v0.6.1

- chore: remove 22 stale vulnerability ignore IDs

## v0.6.0

- feat: add a `check-task-link` gate that fails a PR whose body carries no `Task: <task_identifier>` line, and install a pinned, checksum-verified Trivy release so `test` stops failing on the retired keyring helper

## v0.5.3

- chore: update Go to 1.27.4 and github.com/bborbe/agent to v0.141.1, github.com/bborbe/cqrs to v0.6.16, github.com/bborbe/errors to v1.6.7, github.com/bborbe/http to v1.26.34, github.com/bborbe/kafka to v1.29.14, github.com/bborbe/log to v1.7.9, github.com/bborbe/maintainer to v0.51.3, github.com/bborbe/metrics to v0.6.12, github.com/bborbe/run to v1.11.12, github.com/bborbe/sentry to v1.10.8, github.com/bborbe/service to v1.11.4, github.com/bborbe/time to v1.27.28

## v0.5.2

- chore: update github.com/bborbe/agent to v0.140.0, github.com/bborbe/maintainer to v0.51.2

## v0.5.1

- chore: update github.com/bborbe/agent to v0.139.7, github.com/bborbe/http to v1.26.33, github.com/bborbe/kafka to v1.29.13, github.com/bborbe/log to v1.7.8, github.com/bborbe/maintainer to v0.51.1, github.com/bborbe/metrics to v0.6.11, github.com/bborbe/run to v1.11.11, github.com/bborbe/service to v1.11.3, github.com/bborbe/time to v1.27.27

## v0.5.0

- feat: build the image on a cluster — `make build BUILD_TARGET=<sun|nukedev|nukeprod> REF=<sha> VERSION=<tag>` renders `hack/build-job.yaml` and runs the build as a Job, pushing `docker.io/bborbe/github-vuln-watcher`; `BUILD_TARGET ?= local` keeps the existing local arm and its `check-version-tag` guard unchanged

## v0.4.2

- chore: restate the do-not-merge contract in the gate workflow

## v0.4.1

- chore: update github.com/bborbe/agent to v0.138.0, github.com/bborbe/cqrs to v0.6.15, github.com/bborbe/errors to v1.6.6, github.com/bborbe/http to v1.26.32, github.com/bborbe/kafka to v1.29.11, github.com/bborbe/log to v1.7.6, github.com/bborbe/maintainer to v0.51.0, github.com/bborbe/metrics to v0.6.9, github.com/bborbe/run to v1.11.10, github.com/bborbe/sentry to v1.10.7, github.com/bborbe/service to v1.11.2, github.com/bborbe/time to v1.27.25, github.com/onsi/ginkgo/v2 to v2.34.0

## v0.4.0

- feat: log one structured line per non-2xx GitHub API response at the HTTP client boundary — method, host, path, status, rate-limit resource, remaining quota, retry-after and a truncated body snippet, with `absent` for a missing header or body; never the full URL or a request header, and the response body is restored for the caller

## v0.3.6

- chore: update Go to 1.27.3 and github.com/bborbe/agent to v0.112.0, github.com/bborbe/kafka to v1.28.4, github.com/bborbe/maintainer to v0.50.12, github.com/bborbe/sentry to v1.10.5, github.com/bborbe/service to v1.11.0, github.com/bborbe/time to v1.27.17

## v0.3.5

- chore: update go module dependencies

## v0.3.4

- chore: update github.com/bborbe/agent to v0.102.0

## v0.3.3

- chore: update Go to 1.27.2 and github.com/bborbe/agent to v0.101.0, github.com/bborbe/cqrs to v0.6.12, github.com/bborbe/errors to v1.6.3, github.com/bborbe/http to v1.26.30, github.com/bborbe/kafka to v1.27.1, github.com/bborbe/log to v1.7.4, github.com/bborbe/maintainer to v0.50.11, github.com/bborbe/metrics to v0.6.7, github.com/bborbe/run to v1.11.2, github.com/bborbe/sentry to v1.10.4, github.com/bborbe/service to v1.10.16, github.com/bborbe/time to v1.27.16, github.com/getsentry/sentry-go to v0.50.0, github.com/onsi/ginkgo/v2 to v2.33.1, github.com/onsi/gomega to v1.44.0, github.com/prometheus/client_golang to v1.25.0

## v0.3.2

- fix: bump `osv-scanner` to v2.6.0 and `golang.org/x/net` to v0.60.0 so the Linux vulnerability gates stop failing. v2.3.1 pins `golang.org/x/tools` v0.38.0, whose SSA builder aborts with `unexpected expr: *ast.KeyValueExpr` on the promoted-field composite-literal key Go 1.27 permits in the Linux stdlib, so a repo on the old pin passes locally on darwin and fails only in Linux CI. `x/net` v0.58.0 carries `GO-2026-6603/6610/6611/6612/6617`, which fail both `vulncheck` and `trivy`.

## v0.3.1

- fix: the watcher stamps the configured `TARGET_VAULT` onto every emitted create-task command (`main.go` → `factory.CreateWatcher` → `pkg.TaskConfig` → `BuildCreateCommand`), so the controller materialises the task instead of skipping it as a vault mismatch; an unset value stays byte-identical on the wire via `omitempty`
- fix: derive the gate-environment spec's allowed variable set from the real `make` binary at test time (`authFixtureMakefile` gains a `make-probe` target, `firstDisallowedEnvVar` does the comparison) instead of hardcoding make's own variables — the hardcoded list was complete on Linux but not on macOS, where Apple's make injects `MANPATH`, so the spec failed on every macOS checkout and took down the dark-factory baseline preflight that runs on the host

## v0.3.0

- feat: scan-stage clone authenticates as the watcher's GitHub App installation — the installation token reaches `git clone` through the process environment (`http.extraheader` via `GIT_CONFIG_*`) and never through the clone URL, argv, the clone directory, or a log line, while gate subprocesses keep the frozen `HOME`+`PATH` allowlist
- feat: build the scan-stage token source from the same GitHub App credentials the inventory stage uses (per-scan `githubapp.MintIAT`, no cache, no refresh knob) and document the clone-credential security model in `docs/security-model.md`

## v0.2.2

- chore: update github.com/bborbe/agent to v0.83.0, github.com/bborbe/cqrs to v0.6.8, github.com/bborbe/errors to v1.6.1, github.com/bborbe/http to v1.26.26, github.com/bborbe/kafka to v1.25.16, github.com/bborbe/log to v1.7.0, github.com/bborbe/maintainer to v0.50.0, github.com/bborbe/metrics to v0.6.3, github.com/bborbe/run to v1.10.3, github.com/bborbe/sentry to v1.10.2, github.com/bborbe/service to v1.10.13, github.com/bborbe/time to v1.27.14

## v0.2.1

- fix: `make build` refuses to stamp a version onto a tree that is not that version's tag (`check-version-tag`, escape hatch `ALLOW_UNTAGGED_BUILD=1`). `VERSION` defaults to the newest tag repo-wide, so an operator-run build from an untagged or older tree silently republishes under the newest tag. The guard compares `git describe --exact-match HEAD` against `$(VERSION)` and exits non-zero on mismatch.

## v0.2.0

- feat: `GATE_TARGETS` env configures the per-repo make-target sequence (comma-separated, default `vulncheck,check`); deploy manifests can trim it to `vulncheck` alone when the full `make check` compile over a large monorepo exceeds the pod memory budget — the vuln signal comes from `vulncheck`, `check` output is not consumed for emit

## v0.1.2

- fix: scan-stage clone uses HTTPS (`https://github.com/<owner>/<repo>.git`) instead of SSH — the runtime has no openssh-client and no SSH key by design (gates from cloned repos must never read a key), and the public fleet needs no auth for the scan. Emit-contract `clone_url` stays SSH for the agent.
- fix: pre-call + outcome audit log lines around the boundary subprocess calls (git clone, make gate, git rev-parse HEAD) so scan failures are diagnosable from logs

## v0.1.1

- fix: runtime image is deployable — replace scratch runtime with an alpine image carrying git, make, the Go toolchain, and trivy so the watcher can clone repos and run their vuln gates in-pod; publish-only Makefile.docker (semver-tagged), drop stale k8s/ + Makefile.k8s (deployment is the Helm chart)
- fix: run the runtime as non-root `nobody` (uid 65534, matching the k8s manifest) since it executes arbitrary gate scripts from cloned repos; pin trivy to v0.74.0; drop host-scoped `docker image prune` from clean

## v0.1.0

- feat: Add the JSON cursor (atomic tmp+rename persist, corrupt -> .corrupt recovery) and the finding_set_unchanged dedup filter, with a fixture-repo dispatch integration test proving the emit contract, skip-reason deltas and dedup end-to-end
- feat: Emit one github-update-go create-task per finding set under the frozen 12-key contract (vuln_count + sorted vulns payload, dash-form title, deterministic UUID5 task id) via the cqrs create-task command sender, and count publishes on published_total{status=create|error}
- feat: Add the signal stage — ephemeral full clone (env allowlist HOME+PATH) of each consenting repo, run of the repo's own make vulncheck + make check under a hard 20-minute timeout, and GO-/CVE- marker classification with clone_failed / gate_timeout / scan_failed / already_clean outcomes
- feat: Inventory the GitHub owner via the GitHub App installation and gate repos pre-clone by allowlist (scope), .maintainer.yaml goUpdate.autoUpdate consent (auto_update_disabled), and go.mod presence (no_gomod)
- feat: Add github-vuln-watcher service shell with env config surface, single-cycle poll loop (immediate first cycle, 12h default interval, 24h ceiling), /trigger endpoint and four-counter metrics scaffold
- refactor: Remove BoltDB / DATADIR / BATCH_SIZE and the /resetdb, /resetbucket endpoints — persistent memory moves to the JSON cursor

## v0.0.1

- Initial commit
