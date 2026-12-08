# AGENTS.md: compliance-framework/agent

Guidance for coding agents working in this repo. The README and `docs/` cover running and
configuring the agent. This file covers what you need to change it without breaking CI, the
API, or the plugins built against it.

## How this repo fits

- **agent** (this repo): runs plugins on a schedule, evaluates their Rego policies, and posts
  evidence to the API.
- **api**: Go/Echo service on Postgres. It stores evidence and policy artifacts. We import its
  `sdk/` and `pkg/policyeval`.
- **plugin-\***: one repo per plugin. Each imports this repo's `runner`, `runner/proto` and
  usually `policy-manager`. Policies live in `plugin-*-policies` repos and are published as
  OCI bundles.
- **ui**: Vue app that talks only to the API.
- **local-dev**: Docker Compose stack running all of the above. Use it for end-to-end checks.

Versions are coupled:
- `go.mod` pins `github.com/compliance-framework/api`, and the OPA versions must match;
- plugins pin this module;
- the UI depends on the API's JSON shapes.

Releases are tags (`vX.Y.Z`, or `vX.Y.Z-rcN`), created by release-please (`release-please.yml`)
or, for an rc, by the `cut-prerelease` workflow; nobody pushes `v*` tags by hand. A published
release runs `release.yml`, which publishes the `agent`, `agent-ci` and `agent-custodian`
images to ghcr.io (`X.Y.Z`, `X.Y`, `X` and `latest`; an rc gets `X.Y.Z-rcN` only).
`preview.yml` publishes `:main` and `:sha-<7>` from `main`, and `:pr-<n>` for a PR labelled
`preview`. The shared workflows pass the `VERSION` build arg: `X.Y.Z` or `X.Y.Z-rcN` for a
release, `main-<sha7>` or `pr-<n>-<sha7>` for a preview. A mixed-version rollout must keep
working: a new agent with old plugins, an old agent with new plugins, and either with an
older API.

## Commands

There is no lint target. CI (`.github/workflows/ci.yml`) calls the shared `ci-go-service.yml`
from compliance-framework/workflows. It runs gofmt, `go vet`, a `go mod tidy` check, the tests
with `-race`, a build, golangci-lint (only issues the change adds), actionlint, the PR title
check and a vulnerability scan, plus the make targets `check-opa-version` and `check-proto`.
It also checks the three built images for fixable HIGH or CRITICAL vulnerabilities, outside
the required check. Its `required` job is the one status check to require.

```sh
make build                 # go build -o dist/concom main.go
make test                  # go test ./... with coverage; also run go test -race ./... for concurrency changes
gofmt -l .                 # must print nothing: CI fails on any diff after go fmt
go vet ./...
make check-opa-version     # the agent's OPA version must equal the one compliance-framework/api requires
make proto-gen             # buf generate, then gofmt with the go.mod toolchain; needs buf and network access to buf.build
make check-proto           # proto-gen, then fail on any diff; skipped when buf is not installed
```

- **Committed generated files.** `runner/proto/` and `effector/proto/` `*.pb.go` and `*_grpc.pb.go` are generated
  and committed. They come from protoc-gen-go v1.36.11 and protoc-gen-go-grpc v1.3.0, both
  pinned in `buf.gen.yaml`. Any other version churns every generated file.
- **Installing buf.** `buf` is not a Go tool dependency. Install it with
  `brew install bufbuild/buf/buf` or from the buf releases page.
- **Working against an unreleased API change.** Use a temporary `go.work` or `replace`, and
  never commit it. Before pushing, run the tests with `GOWORK=off`, so they build against the
  pinned version as CI does.

## Layout

- `main.go`: Cobra root (`agent`, `download-plugin`, `submit-evidence`, `validate`).
- `cmd/agent.go`: config loading (Viper, `CCF_` prefix), the scheduler, plugin and policy
  download, plugin launch, protocol v1/v2 selection, and the `_agent` label.
- `cmd/effectors.go`: starts the effector runtime for the enabled effector plugins, applies
  configuration changes to it and shuts it down with the agent.
- `cmd/validate.go`: `validate --config`: the startup checks, plus each effector plugin's
  `Describe`, `Configure` and action checks unless `--skip-plugins`.
- `internal/effector/`: the effector runtime: the webhook listener and signature checks,
  registration, the startup effects fetch, per-plugin queues, the plugin supervisor and
  launcher, status reports and metrics.
- `internal/oci.go`: OCI download and extraction, with a cache keyed by reference. It also
  writes `.ccf-source.json` with the registry digest.
- `runner/`: **the plugin contract**:
  - `plugin.go`: `Runner`/`RunnerV2`, `HandshakeConfig`, `PluginMap`;
  - `grpc.go`: the `ApiHelper` client and server;
  - `evidence_stream.go`: streaming evidence from plugin to agent;
  - `result.go`: the agent-side helper that converts evidence and posts it to the API;
  - `proto/`: the `.proto` definitions and generated code.
- `effector/`: **the effector plugin contract**: the `Effector` interface plugins implement,
  `Serve`, the go-plugin glue (dispense name `effector`, `runner.HandshakeConfig`), the
  `EffectorHelper` client and server, and `proto/` with its generated code.
- `policy-manager/`: Rego evaluation (`PolicyProcessor.GenerateResults`), built on
  `api/pkg/policyeval`.
- `docs/`:
  - `configuration.md`;
  - `policy_artifacts.md` (evidence props, artifacts, sources);
  - `adr/0001-support-versioned-runner-plugins.md` (protocol v1 and v2).

## The plugin contract

Plugins are compiled against a pinned version of this module and run as separate processes
over go-plugin gRPC. Plugins already in the field can't be updated with this repo, so a
change here must keep working with them.

**These break plugins:**
- `HandshakeConfig` (protocol version, magic cookie). Effector plugins use the same one
  (`effector.HandshakeConfig` is `runner.HandshakeConfig`);
- the `"runner"` and `"effector"` dispense names (`effector.PluginName`);
- the method sets of `Runner`, `RunnerV2` and `ApiHelper`;
- the effector method sets: the `Effector` interface (`Describe`, `Configure`,
  `ValidateAction`, `Apply`, `Clear`, `Reconcile`), the optional `ExternalHandler`
  (`HandleExternal`) and `TargetLister` (`ListTargets`), and `Helper` (`ListEffects`,
  `ReportStatus`, `Observe`, `GetContext`);
- the RPCs of the `Effector` and `EffectorHelper` services in `effector/proto/effector.proto`;
- the manifest a plugin returns from `Describe`: the fields of `Manifest`, `Capability`,
  `TargetScheme` and `ObservationType`. The agent checks actions against them and registers
  them with the API;
- the result statuses (`effector.StatusInProgress`, `StatusWaiting`, `StatusApplied`,
  `StatusFailed`, `StatusDismissed`) and `effector.MaxMessageBytes`, which both sides set;
- the `GenerateResults(ctx, policyPath, data)` signature;
- renumbering, retyping or removing proto fields.

**Rules:**
- Add proto fields and RPCs; never repurpose them. Run `make proto-gen` and commit the
  generated code with the `.proto` change.
- A new RPC needs a fallback for peers that predate it. The pattern to copy is in
  `runner/evidence_stream.go`: try `CreateEvidenceStream`, and on `codes.Unimplemented`
  fall back to `CreateEvidence`.
- New data from plugins should travel in new optional proto fields, so old plugins (field
  unset) and old agents (field ignored) both keep working.
- **New optional plugin behaviour.** Don't add methods to `Runner` or `RunnerV2`. Define a
  separate optional interface instead, and have the gRPC server check for it on the plugin
  implementation, returning `codes.Unimplemented` when it's missing. The agent side treats
  `Unimplemented` as "not supported". `GRPCServer.Init` in `runner/grpc.go` is the model
  (v1 plugins don't implement `RunnerV2`).
- Effector plugins follow the same rules: a new optional behaviour is a new optional
  interface (as `ExternalHandler` and `TargetLister` are), and the agent treats
  `Unimplemented` as "not supported".
- Both effector plugin repos (`effector-slack-notify`, `effector-github-settings`) must keep
  working both ways after a change to `effector/`: a new agent with an old plugin, and an old
  agent with a new plugin.
- The agent starts effector plugins with go-plugin's `AutoMTLS`, so only the agent can call
  a plugin, and only that plugin can call its helper. A plugin must serve through
  `effector.Serve` (or go-plugin's `Serve` without a `TLSProvider` of its own).
- `EffectRequest.effect_document` is always the effect object itself, never a delivery
  body wrapping it. Plugins must read the target from it as given, without unwrapping an
  `"effect"` member: the agent checks that target, and refuses (403 `target-mismatch`, or,
  when fetched, held and reported failed, never passed to the plugin) a document with a
  top-level `"effect"` member whose value is an object, in any letter case (encoding/json
  matches `"Effect"` to an `effect` field). It also refuses a document with two keys equal under case folding in an
  object it decodes into a struct (`target` and `Target`; the set comes from `effectFields`' types), or an exact
  duplicate key in any object: parsers disagree on which one wins. Map keys (evidence labels, params, refs) are
  matched exactly by every parser, so case variants there are accepted.
- `applied.refs` and `applied.links` in an effect document are the plugin's own state,
  round-tripped through the API: a plugin may rely on them (the Slack conversation of its
  messages, say). The agent checks only the target, never them. Only a compromised API or a
  stolen agent key could change them on the way, and both are outside the threat model.
- When adding an agent-owned prop, add it to the list under "Domain rules" below too.

## Change together

- **Config key**: the struct in `cmd/agent.go`, `docs/configuration.md` and the README config
  section.
- **Evidence props the agent adds**: `runner/result.go`, `docs/policy_artifacts.md` and the
  tests in `runner/source_props_test.go`.
- **API version bump in `go.mod`**: run `make check-opa-version`; bump OPA to match if needed.

## Domain rules that are easy to break

- **Agent-owned props.** The agent sets `_agent`, `_plugin_source`, `_plugin_digest`,
  `_policy_source`, `_policy_digest` and `agent-config-revision` (namespace
  `https://compliance-framework.github.io/ns`), and replaces any value a plugin sends for them.
- **API-owned props.** The API alone writes `_policy_bundle_digest`, `_policy_input_digest`
  and `_policy_data_digest`.
- **The agent never computes artifact digests.** It passes each evaluation's policy
  directory, input and policy data through to the API, which canonicalises and hashes them.
- **Evidence identity.** `policy-manager`'s `newEvidence` seed is every evidence stream's UUID, and plugins in the
  field compute it. Never change it. The golden test in `policy-manager/evidence_seed_test.go` pins the UUIDs.
- **Plugin library version.** `internal/pluginlib` reads the agent library a plugin binary was built with from its
  Go build info. The config report lists it per plugin (`plugins[].lib-version`) as diagnostics only; nothing is
  gated on it.
- **Storage failure doesn't drop evidence.** If artifact storage fails, the evidence is still
  sent, without digests.
- **Delivery recipient.** Every agent trusts the API's one signing key, so the listener refuses (421
  `wrong-recipient`) a verified delivery whose `agent-id` isn't this agent's ID, `effector.verify` included, before
  anything else uses it. The ID comes from the `agent_id` claim of the token the registration was accepted with
  (`internal/effector/recipient.go`); keep the check ahead of the `webhook-id` dedup and the hand-off to the runtime.
- **OCI policy bundles.** The agent evaluates the extracted `policies/` subdirectory, and that
  directory is what is uploaded as the bundle. Never write files into it (e.g. caches or
  records): they would change the bundle's digest.

## Don't

- Commit the root build outputs `concom` or `agent`, `dist/`, `cover.out`, `.config/`, or a `go.work`.
- Change the generated `*.pb.go` files by hand.
- Remove or lower the `toolchain` line in `go.mod`, or `ENV GOTOOLCHAIN=auto` in the Dockerfiles'
  golang stages. Renovate ships Go security fixes by bumping that line, and CI, releases and the
  images build with at least that Go. The `go` line is only the minimum language version.
