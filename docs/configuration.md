# Agent Configuration

## Introduction

In order to configure an agent you must make a YAML, JSON or TOML config file at a location of your choice and pass the
path to the agent when you run it as follows:
```shell
$ ccf-agent -c /path/to/config.yaml
```

The configuration file must include `api`. Configure `plugins` when the agent should collect plugin evidence; if no
plugins are configured, daemon mode still emits its own passing run evidence on the configured interval.

```yaml
api:
  url: http://localhost:8080

plugins:
  <plugin_identifier>:  # Can have as many of these as you like
    labels:
      <key>: <value>
      <key>: <value>
    source: <plugin_source>
    policies:
      - <policy1>
      - <policy2>
      ...
    config:
      <config1>: <value1>
      <config2>: <value2>
      ...
    policy_data:  # Optional dynamic data for policies
      <key>: <value>
      ...

agent_evidence:
  enabled: true
  emit_on_run_completion: true
  interval: 1h
```

The `plugin_identifier` is a unique identifier for the plugin, and is used to identify the plugin in the logs, you can
name this whatever you like but it must be unique.

The `labels` should uniquely identify this agent instance. The agent sets the `_agent` label on plugin evidence using
the following fallback chain: `api.auth.client_id` when available, then `KUBERNETES_POD_NAME` or `KUBERNETES_POD`, and
finally a deterministic SHA-256 hash of the runtime plugin and agent evidence configuration. Because evidence UUIDs are
seeded from labels, changing either the agent identity or runtime configuration changes the evidence stream for plugin
evidence.

The `plugin_source` is the path to the plugin binary that the agent will run. This can be a relative or absolute path or
even a URL to a remote plugin.

The `policies` field is a list of paths to the policy files that the plugin will use to assess the data it collects.

The `config` field is a map of configuration values that the plugin will use to connect to the data source. The values
will be passed to the plugin when it is run.

The `policy_data` field is an optional map of dynamic data that will be passed to the plugin's policy manager. This data
can be of any shape and is made available to OPA/Rego policies during evaluation. This allows you to provide runtime
configuration to policies without modifying the policy files themselves.

Usage: `satisfied if input.value == data.allowed_value`

You can specify as many plugins as you wish, as long as each identifier is unique. You can even reuse the same plugin
multiple times with different configurations.

The `agent_evidence` field configures evidence emitted by ccf-agent about its own plugin collection run. By default,
ccf-agent emits this evidence when a run reaches a terminal point, such as after the first complete plugin run, after a
non-daemon run completes, or when startup plugin or policy downloads fail. The daemon also emits evidence every `1h`
whether or not every plugin has run yet. If any plugin has failed, the evidence status is `not-satisfied`; otherwise it
is `satisfied`. A plugin remains in the `Plugins with errors` summary until it finishes a later run successfully.
Plugins that have never run are listed as pending. Failed plugin errors are attached as back-matter resources and linked
from the evidence so they can be downloaded.

Agent evidence uses these labels: `_agent`, `tool`, and `type`. The `_agent` label uses the following fallback chain:
`api.auth.client_id` when available, then `KUBERNETES_POD_NAME` or `KUBERNETES_POD`, and finally a SHA-256 hash of
plugin names, sources, protocol versions, schedules, policies, plugin config, plugin labels, and `agent_evidence`
settings. The hash does not include API URL, API auth, or verbosity. The `tool` label is `ccf`; the `type` label is
`operations`.

If no plugins are configured, ccf-agent still emits passing agent evidence on the configured interval when running in
daemon mode. In non-daemon mode, ccf-agent can emit agent evidence only once per invocation.

As an example, a configuration file might look like this:
```yaml
api:
  url: http://localhost:8080
  auth:
    client_id: "123e4567-e89b-12d3-a456-426614174000"
    client_secret: "agent-client-secret"

plugins:
  local-ssh-security:
    labels:
      type: ssh
      group: production

    source: "../plugin-local-ssh/cf-plugin-local-ssh"
    policies:
      - "../plugin-local-ssh-policies/dist/bundle.tar.gz"

    config:
      host: "10.0.0.4"
      username: "user"
      password: "password"

  local-ssh-security2:
    labels:
      type: ssh
      group: production

    source: "../plugin-local-ssh/cf-plugin-local-ssh"
    policies:
      - "../plugin-local-ssh-policies/dist/bundle.tar.gz"

    config:
      host: "10.0.0.5"
      username: "user"
      password: "password"
```

## Optional Configuration Fields

The following fields are optional:
```yaml
api:
  auth:
    client_id: ""
    client_secret: ""

plugins:
  <plugin_identifier>:
    schedule: <cron_expression>

agent_evidence:
  enabled: true|false
  emit_on_run_completion: true|false
  interval: <duration>

verbosity: <log_level>
```

The `schedule` field is a cron expression that specifies when the plugin should run. If this field is not present the
plugin will run on a default `* * * * *`. The schedule is in the format `minute hour day month day_of_week`.

The `api.auth` fields are optional. If you set either `client_id` or `client_secret`, you must set both. The
`client_id` must be a valid UUID.

The `agent_evidence.interval` value is a Go-style duration such as `30m`, `1h`, or `2h45m`. Set it to `0s` to disable
periodic agent evidence while keeping `emit_on_run_completion` behavior enabled. Set `agent_evidence.enabled` to
`false` to disable all ccf-agent self-evidence. Agent evidence expires after five configured intervals, so the default
`1h` interval produces a `5h` expiry. When `interval` is `0s`, periodic agent evidence is disabled and agent evidence has
no expiry. Set `agent_evidence.emit_on_run_completion` to `false` to disable immediate agent evidence on run completion
and startup failures while leaving periodic daemon evidence controlled by `interval`.

The `log_level` is one of the following, defaulting to `0` if not specified (a remote overlay's `verbosity` wins over
the `-v` flag):
- 0: Shows all ERROR, WARN and INFO
- 1: Shows all of 0 plus DEBUG logs
- 2: Shows all of 1 plus TRACE logs

## Plugin `enabled`

```yaml
plugins:
  <plugin_identifier>:
    enabled: false   # default true
```

A disabled plugin gets no schedule, no download and no run state, but it stays in the configuration the agent reports.

## Typing of plugin values

Values in the config file keep viper's weak typing exactly as before: `collect_ip_allow_list: false` reaches the plugin
as `"0"`, `account_id: 123456789012` as `"123456789012"`, and `port: 22` as `"22"`. Values set by a remote overlay
must already be strings: a remote `port: 2222` (a number) is rejected with `invalid-type` (R27, R51).

Viper lowercases keys and splits them on dots. Plugin names and config keys in the file are therefore lowercase and
cannot contain dots; a remote overlay that uses `GitHub` addresses a different plugin than the file's `github`. Plugin
names an overlay introduces must match `^[a-z0-9][a-z0-9_-]{0,62}$` (R28).

## `${env:NAME}` placeholders

A `plugins.<p>.config` value may reference environment variables, whole or embedded:

```yaml
plugins:
  postgres:
    config:
      password: "${env:PG_PASSWORD}"
      dsn: "postgres://app:${env:PG_PASSWORD}@db:5432/app"
```

Placeholders are resolved **only** in `plugins.*.config`, in the file and in a remote overlay. Anywhere else (for
example `policy_data` or `labels`) a placeholder is not resolved: in the file it is passed through as a literal string,
as it always was, and reported as a warning; a remote overlay that puts one there is rejected. `CCF_API_AUTH_*` may
never be referenced. An unset variable that the **file** references is a warning, and the value reaches the plugin
unchanged (the literal `${env:NAME}`), exactly as before placeholders were resolved (R60). That leniency is for
collector plugins and disabled effector plugins only: in an enabled effector plugin's `config`, as in an action's
`config`, an unset variable is an error (`env-missing`), in the file and in an overlay, rather than reach the plugin as
a literal credential. The agent then doesn't start; a file edit is `failed` and retried with a backoff, keeping the
running configuration. A disabled effector plugin never runs, so its unset variable stays a warning until a change
enables it. An unset
variable that a remote overlay introduces fails the revision with `env-missing`; the error names the variable, never
a value. Reports,
redaction and the configuration digest always use the unresolved placeholder, so rotating a secret never changes them
(R24).

Plugin values set through viper environment variables (`CCF_PLUGINS_<P>_CONFIG_<K>`, see the README) are masked as
`••••` in every report and in the configuration digest (R25). The rest of the redaction is the API's
`pkg/agentconfig` (`Redact`, `Digest`), which the agent uses as is and which is the source of truth. In short, it masks
values under secret-like keys (for example `password`, `token`, `secret`, `api_key`, `dsn`, `auth`) and secret-looking
values under any key (a password in a URL, a PEM private key, a `password=` assignment, known token formats). Literal
text mixed with a `${env:NAME}` placeholder under a secret-like key is masked too; a value made only of placeholders is
reported as written.

## Tolerated file problems

A plugin `schedule` in the file that does not parse does not stop the agent: that plugin is skipped, the others run,
and the problem is logged and reported as a warning (R34). A few other file values that always loaded are also only
warnings, and are kept unchanged: a negative `verbosity` (`-1` logs WARN and above), a literal `${env:...}` outside
`plugins.*.config`, and an unset variable referenced from the file's `plugins.*.config` (see above). Every other
invalid value in the file (for example a missing `api.url`) still fails startup, and on a live reload the agent keeps
running its last good configuration. Values set by a remote overlay are always validated strictly.

## Remote configuration

An agent with `api.auth` credentials can pick up a configuration overlay stored in the API. The `remote_config` block
controls it. It is **set locally only** (file, host environment, CLI flags), never remotely (R30):

```yaml
remote_config:
  mode: report                # off | report | apply_safe | apply_all
  poll_interval: 60s          # at least 15s
  trusted_sources: []         # glob list of plugin/policy sources an overlay may introduce
  overridable_config_flags: []  # glob list of plugins.*.config keys an overlay may change
  allow_local_sources: false
```

Defaults (R29): `mode` is `report` when `api.auth` is set and `off` otherwise (no credentials always forces
`off`), so an agent applies an overlay only when `mode` is set to `apply_safe` or `apply_all`; `poll_interval` is `60s`; `trusted_sources` and `overridable_config_flags` are empty;
`allow_local_sources` is `false`. `CCF_REMOTE_CONFIG_MODE` sets the mode even when the file has no
`remote_config` block.

| Mode | Behaviour |
|---|---|
| `off` | No report, no fetch. The heartbeat carries no configuration fields. |
| `report` | The agent reports its configuration (status `not-applicable`) but never fetches an overlay. |
| `apply_safe` | The agent fetches the overlay and applies it only when every change is safe (table below). |
| `apply_all` | The agent applies safe and unsafe changes. Forbidden changes are still rejected. |

A change is classified as follows (the agent is the authority; the API preview uses the same rules):

| Change | Class |
|---|---|
| `api`, `daemon` or `remote_config` in the overlay | **forbidden** (the whole revision is rejected in every mode) |
| `verbosity`, `agent_evidence.*` | safe |
| a plugin's `schedule`, `labels`, `policy_behavior`, `protocol_version`, `policy_data` | safe |
| disabling a plugin (`enabled: false`) | safe |
| re-enabling a plugin the file disables | unsafe, unless its source matches `trusted_sources` (then safe); its kept policies, local source and `${env:}` references are classified as if new (so a local one is forbidden unless `apply_all` with `allow_local_sources: true`) |
| removing a plugin or a policy entry | safe |
| a plugin source or policy entry already used by an **enabled** plugin in the file (a disabled plugin's sources do not count) | safe |
| a new source matching `trusted_sources` | safe |
| a new OCI source not in `trusted_sources` | unsafe |
| a new local path | forbidden, unless `apply_all` with `allow_local_sources: true` (then unsafe) |
| a `plugins.<p>.config.<k>` change matching `overridable_config_flags` (`key`, `plugin:key` or `*`) | safe |
| any other plugin config change | unsafe |
| a new `${env:NAME}` reference | unsafe (`CCF_API_AUTH_*`: forbidden) |

A rejected or failed revision never interrupts the running configuration: the agent prepares the whole new
configuration (validation, downloads) first and swaps only when it is ready. Every outcome is reported to the API with
a reason (`unsafe-changes`, `forbidden-changes`, `invalid-config`, `invalid-type`, `unknown-field`, `env-missing`,
`download-failed`, `cache-corrupt`, `internal`). When a new configuration is applied,
in-flight plugin runs get up to 5 minutes to finish (R33). Evidence produced under an overlay carries the prop
`agent-config-revision` (namespace `https://compliance-framework.github.io/ns`).

The agent caches the last fetched and applied overlay in `<state>/remote-config.json` (mode 0600, bound to `api.url`
and `api.auth.client_id`), so it keeps running the last good overlay when the API is unreachable. At startup it tries,
in order: the freshly fetched overlay, the cached applied overlay, the file alone. Only an unusable file stops the agent.
A fetched overlay already rejected for the same file is skipped, and its rejection (with the unsafe changes) is reported
again, so the instance still shows as rejected after a restart.

When a configuration report is too large for the API, the agent drops its `base` document and marks it truncated;
the effective document and digest are kept.

### Plugin library versions (R76)

The report lists the instance's plugins as `plugins[]` (`name`, `source`, `lib-version`), where `lib-version` is
the version of this agent library the plugin binary was built with, read from its Go build info without starting it.
It is empty when unknown (a `replace`d or `(devel)` build, or a binary without build info). It is diagnostic only:
nothing is gated on it.

## Effector plugins

An agent can also run **effector plugins**: plugins that act on effects the CCF API sends (post a Slack message, block a
pull request) instead of collecting evidence. They run next to collector plugins in the same agent. The design is in the
API repository's `docs/effectors/` (`effector-interface.md`, `plugin-runtime.md`, `wire-interface.md`). Plugin authors
import this repository's `effector` package (`effector.Serve(impl)`).

```yaml
daemon: true                      # required when an effector plugin is enabled

effector:                         # required when an effector plugin is enabled; never set by a remote overlay
  listen: 0.0.0.0:8443            # the listener (deliveries, /healthz, /readyz, /metrics)
  public_url: https://agent-platform.acme.internal   # must equal the base URL an admin set for this agent in the API
  tls:                            # optional: omit when TLS is terminated in front of the agent
    cert: /tls/tls.crt
    key: /tls/tls.key
  stale_after: 15m                # the agent's own API calls failing for this long: the agent is stale
  defaults:
    on_stale: keep                # only keep (TODO: add more on_stale behaviours in the future)
    reconcile_interval: 10m       # at least 1m
    targets_refresh: 15m

plugins:
  slack:
    type: effector                # collector (the default) or effector
    source: ghcr.io/compliance-framework/effector-slack-notify:1.0.0   # or a local path to the binary
    apply_timeout: 60s            # Apply and Clear (default 60s)
    reconcile_timeout: 10m        # Reconcile (default 10m)
    reconcile_interval: 5m        # overrides effector.defaults; at least 1m
    max_concurrency: 4            # calls in parallel across effects (default 4)
    config:                       # plugin config: credentials and connection
      bot_token: ${env:SLACK_BOT_TOKEN}
    actions:                      # at least one
      notify-platform:            # unique across the agent, ^[a-z0-9][a-z0-9-]{0,62}$
        description: Short alert to platform channels
        effect: notify            # an effect the plugin declares
        targets:                  # an allowlist: scheme:glob (* not across /, ** across /, ? one character)
          include: ["slack-channel:#platform", "slack-channel:#platform-*"]
          exclude: ["slack-channel:#platform-exec"]
        rule_kinds: [state]       # optional narrowing: state, event
        on_clear: resolve         # revert | resolve | none (default: the plugin's default for the effect)
        on_stale: keep            # overrides plugin and defaults
        config:                   # action config, passed with every effect; ${env:NAME} resolved at any depth
          mention: [platform-oncall]   # message wording (layout, titles) is a rule parameter: see params
        params:                   # optional: the rule action params (the plugin's params_schema for the effect)
          defaults:               # over the schema's defaults; must validate against the schema
            layout: short
          locked: [layout]        # dotted paths rules can't set ("on.repeated.text"), or "*" for every parameter
```

Rules, checked at startup (and on every overlay):

- An effector plugin needs `actions` and may not set `schedule`, `policies`, `policy_data` or `policy_behavior`. A
  collector plugin may not set `actions` or the effector-only fields above.
- An enabled effector plugin needs `daemon: true`, the `effector` block and `api.auth` (it registers its actions and
  fetches effects as the agent). A disabled one needs none of them.
- Target patterns follow the grammar in `pkg/effector/targets` of the API module; durations are Go durations.
- `reconcile_interval` (in `effector.defaults` or on a plugin) is at least `1m`: every Reconcile sends the plugin every
  effect it holds. A shorter one is refused in the file at startup and by `validate`, and an overlay setting one is
  rejected (`invalid-config`), though the API classifies the key as a safe, data-only change.
- At startup the agent starts each effector plugin, calls `Describe`, `Configure` and, for each action, checks that the
  plugin declares the action's `effect`, the schemes of its target patterns and its `rule_kinds`, and that what the
  registration sends passes the API's checks (at least one known rule kind, an on-clear of `revert`, `resolve` or
  `none`, valid scheme names and value patterns), then calls `ValidateAction`. Any failure at startup stops the agent
  (exit 1), except a `Configure` error other than `InvalidArgument` (a plugin waiting for something it depends on:
  slack-notify answers `Unavailable` while Slack is unreachable). Then the agent starts, collectors and the other
  effector plugins included, once the checks above pass against the manifest `Describe` returned. That plugin is
  registered with its actions as usual but isn't configured: its `Configure` is retried with the restart backoff (1s
  doubling to 1m), each failure logged and counted in `ccf_effector_plugin_start_failures_total{plugin}`; its
  deliveries get 503 (`plugin-unavailable`), which the API retries; and its fetched effects are held and replayed,
  then reconciled, once it is up, as after a crash. `/readyz` doesn't wait for it. On a reload or an overlay the new
  configuration fails to start: the agent falls back to the previous one and reports the failure. A configuration the
  plugin refused (one of these checks failed, or `Configure` or `ValidateAction` answered `InvalidArgument`) is reported
  `invalid-config` with the plugin's error: an overlay is `rejected` and not tried again until it or the file changes,
  a file edit is `failed` and retried with a backoff. Any other failure to start (the plugin didn't launch or answered
  another error) is `failed`/`internal` and retried with a backoff.
- Action params (the API's `docs/effectors/action-parameters.md`): every capability's `params_schema` must stay inside
  the supported JSON Schema subset, or the plugin is refused. `params.defaults` must validate against the action's
  schema and each `params.locked` path must exist in it; without a schema, only `locked: ["*"]` is allowed. The agent
  registers each action's schema, defaults and locks, and on every call merges the schema's defaults, `params.defaults`,
  the rule action's `params` (from the effect document) and the locked fields (the operator's value wins) into
  `EffectRequest.params`. Rule params that don't match the schema are not sent to the plugin: the delivery is accepted
  and the effect is reported `failed` with the field errors.
- A NUL character is refused, with its path, in everything registration sends for an action: its name, effect, targets,
  `params.defaults` and `params.locked`, and the plugin's target schemes, observations and `params_schema` for the
  action's effect (descriptions excepted). The API can't store one and would refuse every registration.
- Parameter names are kept exactly as written. Viper lowercases keys read from the configuration file, so plugins name
  their parameters in lowercase snake_case (`layout`, `on.repeated.text`), and `params.defaults` and `params.locked`
  use the same names.
- `trusted_sources` and `allow_local_sources` apply to effector sources exactly as to collector sources. A local path
  works like a collector's local source.

What the agent does with them:

- Each enabled effector plugin is one long-lived process, restarted with backoff (1s doubling to 1m) after a crash;
  after a restart it is configured again, its effects are replayed and it is reconciled. Effector plugins never run on
  the scheduler and never get the `ApiHelper` (no evidence).
- A call during which the plugin process exits isn't reported: the effect is delivered again, by the retry or the
  restart's replay. Once the process has crashed during 3 consecutive calls for the same effect generation, the effect
  is reported `failed` ("the effector plugin exited during the call 3 times") and, while the agent runs, the plugin
  isn't called for that generation again: no retry, and replays, `Reconcile` and `ListEffects` leave it out. The counts
  are kept in memory only: after an agent restart the startup fetch brings the generation back, so it can crash the
  plugin up to 3 more times, and is then reported `failed` again. A new generation is called as usual, and a call that
  returns resets the count. A kill by the agent (a configuration change's restart, the plugin's removal, shutdown)
  doesn't count. The agent can't tell which call crashed the process, so every call in flight counts the crash; an
  effect with a crash counted then runs alone until a call for it returns, so one that was only in flight is cleared,
  and only an effect that crashes the process by itself reaches 3.
- Startup: start the plugins, register the actions with the API (`PUT /api/agent/instances/{id}/effector`), fetch every
  effect, apply or clear what the API has no status for at the current generation, `Reconcile` every plugin at once
  (each up to its `reconcile_timeout`, so a slow one doesn't hold up the others), then `/readyz` answers 200. The
  fetch gives each page of the effects list 2 minutes, and the whole list up to an hour; a page that times out fails
  the fetch, which is retried from the first page.
- The agent fetches its effects at startup only. From then on it learns of changes only through deliveries, and
  recovering one that didn't arrive is the API's (its `docs/effectors/wire-interface.md`, "Recovery"): it retries a
  delivery answered 429 or 5xx, or not answered, for up to 24 hours; it records a delivery it gave up on, or one
  answered with an error it doesn't retry, as undelivered on the effect, for a person to re-send; and a restarted agent
  fetches every effect again and applies what is behind.
- `Reconcile` and the helper's `ListEffects` carry every effect a plugin holds in one gRPC message, capped at 256 MiB
  (`effector.MaxMessageBytes`; about 9,000 effects of 30 KB). Over the cap the agent doesn't send it: it logs an error
  with the size and the cap and counts `ccf_effector_messages_too_large_total{plugin,method}`. That plugin isn't
  reconciled, and its `ListEffects` answers `ResourceExhausted`, until what it holds fits again; deliveries, `Apply`
  and `Clear` go on, and `/readyz` still answers 200. Alert on the counter.
- Effector plugins need an API with the effector routes. Startup never completes, and `/readyz` answers 503, while
  registration fails: against an API without them (`PUT /api/agent/instances/{id}/effector` answers 404), or when
  `public_url` isn't the base URL an admin set for this agent (409; the API compares them normalised: scheme and host
  lowercased, a default port and a trailing slash removed). The agent retries the registration with backoff (1s
  doubling to 5m), logging each failure; deliveries get 503 (no delivery keys) and the heartbeat carries no `effector`
  block. Collector plugins are unaffected.
- The listener serves `POST /v1/webhook` (signed deliveries; 202 queued, 409 older generation, 410 unknown action, 403
  effect refused: an `action.effect` other than the action's `effect` (`effect-mismatch`), a `rule.kind` outside the
  action's `rule_kinds` or, without them, the kinds the plugin declares for the effect (`rule-kind-not-allowed`), a
  target outside the action's allowlist, not matching its scheme's value pattern, an effect document with
  a top-level `effect` object in any letter case, or one with two keys equal but for letter case in an object the agent
  decodes into a struct (`target` and `Target` in the effect, or in its `rule`, `action`, `target`, `trigger` or
  `applied` block; keys of maps such as evidence labels, params and refs are data, matched exactly), or with an exact
  duplicate key anywhere, 401 bad signature or timestamp, 421 for a body that doesn't name this agent in `agent-id`
  (`wrong-recipient`, below), 503 while starting without keys or before a registration has named the agent
  (`no-agent-id`), before the plugin has started, while it waits to be configured or restarts after a crash or a
  failed ping, while shutting
  down, or when a body doesn't arrive in time (`body-timeout`, below); 400 for a
  `ccf-effector-protocol` other than 1 (`unsupported-protocol`) or a body that can't be read or parsed
  (`unreadable-body`, `malformed-body`), 413 for a body over 10 MiB, 422 for an unknown event `type`, and 200
  `{"status":"duplicate"}` for a `webhook-id` it accepted in the last 10 minutes), `GET /healthz`, `GET /readyz` and
  `GET /metrics` (Prometheus, `ccf_effector_*`). The API retries none of 400, 413 and 422: it records the delivery as
  undelivered, with the agent's answer, and the agent doesn't hold that generation until it is delivered again (a
  person re-sends it, or a newer generation) or the agent restarts. During a configuration-change restart a
  delivery is answered 202 and queued: its target is checked against the plugin's previous manifest, and again
  against the new one before it is applied.
- Every delivery names its recipient, the agent's ID, in `agent-id`, inside the signed bytes: all agents trust the
  API's one signing key, so the signature alone doesn't say which agent a delivery is for. The listener answers 421
  `wrong-recipient` to a verified `effect.apply`, `effect.clear` or `effector.verify` whose `agent-id` is missing or
  names another agent, before handing it on or remembering its `webhook-id`, so a delivery captured at one agent
  can't be replayed to another. The agent learns its ID from the `agent_id` claim of the token its registration was
  accepted with: the agent the API registered the instance under, and the one it names in every delivery to it. The
  claim is read without checking the token's signature (the token comes from the API, and a compromised API is out of
  the threat model). Until a registration has named the agent, deliveries are answered 503 (`no-agent-id`), which the
  API retries. The API records a 421 as undelivered and marks the agent's effector failing: its URL reaches another
  agent, so no delivery to it can succeed.
- The agent checks an effect's `target` against the action's targets and the plugin's scheme, and its `action.effect`
  and `rule.kind` against the action, as above (a fetched effect it refuses is reported failed and held, never
  applied), and nothing else in the document. The `refs` and `links` of its `applied` block are the plugin's own
  state, round-tripped through the API, and a plugin may rely on them (the Slack conversation of its messages, for
  example): only a compromised API or a stolen agent key could change them on the way, and both are outside the
  threat model.
- Request limits: the listener's request headers are capped at 16 KiB, and a bigger request is answered 431 before it
  is read. A `webhook-signature` header with more than 4 signatures is answered 401 without checking any; the API
  sends one. The API retries neither: it records the delivery as undelivered, and on a 401 it also marks the agent's
  effector failing until a delivery succeeds. Either way the agent doesn't hold that generation until it is delivered
  again or the agent restarts. A proxy in front of the listener must keep a delivery's headers under the cap.
- Before reading a body the listener checks the webhook headers, the timestamp window, that it has delivery keys and
  the number of signatures. A request that fails these is refused without the agent using its body: 401, or 503
  without keys. A Content-Length over 10 MiB is answered 413 at once. Before sending a 401 or 503, net/http still
  reads what is left of a body declared under 256 KiB, or of a chunked one up to 256 KiB, to reuse the connection,
  for up to the server's 1-minute read timeout: a sender that dribbles its body delays its own answer, and at the
  connection cap its connection can be closed (below).
- A request that passes these checks, including one that only looks signed, has its body read before the signature
  can be checked, only as fast as it arrives. The body must arrive within 5s plus 1s per MiB received; otherwise the
  delivery is answered 503 (`body-timeout`), which the API retries, and the connection is closed. Each such request
  is charged a first buffer of 64 KiB (its Content-Length, if smaller) before any of its body arrives, so 256 requests
  sending only headers hold about 16 MiB. The buffer doubles as the body arrives, and a request's replaced buffers
  count until it ends, so a request holds the larger of its first buffer and about four times what it has sent. At
  most 48 MiB of buffers are allocated at once: a delivery that doesn't fit is answered 503 with `Retry-After: 1`,
  and the API retries it.
- The listener keeps at most 256 connections open. At the cap it closes the connection that has gone longest without a
  verified delivery in progress: idle between requests, new and still in its TLS handshake or headers (which must
  arrive within 10s), or with a request whose delivery isn't verified (a body still arriving, a refused delivery, a
  health check). Only while all 256 are handing a verified delivery to the agent do new connections wait in the
  kernel's accept queue, until one ends.
- On SIGINT/SIGTERM, deliveries get 503 and `/readyz` fails at once. In-flight calls and a `Reconcile` in flight
  finish (up to `apply_timeout`, as before a configuration-change restart) and their status reports are sent (up to
  10s), all within 30s, while the collector runs stop; then the plugins and the listener stop.
- One call at a time per effect, the newest generation wins, up to `max_concurrency` calls per plugin; a failed `Apply`
  or `Clear` of a state effect is retried (30s doubling to 1h). Every result is reported to the API.
- The heartbeat carries `effector.registration_revision`, once the startup fetch has finished. The response's delivery
  keys replace the agent's: an empty list keeps the current ones, and a key that isn't Ed25519 or doesn't decode is
  skipped (logged). The heartbeat never makes the agent fetch its effects again.
- Past `stale_after` without a successful API call the agent is stale: it logs it, and
  `ccf_effector_api_last_contact_age_seconds` shows it. A changed `stale_after` applies from the next check (every
  tenth of it, between 1s and 30s), without a restart. `on_stale` accepts only `keep`, so effects stay as they are:
  the API may still reach the agent, and webhooks are handled as usual. Other `on_stale` behaviours (such as
  `fail-open`, `fail-closed`) are future work and rejected by validation.
- Remote configuration: `effector` is a locked key, and anything that widens what an effector can do (adding an
  effector plugin or an action, adding an include, removing an exclude, changing `effect`, `publish_targets: true`) is
  forbidden in every mode. Action config keys are overridable only when listed in
  `remote_config.overridable_action_config_flags` as `<plugin>:<action>:<key>`. An overlay changes action params at
  `plugins.<p>.actions.<a>.params`: adding a `params.locked` entry is safe, changing a `params.defaults` value or
  removing a lock is unsafe (it needs `apply_all`). On an applied change, a plugin whose
  source or config changed is drained and restarted, one whose actions changed only re-validates them, and the agent
  registers again; plugins that didn't change aren't touched, and the listener keeps running. The changed and added
  plugins then apply or clear, as their state says, the effects the change makes actionable (a target allowed since
  its 403, an action moved to them, deliveries answered 410 while the plugin was disabled) unless the plugin has
  already returned a result for that generation, and are reconciled once registered. A change that leaves no
  effector plugin first registers the instance with no actions, at the same instance ID and base URL, so the API
  deletes its actions and stops delivering to it, then stops the effector runtime and its listener. That
  registration waits up to 10s; if it fails, the agent logs it and stops the runtime anyway. Stopping the agent
  (SIGINT, SIGTERM) doesn't do this: the API retries deliveries until the agent is back. Changes to
  `effector.listen` or `effector.tls` in the file take effect after a restart. A certificate renewed in place (new
  contents at the same `tls.cert` and `tls.key` paths) is served from the next connection without one; while the
  new pair doesn't load, the previous one is kept, and the load is tried again at the next change or every second (a
  permission fix changes neither the files' time nor size).

Not in phase 1: provider webhooks (`/ext/{plugin}/…`, `HandleExternal`), published targets (`ListTargets`,
`publish_targets`), observations and context (`EffectorHelper.Observe` and `GetContext` answer `Unimplemented`), and
multiple replicas of an agent with effector plugins.

### Validating a configuration

```shell
ccf-agent validate --config agent.yaml                  # file checks, then start each effector plugin and check its actions
ccf-agent validate --config agent.yaml --skip-plugins   # file checks only (no download, nothing started)
```

`validate` exits non-zero on any error and never contacts the API.

## State directory and instance ID

Each agent instance keeps state in `.compliance-framework/state/<key>/`, relative to the working directory, where
`<key>` is derived from the absolute path of the config file (R31): the instance ID (`instance-id`) and the remote
configuration cache. The OCI download caches in `.compliance-framework/plugins` and
`.compliance-framework/policies` are shared.

| Setting | Flag | Environment |
|---|---|---|
| State directory | `--state-dir` | `CCF_STATE_DIR` |
| Instance ID (a UUID; not persisted) | `--instance-id` | `CCF_INSTANCE_ID` |

Because the default key depends on the config file's path, **moving or renaming the config file creates a new
instance** (R52). The agent logs the state directory, where it came from and the instance ID at startup. Containers and
Helm deployments should pin `CCF_STATE_DIR` to a mounted volume; ephemeral one-shot runs (CI, Kubernetes jobs) can
set `CCF_INSTANCE_ID` so repeated runs report as one instance.

Plugins receive the agent's environment except `CCF_API_AUTH_*` (R26).
