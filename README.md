# Compliance Framework Agent

The Compliance Framework Agent, is the central component responsible for running plugins on schedule, passing them
policies, and keeping plugins and policies up to date based on upstream plugins and policies.

## Plugins

Plugins are the primary method of gathering data for policy checks. Plugins will execute some code to fetch the
data necessary for specific compliance checks, and then run these against policies to ensure compliance with a
businesses' policies.

As an example, there is a plugin called `local-ssh`. This plugin will retrieve the SSH configuration on a machine,
convert it to a usable json structure, and then run company policies against the SSH configuration to ensure a host
machine complies with all regulatory and security policies.

The Agent is responsible for starting and calling these plugins, when it is necessary, usually on a set schedule.

Plugins are entirely flexible in that they can be used to test any type of configuration or data, as long as they report
findings and observations about what they found.

## Policies

Polices, although not strictly required, are written in Rego, and passed to each plugin so it can assert whether
the data it has collected, conforms with organisational policies.

For each violation of the policies, the plugin will report findings and observations to the agent, which in turn will
report these to the central configuration api.

## Configuration

The agent must be configured using a configuration file that can be in any of YAML, JSON or TOML. We'll assume YAML
because it's fairly human-readable and widespread.

### Basic

```
daemon: true|false
verbosity: 0|1|2
api:
  url: http://localhost:8080
  auth:
    client_id: ""
    client_secret: ""

plugins:
  <plugin_identifier>:  # Can have as many of these as you like
    enabled: true  # Optional: default true; a disabled plugin is not scheduled or downloaded
    protocol_version: 2 # Optional: Defaults to 1 for backwards compatibility
    source: <plugin_source>
    labels:
      type: plugin-check
      host: 12345
    policies:
      - <policy>
      - <policy>
    policy_data: # Optional: Mapping for supported policies. Can be any data structure
      <data key>: <data value>
    policy_behavior: # Optional: Used with supported plugins to filter specific policies for different inputs
      <substring>: 
        - label1
        - label2
    config:
      <config1>: <value>
      <config2>: <value>

agent_evidence:
  enabled: true
  emit_on_run_completion: true
  interval: 1h

remote_config:  # Optional: set locally only; see docs/configuration.md#remote-configuration
  mode: report  # off | report | apply_safe | apply_all; defaults to report with api.auth, off without
  poll_interval: 60s
  trusted_sources: []
  overridable_config_flags: []
  allow_local_sources: false
```

See [configuration](./docs/configuration.md) for more information, and
[remote configuration](./docs/configuration.md#remote-configuration) for the `remote_config` block.

The agent sets the `_agent` label using the following fallback chain: `api.auth.client_id` when available, then
`KUBERNETES_POD_NAME` or `KUBERNETES_POD`, and finally a deterministic SHA-256 hash of the runtime plugin and agent
evidence configuration. This prevents multiple unauthenticated agents from writing to the same evidence seed when their
configurations differ.

### Environment variables

The agent can load specific configuration values from environment variables, which are prefixed with `CCF_` and the path 
in the config is specified using underscore-separated key.

For example, to specify the `token` value in the GitHub config, you may set an environment variable `CCF_PLUGINS_GITHUB_CONFIG_TOKEN`
```yaml
plugins:
  github:
    config: 
      token: ""
```

The API auth settings follow the same rule, so `api.auth.client_id` and `api.auth.client_secret` can be provided with
`CCF_API_AUTH_CLIENT_ID` and `CCF_API_AUTH_CLIENT_SECRET`. These values must be configured together; setting only one
will fail agent startup validation. The `client_id` value must be a valid UUID.

Values that come from `CCF_PLUGINS_*` variables are masked in the configuration reports the agent sends to the API,
as are secret-like keys and values (see [configuration](./docs/configuration.md#envname-placeholders)).
Plugins never receive `CCF_API_AUTH_*` variables.

### Remote configuration and state

With `api.auth` credentials the agent reports its configuration to the API. With `remote_config.mode` set to
`apply_safe` or `apply_all` it also applies a configuration overlay stored there, including `${env:NAME}` placeholders
in plugin config; the default mode, `report`, never fetches or applies one. Each instance keeps a stable ID and a cache in a state directory (`--state-dir` / `CCF_STATE_DIR`;
`--instance-id` / `CCF_INSTANCE_ID`). See [configuration](./docs/configuration.md#remote-configuration) and
[ADR 0003](./docs/adr/0003-remote-config-overlay.md).

### Effector plugins

Besides collector plugins, the agent can run effector plugins (`plugins.<name>.type: effector`), which act on effects
sent by the API, such as posting a notification. They need `daemon: true`, `api.auth` and a top-level `effector` block
with the listener the API delivers to. See [effector plugins](./docs/configuration.md#effector-plugins).

## Usage

To run the agent, you must first build the agent, and then run it with the `agent` command. It is recommended,
particularly if you wish to run the agent as a daemon, that you copy it into the PATH of the machine in something like
`/usr/local/bin`.

To run after checking out this repository you can run the following:
```shell
go build -o ccf-agent main.go
./ccf-agent agent --config PATH_TO_CONFIG_FILE
```
or even simpler:
```shell
go run main.go agent --config PATH_TO_CONFIG_FILE
```

### Validate a configuration

`validate` checks a configuration file as the agent does at startup and, for effector plugins, starts each one to check
its plugin config and actions:
```shell
./ccf-agent validate --config PATH_TO_CONFIG_FILE [--skip-plugins]
```

### Submit evidence

For CI systems that already know the evidence they want to report, use `submit-evidence` to send a single evidence
record without running plugins or policies.

```shell
./ccf-agent submit-evidence "Pipeline ran successfully" \
  --api-url https://your-compliance-framework.url.com \
  --status satisfied \
  --label provider=gitlab \
  --label evidence-kind=pipeline-artifact \
  --link "Pipeline=https://gitlab.example.com/group/project/-/pipelines/123"
```

The command also accepts a YAML or JSON evidence file:

```shell
./ccf-agent submit-evidence -f evidence.yaml --label provider=gitlab
```

Labels are mandatory and are used to derive the evidence UUID. Do not provide a UUID in the evidence file.
`--api-url` can also be provided by `CCF_API_URL` or `INPUT_API_URL`. API authentication uses
`CCF_API_AUTH_CLIENT_ID` and `CCF_API_AUTH_CLIENT_SECRET`.

# Development

## Generating Protobufs

You'll need the `buf` cli installed. See installation instructions: https://buf.build/docs/installation/

```shell
make proto-gen
