<p align="center">
  <img src="assets/logo.png" alt="montu — watch the watchers" width="340">
</p>

# montu

Named for the falcon-headed Egyptian god — the sharpest eye in the sky, which is the
whole job here: montu doesn't run your monitoring, it watches the watchers, catching the
drift between your specs and your code that no test and no dashboard will show you.

Monitoring config rots silently. You rename a deployment, flip a queue's routing, or
tidy up a log line — and an alert that used to protect you now matches nothing at all.
No test goes red. Nothing fails. You find out during the incident it was supposed to
catch.

montu closes that gap. You check in one `monitoring.yaml` per service; montu proves —
deterministically, offline, on every pull request — that each alert still resolves
against reality: the deployment exists, derived fields agree with your inventory, and
every identifier a query references is still defined somewhere in tracked source.

**The engine is provider- and repo-agnostic.** It knows no observability vendor's query
language, no deployment tool, no framework, and nothing about how your repo models its
services. Spec locations, alert kinds, deployment-name extraction, inventory parsing,
and the identifier shapes queries are scanned for are all globs and regexes you declare
in `montu.toml`.

## Commands

```bash
montu lint            # validate ALL specs against the code (exit 1 on drift)
montu lint <paths...> # validate specific specs
montu map             # print the monitoring estate (coverage, gaps, runbooks, SLOs)
montu render          # print rendered provider JSON (alerts, Events2Metrics, SLOs)
montu plan            # dry-run specs against live provider (--fail-on-drift exits 3, --prune-orphans)
montu apply           # reconcile live provider (--allow-mass-disable, --allow-slo-reset, --prune-orphans)
```

`lint` always validates every spec, never fix-on-touch: drift is usually caused by code
changes while the spec itself sits untouched.

## Checks

| Code | Fails when |
|---|---|
| `E-YAML` | the spec is not parseable YAML |
| `E-SCHEMA` | required fields missing (including fields another field's value makes mandatory), unknown keys when `strict_keys = true`, invalid alert kind for the profile, wrong `env` |
| `E-VALUE` | an alert field's value or type/bound is outside what its kind allows |
| `E-DUPLICATE` | two alerts or two SLOs render to the same name across or within specs |
| `E-COMPILE` | an alert or SLO indicator fails offline compilation for a configured `[providers.*]` backend |
| `E-PATH` | a spec field disagrees with the directory the spec sits in |
| `E-INVENTORY` | the owner has no entry in its profile's inventory file |
| `E-FIELD` | a derived field disagrees with the owner's id + inventory variant |
| `E-UNIT` | the spec's deployable-unit name matches nothing in the unit sources |
| `E-TOKEN` | an alert or SLO indicator references an identifier no tracked source defines |
| `E-FILEREF` | a spec field naming a sibling file (e.g. a dashboard model) doesn't resolve |
| `W-UNMONITORED` | (warning) an inventoried owner has no spec |
| `W-NO-RUNBOOK` | (warning) an alert or SLO carries no triage instructions |
| `W-SLO-NO-ALERT` | (warning) an SLO declares no burn-rate or error-budget alert |
| `W-SLO-LOW-TRAFFIC` | (warning) an SLO's fastest burn-rate rule would fire on fewer than `slo_min_bad_events` bad events given `expectedHourlyVolume` |

Identifier existence uses `git grep` over the configured globs, so only tracked sources
count and the working tree is what's validated.

## The spec

One `monitoring.yaml` per owner. The engine fixes only a small core — `version`, `env`,
`slack_channel`, `alerts[].kind`, `alerts[].runbook`, and two `app` fields whose *names*
you choose (`id_field`, `unit_field`). Everything else is yours.

```yaml
version: 1
app:
  id: checkout          # the owner id (field name = id_field)
  unit: checkout-api    # the deployable unit (field name = unit_field)
env: production
slack_channel: "#checkout-alerts"
alerts:
  - kind: error_rate
    window_minutes: 15
    threshold: 10
    runbook: |
      What firing means, first checks, where to go next.
  - kind: custom
    name: checkout-latency
    query: "<your backend's query language, verbatim>"
    condition: "p95 > 2s over 15m"
    runbook: |
      ...
dashboard: true
```

### SLOs (`slos:`)

Specs may declare a top-level `slos:` list (alongside or instead of `alerts:`). The spec
schema is vendor-neutral and OpenSLO-inspired (`timeWindow`, `objectives.target`,
`budgetingMethod`, `lookbackWindow`), reusing the same DataPrime filter language as
`custom` alerts so `E-TOKEN` and `E-COMPILE` guard SLIs the same way:

```yaml
slos:
  - name: checkout-availability
    description: Checkout API succeeds without 5xx responses
    budgetingMethod: occurrences          # "occurrences" (request-based) or "timeslices" (window-based)
    timeWindow: 28d                       # 1d | 7d | 14d | 21d | 28d | 30d | calendar_month
    objectives:
      target: 99.9                        # strictly between 0 and 100
    indicator:
      good: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout' && $d.status_code < 500"
      total: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout'"
      # For budgetingMethod: timeslices:
      # query: "source logs | filter ..."
      # window: 5m                        # 1m | 5m
      # operator: less_than_or_equals     # greater_than | greater_than_or_equals | less_than | less_than_or_equals
      # threshold: 2
      # missingData: uncounted            # optional: uncounted | good | bad
      # metricLabels: [{ source: "$d.region", target: region }]   # optional, max 10
    expectedHourlyVolume: 10000           # optional; enables W-SLO-LOW-TRAFFIC when slo_min_bad_events is set
    runbook: |
      Check checkout-api 5xx logs and upstream payment gateway status.
    alerts:                               # optional (warns W-SLO-NO-ALERT if omitted/empty)
      - kind: burn_rate                   # "burn_rate" or "error_budget"
        name: fast-burn                   # optional suffix (defaults to kind)
        mode: dual                        # burn_rate only: "single" or "dual"
        lookbackWindow: 1h                # burn_rate only: whole hours ("1h", "6h", "24h")
        notify_on_resolved: true
        rules:                            # 1 to 5 rules, unique priorities per alert
          - priority: P1
            threshold: 14.4
          - priority: P2
            threshold: 6.0
      - kind: error_budget
        rules:
          - priority: P2
            threshold: 20
          - priority: P1
            threshold: 5
```

## montu.toml

```toml
version = 1

[engine]
# Files whose content names your deployable units, and the regex (MULTILINE; group 1,
# or the whole match when the pattern has no group) that extracts each name.
unit_sources_glob = "deploy/*.yaml"
unit_pattern = "^service: ([a-z0-9-]+)$"

source_globs = ["src/**/*.py"]   # git-grep pathspecs for identifier existence

# Regexes run against a custom alert's raw query; every match (group 1 if the pattern
# has a group, else the whole match) must exist in the sources above. Put your query
# language's referenced-identifier shapes here.
query_identifier_patterns = ["marker=[a-z0-9_]+", "code == '([A-Z0-9_]+)'"]

custom_query_field = "query"   # what the raw-query field is called in your specs
id_field = "id"                # which app.* field is the owner id
unit_field = "unit"            # which app.* field names the deployable unit
env = "production"             # the only env specs may declare
strict_keys = true             # optional closed-world check rejecting unknown YAML keys
spec_fields = ["dashboard"]    # optional top-level fields allowed when strict_keys = true
slo_min_bad_events = 5         # optional; enables W-SLO-LOW-TRAFFIC when expectedHourlyVolume is set

[providers.coralogix]
domain = "cx498.coralogix.com"
managed_by_label = "monitoring-yaml"
legacy_managed_by_labels = ["legacy-monitoring-yaml"]
max_auto_disable = 3

[providers.coralogix.slo]
# Optional; all values have defaults. Setting this table enables SLO/E2M reconciliation
# even after the last SLO is removed from specs (so orphans are still reported).
promql_template = "sum(sum_over_time({metric}[1m]))"
window_promql_template = "sum(sum_over_time({metric}[1m]))"
e2m_permutations_limit = 100
# e2m_name_template = "cx_{id}_{slo}_{stream}"
# sli_schema = "legacy"                # "legacy" (requestBasedMetricSli/windowBasedMetricSli) or "sli_definition"
# error_budget_threshold_scale = 1.0
# slo_api_key_env = "CORALOGIX_ALERTS_API_KEY"
# e2m_api_key_env = "CORALOGIX_ALERTS_API_KEY"

[profiles.<name>]
spec_glob = ["services/*/monitoring.yaml", "workers/*/*/monitoring.yaml"] # string or list
name_template = "[SVC][{id}] {alert}"  # optional; enables cross-spec E-DUPLICATE checks
slo_name_template = "[SVC][{id}] {slo}" # optional; falls back to name_template
slo_min_bad_events = 5                 # optional per-profile override of engine.slo_min_bad_events
unit_suffix = ""                       # appended to extracted unit names when matching
required_fields = ["team"]             # extra app.* fields this profile demands
file_ref_fields = ["dashboard_model"]  # spec fields naming a sibling file (E-FILEREF)

# Optional. An inventory enumerating the owners this profile should cover; enables
# E-INVENTORY, W-UNMONITORED, and variant-derived fields. Group 1 = owner id,
# optional group 2 = variant.
[profiles.<name>.inventory]
glob = "services/inventory.txt"
entry_pattern = "^service ([a-z0-9_]+)(?: ([a-z]+))?$"
default_variant = "steady"

# Optional. Assert a spec field matches an ancestor directory of the spec file
# (ancestor 0 = the spec's own directory).
[[profiles.<name>.path_rules]]
field = "id"

[[profiles.<name>.path_rules]]
field = "team"
ancestor = 2
prefix = "team_"

# Optional. Derive a field's expected value from the owner id and its variant;
# {variant} renders through variant_values when a mapping exists.
[profiles.<name>.field_rules]
channel = "{id}.{variant}"

[profiles.<name>.variant_values]
steady = "stream"
burst  = "batch"

# Alert kinds this profile allows. `custom` is built in and always available.
[profiles.<name>.kinds.error_rate]
required = ["window_minutes", "threshold"]
tokens = ["marker=request_failed"]   # identifiers this kind's query greps for

# Declaring the built-in kind adds to its fields rather than replacing them.
# Dotted paths reach into nested mappings (and reject a scalar where a mapping is expected).
[profiles.<name>.kinds.custom]
required = ["severity", "condition.op", "condition.limit"]
allowed_values = { severity = ["high", "low"], "condition.op" = ["gt", "lt"] }   # E-VALUE
# Fields a particular value (or presence) obliges. The engine never learns what "high"
# or "ratio" means — the repo states the rule, the engine only enforces it.
requires_when = [
    { field = "severity", equals = "high", require = ["escalation"] },
    { field = "condition.ratio", present = true, require = ["condition.ratio.num", "condition.ratio.den"] },
]
```

A spec's profile is whichever `spec_glob` discovered it — specs carry no profile field.
The built-in `custom` kind requires `name`, the configured query field, and `condition`;
its query text is scanned with `query_identifier_patterns`. Declaring
`[profiles.<name>.kinds.custom]` adds to those three — it cannot drop them, so a repo can
demand more of its custom alerts without losing what the engine always needs.

## Coralogix SLO reconciliation

Each log-based SLO compiles to three Coralogix resources:

1. **Events2Metrics v2 rule(s)** (`/mgmt/openapi/5/events2metrics/events2metrics/v2`) — two rules (`_good_<hash>` and `_total_<hash>`) for `occurrences` SLIs, or one (`_sli_<hash>`) for `timeslices`, keeping cardinality minimal (`permutationsLimit = 100` by default). Versioning the E2M metric name by a short fingerprint of its compiled filter ensures editing an SLI filter actually changes the SLO's PromQL query, triggers the `RESET` guard, and starts a clean SLO revision once the new metric emits data. Because E2M objects have no entity labels map, ownership is tagged via `[managed_by=<managed_by_label>]` in `description`.
2. **SLO** (`/mgmt/openapi/5/slo/slos/v1`) — carries `labels.managed_by` and references `<rule>_cx_docs_total` via the configurable `[1m]` PromQL template.
3. **SLO Alert(s)** (`/mgmt/openapi/5/alerts/alerts/v3`, type `ALERT_DEF_TYPE_SLO_THRESHOLD`) — reuses the existing AlertDefs v3 pipeline (`entityLabels`, webhooks, incident/renotify settings, active hours, orphan disabling).

### Operational guards

- **Two-phase first apply:** Coralogix rejects SLO creation until its backing metric reports data. On the first run, `plan` shows E2M rules as `CREATE` and the SLO + its alerts as `PENDING`; `apply` creates the E2M rules and exits 0. On a subsequent run once data flows, `apply` creates the SLO and immediately wires its `sloId` into the SLO alerts (if no data is reporting yet, it defers gracefully without failing CI).
- **Error-budget reset guard (`RESET`):** Changing an SLO's SLI filter, `objectives.target`, or `timeWindow` starts a new revision with a fresh error budget and no backfill. `plan` marks these changes `RESET` (not `UPDATE`), and `apply` refuses them (performing zero writes) unless `--allow-slo-reset` is passed. Metadata-only edits (`description`, `labels`) remain plain `UPDATE`s.
- **Orphans & deletion cascade protection:** Alerts (including SLO alerts) are always disabled, never deleted. Coralogix SLOs and Events2Metrics rules have no disable flag, so by default montu disables the orphaned SLO's alerts and leaves the SLO and E2M rules intact as `ORPHAN` warnings. Pass `--prune-orphans` to explicitly delete orphaned managed SLOs and E2M rules; because Coralogix cascades SLO deletion to all attached alerts, montu refuses to delete any SLO while any live alert (managed or unmanaged) still references its `sloId`, and retains any E2M rule that any post-apply SLO query (including `__name__=~` regex selectors) may still reference.
- **Conflicts:** A name collision with an unmanaged alert, SLO, or E2M rule — or duplicate live names (including among orphaned resources) — is reported as `CONFLICT` and blocks `apply` before any write.

### Coralogix CI API key permissions

Alert-only repos (no `slos:` and no `[providers.coralogix.slo]`) never call the SLO or Events2Metrics APIs, so existing alert-only keys continue to work unchanged. Repos managing SLOs need:

| Resource | `montu plan` (read-only) | `montu apply` (read + write) |
|---|---|---|
| Alerts v3 (incl. `sloThreshold`) | `alerts:ReadConfig` *(custom roles may also need `ALERTS:SLOMGMTREADCONFIG`)* | `alerts:ReadConfig`, `alerts:UpdateConfig` *(custom roles may also need `ALERTS:SLOMGMTUPDATECONFIG`)* |
| Events2Metrics v2 (logs) | `LOGS.EVENTS2METRICS:READCONFIG` | `LOGS.EVENTS2METRICS:READCONFIG`, `LOGS.EVENTS2METRICS:UPDATECONFIG` |
| SLOs (SLO v2 / `/slo/slos/v1`) | `SLO:READCONFIG` | `SLO:READCONFIG`, `SLO:UPDATECONFIG` |

A missing permission returns HTTP 401/403 and fails fast (exit code `2`) naming the exact missing Coralogix permission(s) and environment variable.

## Consuming

Not on PyPI. Pin at an exact commit:

```bash
pip install "montu @ git+https://github.com/YoavAlro/Montu@<commit>"
# or, ad hoc without installing:
uvx --from git+https://github.com/YoavAlro/Montu@<commit> montu lint
```

## Developing

```bash
uv run pytest tests/
```
