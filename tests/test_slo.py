"""Offline unit tests for SLO specs: lint, compile, render, clients, and reconciliation."""

from __future__ import annotations

import copy
import json
import subprocess
import textwrap
from pathlib import Path
from typing import Any

import pytest

from montu.cli import main as cli_main
from montu.config import load_config
from montu.estate import print_estate
from montu.lint import Linter
from montu.providers.coralogix.client import (
    CoralogixAlertDef,
    CoralogixAlertsClient,
    CoralogixE2M,
    CoralogixE2MClient,
    CoralogixHttpError,
    CoralogixPermissionError,
    CoralogixSLO,
    CoralogixSLOsClient,
)
from montu.providers.coralogix.reconciler import (
    PartialApplyError,
    apply_plan,
    build_plan,
    emit_plan_warnings,
    execute_plan,
    format_partial_apply_markdown,
    format_plan_markdown,
    format_plan_text,
    run_plan,
    run_render,
)
from montu.providers.coralogix.renderer import SpecRenderError, pending_slo_id, render_estate

SLO_MONTU_TOML = textwrap.dedent(
    """
    version = 1

    [engine]
    unit_sources_glob = "deploy/*.yaml"
    unit_pattern = "^service: ([a-z0-9-]+)$"
    source_globs = ["src/**/*.py"]
    query_identifier_patterns = ["route == '([a-z0-9_]+)'", "code == '([A-Z0-9_]+)'"]
    custom_query_field = "dataprime"
    id_field = "slug"
    unit_field = "subsystem"
    env = "production"
    strict_keys = true
    spec_fields = ["dashboard", "incident_minutes", "renotify_minutes"]
    slo_min_bad_events = 5

    [providers.coralogix]
    domain = "cx498.coralogix.com"
    managed_by_label = "monitoring-yaml"
    legacy_managed_by_labels = ["legacy-monitoring-yaml"]
    max_auto_disable = 3

    [providers.coralogix.slo]
    e2m_permutations_limit = 100
    promql_template = "sum(sum_over_time({metric}[1m]))"

    [providers.coralogix.webhooks]
    "#ops-alerts" = 11111

    [profiles.svc]
    spec_glob = "services/*/monitoring.yaml"
    name_template = "[SVC][{slug}] {alert}"
    common_alert_fields = ["enabled", "disabled_reason"]

    [profiles.svc.providers.coralogix]
    labels = { deploy_env = "{env}", service = "{slug}" }

    [profiles.svc.kinds.custom]
    required = ["priority", "condition.operator", "condition.threshold", "condition.window_minutes"]
    """
)

VALID_REQUEST_SLO_SPEC = textwrap.dedent(
    """
    version: 1
    app:
      slug: checkout
      subsystem: checkout-api
    env: production
    slack_channel: "#ops-alerts"
    slos:
      - name: checkout-availability
        description: Checkout API requests succeed without 5xx errors
        budgetingMethod: occurrences
        timeWindow: 28d
        objectives:
          target: 99.9
        indicator:
          good: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay' && $d.status_code < 500"
          total: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'"
        expectedHourlyVolume: 10000
        runbook: |
          Check checkout-api 5xx logs and upstream payment gateway status.
        alerts:
          - kind: burn_rate
            name: fast-burn
            mode: dual
            lookbackWindow: 1h
            notify_on_resolved: true
            rules:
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
    """
)

VALID_WINDOW_SLO_SPEC = textwrap.dedent(
    """
    version: 1
    app:
      slug: checkout
      subsystem: checkout-api
    env: production
    slack_channel: "#ops-alerts"
    slos:
      - name: checkout-errors-window
        description: At most 2 error logs per 1m window
        budgetingMethod: timeslices
        timeWindow: calendar_month
        objectives:
          target: 99.0
        indicator:
          query: "source logs | filter $d.route == 'checkout_pay' && $d.code == 'CHARGE_FAILED'"
          window: 1m
          operator: less_than_or_equals
          threshold: 2
          missingData: good
          metricLabels:
            - source: "$d.region"
              target: region
        runbook: Inspect CHARGE_FAILED spikes.
        alerts:
          - kind: burn_rate
            mode: single
            lookbackWindow: 6h
            rules:
              - priority: P2
                threshold: 6
    """
)


class FakeAlertsBackend:
    def __init__(self, initial: list[CoralogixAlertDef] | None = None):
        self.alerts = list(initial or [])
        self.created: list[dict[str, Any]] = []
        self.replaced: list[tuple[str, dict[str, Any]]] = []

    def list_alerts(self) -> list[CoralogixAlertDef]:
        return list(self.alerts)

    def create_alert(self, properties: dict[str, Any]) -> CoralogixAlertDef:
        item = CoralogixAlertDef(id=f"alert-{len(self.created) + 1}", properties=copy.deepcopy(properties))
        self.created.append(copy.deepcopy(properties))
        self.alerts.append(item)
        return item

    def replace_alert(self, alert_id: str, properties: dict[str, Any]) -> CoralogixAlertDef:
        self.replaced.append((alert_id, copy.deepcopy(properties)))
        for idx, existing in enumerate(self.alerts):
            if existing.id == alert_id:
                self.alerts[idx] = CoralogixAlertDef(id=alert_id, properties=copy.deepcopy(properties))
                break
        return CoralogixAlertDef(id=alert_id, properties=copy.deepcopy(properties))


class FakeE2MBackend:
    def __init__(self, initial: list[CoralogixE2M] | None = None):
        self.e2ms = list(initial or [])
        self.created: list[dict[str, Any]] = []
        self.replaced: list[tuple[str, dict[str, Any]]] = []
        self.deleted: list[str] = []

    def list_e2ms(self) -> list[CoralogixE2M]:
        return list(self.e2ms)

    def create_e2m(self, params: dict[str, Any]) -> CoralogixE2M:
        e2m_id = f"e2m-{len(self.created) + 1}"
        raw = copy.deepcopy(params)
        limit = raw.pop("permutationsLimit", 100)
        raw["id"] = e2m_id
        raw["permutations"] = {"limit": limit, "hasExceededLimit": False}
        raw["createTime"] = "2026-01-01T00:00:00Z"
        item = CoralogixE2M(id=e2m_id, name=raw["name"], raw=raw)
        self.created.append(copy.deepcopy(params))
        self.e2ms.append(item)
        return item

    def replace_e2m(self, e2m_id: str, e2m: dict[str, Any]) -> CoralogixE2M:
        self.replaced.append((e2m_id, copy.deepcopy(e2m)))
        raw = copy.deepcopy(e2m)
        raw["id"] = e2m_id
        item = CoralogixE2M(id=e2m_id, name=raw["name"], raw=raw)
        for idx, existing in enumerate(self.e2ms):
            if existing.id == e2m_id:
                self.e2ms[idx] = item
                break
        return item

    def delete_e2m(self, e2m_id: str) -> None:
        self.deleted.append(e2m_id)
        self.e2ms = [e for e in self.e2ms if e.id != e2m_id]


class FakeSLOBackend:
    def __init__(
        self,
        initial: list[CoralogixSLO] | None = None,
        *,
        no_data_on_create: bool = False,
        create_error: CoralogixHttpError | None = None,
        alerts_backend: FakeAlertsBackend | None = None,
    ):
        self.slos = list(initial or [])
        self.no_data_on_create = no_data_on_create
        self.create_error = create_error
        self.alerts_backend = alerts_backend
        self.created: list[dict[str, Any]] = []
        self.replaced: list[tuple[str, dict[str, Any]]] = []
        self.deleted: list[str] = []

    def list_slos(self) -> list[CoralogixSLO]:
        return list(self.slos)

    def create_slo(self, slo: dict[str, Any]) -> CoralogixSLO:
        if self.create_error is not None:
            raise self.create_error
        if self.no_data_on_create:
            raise CoralogixHttpError(
                "POST",
                "https://api.cx498.coralogix.com/mgmt/openapi/5/slo/slos/v1",
                400,
                '{"message":"Invalid SLI query: no data found for metric"}',
            )
        slo_id = f"slo-{len(self.created) + 1}"
        raw = copy.deepcopy(slo)
        raw["id"] = slo_id
        raw["createTime"] = "2026-01-01T00:00:00Z"
        raw["revision"] = {"revision": 1, "updateTime": "2026-01-01T00:00:00Z"}
        item = CoralogixSLO(id=slo_id, name=raw["name"], raw=raw)
        self.created.append(copy.deepcopy(slo))
        self.slos.append(item)
        return item

    def replace_slo(self, slo_id: str, slo: dict[str, Any]) -> CoralogixSLO:
        self.replaced.append((slo_id, copy.deepcopy(slo)))
        raw = copy.deepcopy(slo)
        raw["id"] = slo_id
        prev_rev = 1
        prev_sli = None
        for existing in self.slos:
            if existing.id == slo_id:
                prev_rev = int((existing.raw.get("revision") or {}).get("revision") or 1)
                prev_sli = (
                    existing.raw.get("requestBasedMetricSli"),
                    existing.raw.get("windowBasedMetricSli"),
                    existing.raw.get("targetThresholdPercentage"),
                    existing.raw.get("sloTimeFrame"),
                )
                break
        new_sli = (
            raw.get("requestBasedMetricSli"),
            raw.get("windowBasedMetricSli"),
            raw.get("targetThresholdPercentage"),
            raw.get("sloTimeFrame"),
        )
        raw["revision"] = {"revision": prev_rev + (1 if prev_sli != new_sli else 0)}
        item = CoralogixSLO(id=slo_id, name=raw["name"], raw=raw)
        for idx, existing in enumerate(self.slos):
            if existing.id == slo_id:
                self.slos[idx] = item
                break
        return item

    def delete_slo(self, slo_id: str) -> None:
        self.deleted.append(slo_id)
        self.slos = [s for s in self.slos if s.id != slo_id]
        # Mirror Coralogix cascade: deleting an SLO removes all alerts pointing to its sloId.
        if self.alerts_backend is not None:
            self.alerts_backend.alerts = [
                a
                for a in self.alerts_backend.alerts
                if (((a.properties.get("sloThreshold") or {}).get("sloDefinition") or {}).get("sloId")) != slo_id
            ]


def _setup_slo_repo(
    tmp_path: Path,
    spec_yaml: str = VALID_REQUEST_SLO_SPEC,
    *,
    toml_override: str | None = None,
    extra_specs: dict[str, str] | None = None,
) -> Path:
    (tmp_path / "montu.toml").write_text(toml_override or SLO_MONTU_TOML)
    (tmp_path / "deploy").mkdir()
    (tmp_path / "deploy" / "checkout.yaml").write_text("service: checkout-api\nservice: billing-api\n")
    (tmp_path / "src" / "lib").mkdir(parents=True)
    (tmp_path / "src" / "lib" / "handlers.py").write_text(
        "ROUTE = 'checkout_pay'\nCHARGE_FAILED = 'CHARGE_FAILED'\n"
    )
    svc = tmp_path / "services" / "checkout"
    svc.mkdir(parents=True)
    (svc / "monitoring.yaml").write_text(spec_yaml)
    for rel_dir, content in (extra_specs or {}).items():
        d = tmp_path / rel_dir
        d.mkdir(parents=True, exist_ok=True)
        (d / "monitoring.yaml").write_text(content)
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    return tmp_path


def test_valid_request_and_window_slos_lint_compile_and_map(tmp_path: Path, capsys):
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    cfg = load_config(str(repo_dir))
    findings, total = Linter(cfg).lint()
    assert total == 1
    assert findings == []

    res = render_estate(cfg)
    assert len(res.e2ms) == 2
    good_name, total_name = [e.name for e in res.e2ms]
    assert good_name.startswith("svc_checkout_checkout_availability_good_")
    assert total_name.startswith("svc_checkout_checkout_availability_total_")
    assert len(good_name.rsplit("_", 1)[1]) == 8

    good_e2m = res.e2ms[0].create_params
    assert good_e2m["type"] == "E2M_TYPE_LOGS2METRICS"
    assert good_e2m["permutationsLimit"] == 100
    assert "[managed_by=monitoring-yaml]" in good_e2m["description"]
    assert good_e2m["logsQuery"] == {
        "lucene": 'route.keyword:"checkout_pay" AND status_code.numeric:[* TO 500}',
        "applicationnameFilters": [],
        "subsystemnameFilters": ["checkout-api"],
        "severityFilters": [],
    }

    assert len(res.slos) == 1
    slo_props = res.slos[0].properties
    assert slo_props["name"] == "[SVC][checkout] checkout-availability"
    assert slo_props["targetThresholdPercentage"] == 99.9
    assert slo_props["sloTimeFrame"] == "SLO_TIME_FRAME_28_DAYS"
    assert slo_props["labels"] == {
        "managed_by": "monitoring-yaml",
        "deploy_env": "production",
        "service": "checkout",
    }
    assert slo_props["requestBasedMetricSli"] == {
        "goodEvents": {"query": f"sum(sum_over_time({good_name}_cx_docs_total[1m]))"},
        "totalEvents": {"query": f"sum(sum_over_time({total_name}_cx_docs_total[1m]))"},
    }

    assert len(res.slo_alerts) == 2
    burn_alert = res.slo_alerts[0].properties
    assert burn_alert["name"] == "[SVC][checkout] checkout-availability · fast-burn"
    assert burn_alert["type"] == "ALERT_DEF_TYPE_SLO_THRESHOLD"
    assert burn_alert["priority"] == "ALERT_DEF_PRIORITY_P1"
    assert burn_alert["incidentsSettings"]["notifyOn"] == "NOTIFY_ON_TRIGGERED_AND_RESOLVED"
    assert burn_alert["sloThreshold"] == {
        "sloDefinition": {"sloId": pending_slo_id("[SVC][checkout] checkout-availability")},
        "burnRate": {
            "rules": [
                {"condition": {"threshold": 14.4}, "override": {"priority": "ALERT_DEF_PRIORITY_P1"}},
                {"condition": {"threshold": 6.0}, "override": {"priority": "ALERT_DEF_PRIORITY_P2"}},
            ],
            "dual": {"timeDuration": {"duration": "1", "unit": "DURATION_UNIT_HOURS"}},
        },
    }

    budget_alert = res.slo_alerts[1].properties
    assert budget_alert["name"] == "[SVC][checkout] checkout-availability · error_budget"
    assert budget_alert["priority"] == "ALERT_DEF_PRIORITY_P1"
    assert budget_alert["sloThreshold"]["errorBudget"] == {
        "rules": [
            {"condition": {"threshold": 20}, "override": {"priority": "ALERT_DEF_PRIORITY_P2"}},
            {"condition": {"threshold": 5}, "override": {"priority": "ALERT_DEF_PRIORITY_P1"}},
        ]
    }

    # Estate map shows SLOs
    print_estate(cfg)
    map_out = capsys.readouterr().out
    assert "slos: checkout-availability — 1/1 runbooks, 2 slo alert(s)" in map_out

    # Window-based SLO with default subsystem fallback, metricLabels, and calendar_month
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(VALID_WINDOW_SLO_SPEC)
    findings_w, _ = Linter(load_config(str(repo_dir))).lint()
    assert findings_w == []
    res_w = render_estate(load_config(str(repo_dir)))
    assert len(res_w.e2ms) == 1
    sli_name = res_w.e2ms[0].name
    assert sli_name.startswith("svc_checkout_checkout_errors_window_sli_")
    assert res_w.e2ms[0].create_params["logsQuery"]["subsystemnameFilters"] == ["checkout-api"]
    assert res_w.e2ms[0].create_params["metricLabels"] == [{"sourceField": "region", "targetLabel": "region"}]
    assert res_w.slos[0].properties["sloTimeFrame"] == "SLO_TIME_FRAME_CALENDAR_MONTH"
    assert res_w.slos[0].properties["windowBasedMetricSli"] == {
        "query": {"query": f"sum(sum_over_time({sli_name}_cx_docs_total[1m]))"},
        "window": "WINDOW_SLO_WINDOW_1_MINUTE",
        "comparisonOperator": "COMPARISON_OPERATOR_LESS_THAN_OR_EQUALS",
        "threshold": 2,
        "missingDataStrategy": "MISSING_DATA_STRATEGY_GOOD",
    }
    assert res_w.slo_alerts[0].properties["sloThreshold"]["burnRate"]["single"] == {
        "timeDuration": {"duration": "6", "unit": "DURATION_UNIT_HOURS"}
    }


def test_slo_lint_schema_bounds_duplicates_tokens_warnings_and_low_traffic(tmp_path: Path):
    bad_spec = textwrap.dedent(
        """
        version: 1
        app:
          slug: checkout
          subsystem: checkout-api
        env: production
        slack_channel: "#ops-alerts"
        slos:
          - name: bad-slo
            typo_key: true
            budgetingMethod: occurrences
            timeWindow: 45d
            objectives:
              target: 100
              extra_obj: 1
            indicator:
              good: "source logs | filter $d.route == 'missing_route_token'"
              total: "source logs | filter $d.route == 'checkout_pay'"
              window: 5m
            alerts:
              - kind: burn_rate
                mode: triple
                lookbackWindow: 30m
                rules:
                  - priority: P1
                    threshold: 0
                  - priority: P1
                    threshold: 5
                  - priority: P2
                    threshold: 1
                  - priority: P3
                    threshold: 2
                  - priority: P4
                    threshold: 3
                  - priority: P5
                    threshold: 4
              - kind: error_budget
                lookbackWindow: 1h
                rules:
                  - priority: P2
                    threshold: 120
          - name: bad-slo
            budgetingMethod: occurrences
            timeWindow: 7d
            objectives:
              target: 0
            indicator:
              good: "source logs | filter $d.route == 'checkout_pay'"
              total: "source logs | filter $d.route == 'checkout_pay'"
        """
    )
    repo_dir = _setup_slo_repo(tmp_path, bad_spec)
    findings, _ = Linter(load_config(str(repo_dir))).lint()
    msgs = [f.message for f in findings]
    codes = {f.code for f in findings}

    assert {"E-SCHEMA", "E-VALUE", "E-DUPLICATE", "E-TOKEN", "W-NO-RUNBOOK", "W-SLO-NO-ALERT"} <= codes
    assert any("unknown key(s): ['typo_key']" in m for m in msgs)
    assert any("unknown key(s) in objectives: ['extra_obj']" in m for m in msgs)
    assert any("unknown key(s) in indicator: ['window']" in m for m in msgs)
    assert any("timeWindow '45d'" in m for m in msgs)
    assert any("objectives.target (100)" in m for m in msgs)
    assert any("objectives.target (0)" in m for m in msgs)
    assert any("mode 'triple'" in m for m in msgs)
    assert any("lookbackWindow '30m'" in m for m in msgs)
    assert any("rules must be a list of 1 to 5 rules" in m for m in msgs)
    assert any("unknown key(s): ['lookbackWindow']" in m for m in msgs)
    assert any("error_budget threshold (120)" in m for m in msgs)
    assert any("duplicate SLO name" in m for m in msgs)
    assert any("missing_route_token" in m for m in msgs if "route" in m)

    # Duplicate priority within valid-length rules (<= 5) -> E-VALUE
    dup_prio_spec = VALID_REQUEST_SLO_SPEC.replace(
        "priority: P2\n            threshold: 6.0", "priority: P1\n            threshold: 6.0"
    )
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(dup_prio_spec)
    f_dup_prio, _ = Linter(load_config(str(repo_dir))).lint()
    assert any(f.code == "E-VALUE" and "duplicate priority 'P1'" in f.message for f in f_dup_prio)

    # Low-traffic warning for occurrences: P2 (6.0x over 1h) fires on 100 * 1 * 6.0 * (0.1/100) = 0.60 < 5
    low_traffic_spec = VALID_REQUEST_SLO_SPEC.replace(
        "expectedHourlyVolume: 10000", "expectedHourlyVolume: 100"
    )
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(low_traffic_spec)
    f_low, _ = Linter(load_config(str(repo_dir))).lint()
    assert [f for f in f_low if f.is_error] == []
    low_warnings = [f for f in f_low if f.code == "W-SLO-LOW-TRAFFIC"]
    assert len(low_warnings) == 1
    assert "~0.60 bad event(s)" in low_warnings[0].message

    # Low-traffic warning for timeslices uses slice count (12/hr for 5m), NOT expectedHourlyVolume (100,000)
    timeslice_low_spec = VALID_WINDOW_SLO_SPEC.replace("window: 1m", "window: 5m").replace(
        "target: 99.0", "target: 99.5"
    ).replace(
        "    runbook: Inspect CHARGE_FAILED spikes.",
        "    expectedHourlyVolume: 100000\n    runbook: Inspect CHARGE_FAILED spikes.",
    ).replace("lookbackWindow: 6h", "lookbackWindow: 1h").replace("threshold: 6", "threshold: 14.4")
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(timeslice_low_spec)
    f_ts_low, _ = Linter(load_config(str(repo_dir))).lint()
    assert [f for f in f_ts_low if f.is_error] == []
    ts_warns = [f for f in f_ts_low if f.code == "W-SLO-LOW-TRAFFIC"]
    assert len(ts_warns) == 1
    assert "bad 5m window(s)" in ts_warns[0].message
    assert "~0.86" in ts_warns[0].message

    # Invalid DataPrime in SLI surfaces as E-COMPILE during lint
    bad_dp_spec = VALID_REQUEST_SLO_SPEC.replace("$d.status_code < 500", "$d.message == 'ok'")
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(bad_dp_spec)
    f_compile, _ = Linter(load_config(str(repo_dir))).lint()
    assert any(f.code == "E-COMPILE" for f in f_compile)

    # SLO alert colliding with regular alert -> E-DUPLICATE
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        VALID_REQUEST_SLO_SPEC
        + textwrap.dedent(
            """
            alerts:
              - kind: custom
                name: "checkout-availability · fast-burn"
                priority: P2
                dataprime: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'"
                condition:
                  operator: more_than
                  threshold: 1
                  window_minutes: 5
                runbook: Collides with SLO alert.
            """
        )
    )
    f_dup_alert, _ = Linter(load_config(str(repo_dir))).lint()
    assert any(f.code == "E-DUPLICATE" and "fast-burn" in f.message for f in f_dup_alert)


def test_scalar_slos_and_metric_label_boundaries_and_app_filters_validation(tmp_path: Path, monkeypatch, capsys):
    # Finding #8: scalar `slos: 42` fails cleanly with E-SCHEMA without crashing lint CLI
    scalar_spec = textwrap.dedent(
        """
        version: 1
        app:
          slug: checkout
          subsystem: checkout-api
        env: production
        slack_channel: "#ops-alerts"
        slos: 42
        """
    )
    repo_dir = _setup_slo_repo(tmp_path, scalar_spec)
    monkeypatch.chdir(repo_dir)
    rc = cli_main(["lint"])
    assert rc == 1
    out = capsys.readouterr().out
    assert "E-SCHEMA" in out
    assert "slos must be a non-empty list" in out

    # Finding #11: metricLabels target characters and 255-char length limits rejected in lint & render
    bad_label_spec = VALID_WINDOW_SLO_SPEC.replace(
        "          target: region",
        f"          target: \"http status\"\n        - source: \"$d.{'a' * 256}\"\n          target: {'b' * 256}",
    )
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(bad_label_spec)
    f_lbl, _ = Linter(load_config(str(repo_dir))).lint()
    lbl_msgs = [f.message for f in f_lbl if f.code == "E-VALUE"]
    assert any("must match ^[A-Za-z0-9_/-]+$" in m for m in lbl_msgs)
    assert any("source length (256) exceeds max 255" in m for m in lbl_msgs)
    assert any("target length (256) exceeds max 255" in m for m in lbl_msgs)
    with pytest.raises(SpecRenderError):
        render_estate(load_config(str(repo_dir)))

    # Finding #7: string-valued e2m_application_filters rejected; list-valued interpolated properly
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(VALID_REQUEST_SLO_SPEC)
    bad_app_filter_toml = SLO_MONTU_TOML.replace(
        'labels = { deploy_env = "{env}", service = "{slug}" }',
        'labels = { deploy_env = "{env}", service = "{slug}" }\ne2m_application_filters = "prod"',
    )
    (repo_dir / "montu.toml").write_text(bad_app_filter_toml)
    with pytest.raises(SpecRenderError, match="e2m_application_filters must be a list"):
        render_estate(load_config(str(repo_dir)))

    good_app_filter_toml = SLO_MONTU_TOML.replace(
        'labels = { deploy_env = "{env}", service = "{slug}" }',
        'labels = { deploy_env = "{env}", service = "{slug}" }\ne2m_application_filters = ["prod-{slug}"]',
    )
    (repo_dir / "montu.toml").write_text(good_app_filter_toml)
    res_af = render_estate(load_config(str(repo_dir)))
    assert res_af.e2ms[0].create_params["logsQuery"]["applicationnameFilters"] == ["prod-checkout"]


def test_slo_configurable_promql_template_and_sli_definition_schema(tmp_path: Path):
    custom_toml = SLO_MONTU_TOML.replace(
        'promql_template = "sum(sum_over_time({metric}[1m]))"',
        textwrap.dedent(
            """
            promql_template = "sum(rate({metric}[1m]))"
            e2m_name_template = "cx_{slug}_{slo}_{stream}"
            sli_schema = "sli_definition"
            error_budget_threshold_scale = 0.01
            """
        ).strip(),
    )
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC, toml_override=custom_toml)
    res = render_estate(load_config(str(repo_dir)))
    good_name, total_name = [e.name for e in res.e2ms]
    assert good_name.startswith("cx_checkout_checkout_availability_good_")
    assert total_name.startswith("cx_checkout_checkout_availability_total_")
    assert len(good_name.rsplit("_", 1)[1]) == 8
    assert "sliDefinition" in res.slos[0].properties
    assert res.slos[0].properties["sliDefinition"]["requestBased"]["custom"]["goodEvents"]["query"] == (
        f"sum(rate({good_name}_cx_docs_total[1m]))"
    )
    assert res.slo_alerts[1].properties["sloThreshold"]["errorBudget"]["rules"][0]["condition"]["threshold"] == 0.2

    # Explicit {filter_hash} placement in e2m_name_template does not double-append the hash
    explicit_toml = custom_toml.replace(
        'e2m_name_template = "cx_{slug}_{slo}_{stream}"',
        'e2m_name_template = "cx_{slug}_{filter_hash}_{stream}"',
    )
    (repo_dir / "montu.toml").write_text(explicit_toml)
    res_exp = render_estate(load_config(str(repo_dir)))
    assert res_exp.e2ms[0].name.endswith("_good")
    assert len(res_exp.e2ms[0].name.split("_")) == 4

    # Escaped {{filter_hash}} AND >255-char template with trailing {filter_hash} still preserve filter versioning
    for tmpl in (
        "fixed_{stream}_{{filter_hash}}",
        f"{'x' * 260}_{{stream}}_{{filter_hash}}",
    ):
        (repo_dir / "montu.toml").write_text(
            custom_toml.replace('e2m_name_template = "cx_{slug}_{slo}_{stream}"', f'e2m_name_template = "{tmpl}"')
        )
        (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(VALID_REQUEST_SLO_SPEC)
        n1 = render_estate(load_config(str(repo_dir))).e2ms[0].name
        (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
            VALID_REQUEST_SLO_SPEC.replace("$d.status_code < 500", "$d.status_code < 400")
        )
        n2 = render_estate(load_config(str(repo_dir))).e2ms[0].name
        assert len(n1) <= 255 and len(n2) <= 255
        assert n1 != n2


def test_e2m_and_slo_clients_and_actionable_permission_errors():
    calls: list[tuple[str, str]] = []
    put_attempts = 0

    def transport(method: str, url: str, _headers: dict[str, str], body: bytes | None) -> tuple[int, bytes]:
        nonlocal put_attempts
        calls.append((method, url))
        if "/events2metrics/" in url:
            if method == "GET":
                return 200, json.dumps({"e2m": [{"id": "e1", "name": "rule1"}]}).encode()
            if method == "POST":
                return 503, b'{"message":"unavailable"}'
            if method == "PUT":
                put_attempts += 1
                if put_attempts == 1:
                    return 429, b'{"message":"rate limited"}'
                return 200, json.dumps({"e2m": json.loads((body or b"{}").decode())}).encode()
            if method == "DELETE":
                return 200, b'{"id":"e1"}'
        if "/slo/slos/v1" in url:
            if method == "GET":
                return 403, b'{"message":"permission denied"}'
        return 500, b""

    e2m_client = CoralogixE2MClient(
        api_key="k", domain="cx498.coralogix.com", transport=transport, sleep_fn=lambda _: None, api_key_env="CX_KEY"
    )
    assert [e.id for e in e2m_client.list_e2ms()] == ["e1"]
    with pytest.raises(CoralogixHttpError):
        e2m_client.create_e2m({"name": "no-retry"})
    assert sum(1 for m, u in calls if m == "POST" and "events2metrics" in u) == 1
    replaced = e2m_client.replace_e2m("e1", {"name": "rule1", "type": "E2M_TYPE_LOGS2METRICS"})
    assert replaced.id == "e1"
    assert put_attempts == 2
    e2m_client.delete_e2m("e1")

    slo_client = CoralogixSLOsClient(
        api_key="k", domain="cx498.coralogix.com", transport=transport, sleep_fn=lambda _: None, api_key_env="CX_KEY"
    )
    with pytest.raises(CoralogixPermissionError) as exc_info:
        slo_client.list_slos()
    assert "SLO:READCONFIG" in str(exc_info.value)
    assert "$CX_KEY" in str(exc_info.value)

    def deny_all(_method: str, _url: str, _headers: dict[str, str], _body: bytes | None) -> tuple[int, bytes]:
        return 403, b'{"message":"forbidden"}'

    with pytest.raises(CoralogixPermissionError, match=r"LOGS\.EVENTS2METRICS:UPDATECONFIG"):
        CoralogixE2MClient(api_key="k", domain="cx498.coralogix.com", transport=deny_all).create_e2m({"name": "x"})
    with pytest.raises(CoralogixPermissionError, match=r"alerts:UpdateConfig"):
        CoralogixAlertsClient(api_key="k", domain="cx498.coralogix.com", transport=deny_all).create_alert({"name": "x"})


def test_reconciler_two_phase_convergence_reset_guard_and_applied_summary(tmp_path: Path, capsys):
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    cfg = load_config(str(repo_dir))
    rendered = render_estate(cfg)

    alerts_be = FakeAlertsBackend()
    e2m_be = FakeE2MBackend()
    slo_be = FakeSLOBackend(no_data_on_create=True, alerts_backend=alerts_be)

    # --- Phase 1: First plan & apply (nothing live yet) ---
    plan1 = build_plan(
        rendered,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
    )
    assert [c.action for c in plan1.e2m_changes] == ["CREATE", "CREATE"]
    assert [c.action for c in plan1.slo_changes] == ["PENDING"]
    assert [c.action for c in plan1.changes] == ["PENDING", "PENDING"]
    assert "PENDING   [SVC][checkout] checkout-availability" in format_plan_text(plan1)
    assert "Dry-Run Plan" in format_plan_markdown(plan1, mode="plan")

    res1 = apply_plan(plan1, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(e2m_be.created) == 2
    assert len(slo_be.created) == 0
    assert len(alerts_be.created) == 0
    assert any(line.startswith("CREATED  [E2M]") for line in res1)
    assert any(line.startswith("PENDING  [SLO]") for line in res1)

    # --- Phase 2a: E2M exists live, metric still has NO data -> graceful defer + accurate summary ---
    plan2a = build_plan(
        rendered,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
    )
    assert [c.action for c in plan2a.e2m_changes] == ["UNCHANGED", "UNCHANGED"]
    assert [c.action for c in plan2a.slo_changes] == ["CREATE"]
    assert [c.action for c in plan2a.changes] == ["PENDING", "PENDING"]
    exec2a = execute_plan(plan2a, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(slo_be.created) == 0
    assert len(alerts_be.created) == 0
    assert any("metric not yet reporting data" in line for line in exec2a.lines)
    # Finding #9: Applied summary reports SLO as PENDING, not CREATE
    md2a = format_plan_markdown(exec2a.plan, mode="apply")
    assert "| `slo` | `PENDING` |" in md2a
    assert "| `slo` | `CREATE` |" not in md2a

    # Finding #6: Permanent validation 400 ("no metric query specified") FAILS apply instead of deferring
    slo_be.create_error = CoralogixHttpError(
        "POST",
        "https://api.cx498.coralogix.com/mgmt/openapi/5/slo/slos/v1",
        400,
        '{"message":"no metric query specified"}',
    )
    with pytest.raises(PartialApplyError, match="no metric query specified"):
        execute_plan(plan2a, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    slo_be.create_error = None

    # --- Phase 2b: Metrics now report data -> SLO created AND dependent SLO alerts created in same run ---
    slo_be.no_data_on_create = False
    exec2b = execute_plan(plan2a, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(slo_be.created) == 1
    assert len(alerts_be.created) == 2
    assert alerts_be.created[0]["sloThreshold"]["sloDefinition"]["sloId"] == "slo-1"
    assert alerts_be.created[1]["sloThreshold"]["sloDefinition"]["sloId"] == "slo-1"
    # Finding #9: Applied summary reports newly created alerts as CREATE, not PENDING
    md2b = format_plan_markdown(exec2b.plan, mode="apply")
    assert "| `alert` | `CREATE` |" in md2b
    assert "| `alert` | `PENDING` |" not in md2b

    # --- Phase 3: Steady state -> 0 actionable changes ---
    plan3 = build_plan(
        rendered,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
    )
    assert plan3.actionable == []

    # --- Non-reset metadata update (description change -> plain UPDATE, no --allow-slo-reset needed) ---
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        VALID_REQUEST_SLO_SPEC.replace(
            "Checkout API requests succeed without 5xx errors",
            "Checkout API succeeds with non-5xx responses",
        )
    )
    rendered_meta = render_estate(load_config(str(repo_dir)))
    plan_meta = build_plan(
        rendered_meta,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
    )
    assert [c.action for c in plan_meta.slo_changes] == ["UPDATE"]
    apply_plan(plan_meta, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(slo_be.replaced) == 1
    assert slo_be.slos[0].raw["revision"]["revision"] == 1

    # --- Target change -> RESET action, refused without allow_slo_reset=True ---
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        VALID_REQUEST_SLO_SPEC.replace("target: 99.9", "target: 99.95")
    )
    rendered_reset = render_estate(load_config(str(repo_dir)))
    plan_reset = build_plan(
        rendered_reset,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
    )
    assert [c.action for c in plan_reset.slo_changes] == ["RESET"]
    assert "target" in plan_reset.slo_changes[0].categories
    emit_plan_warnings(plan_reset)
    assert "--allow-slo-reset" in capsys.readouterr().out
    with pytest.raises(PartialApplyError, match="--allow-slo-reset"):
        apply_plan(plan_reset, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    res_reset = apply_plan(
        plan_reset, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be, allow_slo_reset=True
    )
    assert any(line.startswith("RESET    [SLO]") for line in res_reset)
    assert slo_be.slos[0].raw["revision"]["revision"] == 2


def test_sli_filter_edit_requires_allow_slo_reset_and_bumps_slo_revision(tmp_path: Path):
    """Finding #2: editing good-event filter requires --allow-slo-reset, performs 0 writes unapproved, and bumps SLO revision."""
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    rendered = render_estate(load_config(str(repo_dir)))
    alerts_be = FakeAlertsBackend()
    e2m_be = FakeE2MBackend()
    slo_be = FakeSLOBackend(alerts_backend=alerts_be)

    # Converge initial SLO
    p1 = build_plan(rendered, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=slo_be.list_slos())
    apply_plan(p1, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    p2 = build_plan(rendered, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=slo_be.list_slos())
    apply_plan(p2, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert slo_be.slos[0].raw["revision"]["revision"] == 1
    initial_e2m_creates = len(e2m_be.created)
    initial_slo_replaces = len(slo_be.replaced)

    # Change ONLY the good-event status_code cutoff from 500 to 400
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        VALID_REQUEST_SLO_SPEC.replace("$d.status_code < 500", "$d.status_code < 400")
    )
    rendered_v2 = render_estate(load_config(str(repo_dir)))
    plan_v2 = build_plan(
        rendered_v2, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=slo_be.list_slos()
    )
    assert [c.action for c in plan_v2.slo_changes] == ["RESET"]
    assert "sli" in plan_v2.slo_changes[0].categories

    # Unapproved: refused with ZERO writes (neither new E2M nor SLO touched)
    with pytest.raises(PartialApplyError, match="--allow-slo-reset"):
        apply_plan(plan_v2, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(e2m_be.created) == initial_e2m_creates
    assert len(slo_be.replaced) == initial_slo_replaces

    # Approved run 1: creates new versioned E2M rule and defers SLO switch until data flows
    exec_r1 = execute_plan(plan_v2, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be, allow_slo_reset=True)
    assert len(e2m_be.created) == initial_e2m_creates + 1
    assert len(slo_be.replaced) == initial_slo_replaces
    assert any("new Events2Metrics rule(s) created" in line for line in exec_r1.lines)

    # Approved run 2 (new E2M now exists): switches SLO to new metric query -> bumps SLO revision!
    plan_v2_r2 = build_plan(
        rendered_v2, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=slo_be.list_slos()
    )
    assert [c.action for c in plan_v2_r2.slo_changes] == ["RESET"]
    apply_plan(plan_v2_r2, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be, allow_slo_reset=True)
    assert len(slo_be.replaced) == initial_slo_replaces + 1
    assert slo_be.slos[0].raw["revision"]["revision"] == 2

    # Custom e2m_name_template (without explicit {filter_hash}) ALSO versions metric name,
    # refuses unapproved apply with 0 writes, and advances SLO revision on approved apply!
    custom_tmpl_toml = SLO_MONTU_TOML.replace(
        'promql_template = "sum(sum_over_time({metric}[1m]))"',
        'promql_template = "sum(sum_over_time({metric}[1m]))"\ne2m_name_template = "fixed_{slug}_{slo}_{stream}"',
    )
    (repo_dir / "montu.toml").write_text(custom_tmpl_toml)
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(VALID_REQUEST_SLO_SPEC)
    r_fixed = render_estate(load_config(str(repo_dir)))
    a_be2, e_be2, s_be2 = FakeAlertsBackend(), FakeE2MBackend(), FakeSLOBackend()
    apply_plan(build_plan(r_fixed, [], live_e2ms=[], live_slos=[]), a_be2, e2m_backend=e_be2, slo_backend=s_be2)
    apply_plan(
        build_plan(r_fixed, a_be2.list_alerts(), live_e2ms=e_be2.list_e2ms(), live_slos=s_be2.list_slos()),
        a_be2,
        e2m_backend=e_be2,
        slo_backend=s_be2,
    )
    assert s_be2.slos[0].raw["revision"]["revision"] == 1
    e2m_count_before = len(e_be2.created)

    # Edit BOTH the SLI filter AND its burn-rate alert threshold in one change!
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        VALID_REQUEST_SLO_SPEC.replace("$d.status_code < 500", "$d.status_code < 400").replace(
            "threshold: 14.4", "threshold: 10.0"
        )
    )
    r_fixed_v2 = render_estate(load_config(str(repo_dir)))
    p_fixed = build_plan(r_fixed_v2, a_be2.list_alerts(), live_e2ms=e_be2.list_e2ms(), live_slos=s_be2.list_slos())
    assert [c.action for c in p_fixed.slo_changes] == ["RESET"]
    with pytest.raises(PartialApplyError, match="--allow-slo-reset"):
        apply_plan(p_fixed, a_be2, e2m_backend=e_be2, slo_backend=s_be2)
    assert len(e_be2.created) == e2m_count_before
    assert s_be2.replaced == [] and a_be2.replaced == []

    # Approved run 1: creates new E2M, defers SLO reset, AND defers dependent alert UPDATE!
    exec_f1 = execute_plan(p_fixed, a_be2, e2m_backend=e_be2, slo_backend=s_be2, allow_slo_reset=True)
    assert len(e_be2.created) == e2m_count_before + 1
    assert s_be2.replaced == []
    assert a_be2.replaced == []  # alert did NOT go live against old SLO revision!
    assert "| `alert` | `PENDING` |" in format_plan_markdown(exec_f1.plan, mode="apply")

    # Approved run 2: switches SLO to new metric (advancing revision to 2!) and updates dependent alert!
    p_fixed_r2 = build_plan(
        r_fixed_v2, a_be2.list_alerts(), live_e2ms=e_be2.list_e2ms(), live_slos=s_be2.list_slos()
    )
    apply_plan(p_fixed_r2, a_be2, e2m_backend=e_be2, slo_backend=s_be2, allow_slo_reset=True)
    assert s_be2.slos[0].raw["revision"]["revision"] == 2
    assert len(a_be2.replaced) == 1
    assert a_be2.replaced[0][1]["sloThreshold"]["burnRate"]["rules"][0]["condition"]["threshold"] == 10.0


def test_orphan_slo_prune_cascade_guard_protects_attached_alerts_and_e2ms(tmp_path: Path):
    """Finding #1: --prune-orphans refuses to delete an SLO while ANY alert (disabled managed or enabled unmanaged) is attached."""
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    rendered = render_estate(load_config(str(repo_dir)))
    alerts_be = FakeAlertsBackend()
    e2m_be = FakeE2MBackend()
    slo_be = FakeSLOBackend(alerts_backend=alerts_be)

    # Converge SLO + 2 managed alerts
    apply_plan(build_plan(rendered, [], live_e2ms=[], live_slos=[]), alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    apply_plan(
        build_plan(rendered, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=slo_be.list_slos()),
        alerts_be,
        e2m_backend=e2m_be,
        slo_backend=slo_be,
    )
    # Add an enabled UNMANAGED alert attached to slo-1
    unmanaged_slo_alert = CoralogixAlertDef(
        id="alert-unmanaged",
        properties={
            "name": "Manual SRE SLO Alert",
            "enabled": True,
            "entityLabels": {},
            "type": "ALERT_DEF_TYPE_SLO_THRESHOLD",
            "sloThreshold": {"sloDefinition": {"sloId": "slo-1"}},
        },
    )
    alerts_be.alerts.append(unmanaged_slo_alert)

    # Remove SLO from monitoring.yaml
    (repo_dir / "services" / "checkout" / "monitoring.yaml").write_text(
        "version: 1\napp:\n  slug: checkout\n  subsystem: checkout-api\nenv: production\nslack_channel: '#ops-alerts'\nalerts:\n  - kind: custom\n    name: keep\n    priority: P3\n    dataprime: \"source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'\"\n    condition:\n      operator: more_than\n      threshold: 1\n      window_minutes: 5\n    runbook: Keep.\n"
    )
    rendered_orphan = render_estate(load_config(str(repo_dir)))

    # Even with prune_orphans=True, SLO stays ORPHAN (reports attached alert IDs) and E2Ms stay ORPHAN!
    plan_prune = build_plan(
        rendered_orphan,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
        prune_orphans=True,
    )
    assert [c.action for c in plan_prune.slo_changes] == ["ORPHAN"]
    assert "alert-unmanaged" in plan_prune.slo_changes[0].detail
    assert "alert-1" in plan_prune.slo_changes[0].detail
    assert [c.action for c in plan_prune.e2m_changes] == ["ORPHAN", "ORPHAN"]
    assert plan_prune.counts()["DISABLE"] == 2

    apply_plan(
        plan_prune,
        alerts_be,
        e2m_backend=e2m_be,
        slo_backend=slo_be,
        allow_orphan_delete=True,
    )
    assert slo_be.deleted == []
    assert e2m_be.deleted == []
    # Unmanaged alert is STILL intact and enabled; managed alerts were disabled
    by_id = {a.id: a for a in alerts_be.alerts}
    assert "alert-unmanaged" in by_id and by_id["alert-unmanaged"].properties["enabled"] is True
    assert by_id["alert-1"].properties["enabled"] is False
    assert by_id["alert-2"].properties["enabled"] is False

    # Even after managed alerts are disabled, SLO STILL cannot be deleted while attached alerts exist
    plan_prune2 = build_plan(
        rendered_orphan,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
        prune_orphans=True,
    )
    assert [c.action for c in plan_prune2.slo_changes] == ["ORPHAN"]
    assert [c.action for c in plan_prune2.e2m_changes] == ["ORPHAN", "ORPHAN"]

    # Once ALL alerts attached to slo-1 are removed, --prune-orphans deletes SLO then E2Ms cleanly
    alerts_be.alerts = [a for a in alerts_be.alerts if a.id not in ("alert-1", "alert-2", "alert-unmanaged")]
    plan_prune3 = build_plan(
        rendered_orphan,
        alerts_be.list_alerts(),
        live_e2ms=e2m_be.list_e2ms(),
        live_slos=slo_be.list_slos(),
        prune_orphans=True,
    )
    assert [c.action for c in plan_prune3.slo_changes] == ["DELETE"]
    assert [c.action for c in plan_prune3.e2m_changes] == ["DELETE", "DELETE"]
    apply_plan(
        plan_prune3,
        alerts_be,
        e2m_backend=e2m_be,
        slo_backend=slo_be,
        allow_orphan_delete=True,
    )
    assert slo_be.deleted == ["slo-1"]
    assert len(e2m_be.deleted) == 2


def test_e2m_prune_guard_handles_regex_selectors_and_newly_introduced_references(tmp_path: Path):
    """Finding #3: E2M prune guard checks __name__=~ regex matchers and newly introduced desired SLO queries."""
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    cfg = load_config(str(repo_dir))
    rendered = render_estate(cfg)

    orphan_e2m = CoralogixE2M(
        id="e2m-old",
        name="checkout_legacy",
        raw={
            "id": "e2m-old",
            "name": "checkout_legacy",
            "description": "[managed_by=monitoring-yaml] old SLO",
        },
    )
    # 1) Unmanaged SLO selecting via {__name__=~"checkout_.*"} protects orphan_e2m from deletion
    regex_slo = CoralogixSLO(
        id="slo-regex",
        name="Regex Manual SLO",
        raw={
            "id": "slo-regex",
            "name": "Regex Manual SLO",
            "labels": {},
            "requestBasedMetricSli": {
                "goodEvents": {"query": 'sum(sum_over_time({__name__=~"checkout_.*"}[1m]))'},
                "totalEvents": {"query": "sum(sum_over_time(other_cx_docs_total[1m]))"},
            },
        },
    )
    plan_regex = build_plan(
        rendered,
        [],
        live_e2ms=[orphan_e2m],
        live_slos=[regex_slo],
        prune_orphans=True,
    )
    orphan_entry = next(c for c in plan_regex.e2m_changes if c.name == "checkout_legacy")
    assert orphan_entry.action == "ORPHAN"
    assert "Regex Manual SLO" in orphan_entry.detail

    # 2) RE2 POSIX character class `{__name__=~"fixed_[[:alpha:]]+_cx_docs_total"}` on a retained
    #    orphaned managed SLO with an attached alert keeps BOTH the SLO and its E2M as ORPHAN!
    fixed_e2m = CoralogixE2M(
        id="e2m-fixed",
        name="fixed_good",
        raw={"id": "e2m-fixed", "name": "fixed_good", "description": "[managed_by=monitoring-yaml] old"},
    )
    re2_orphan_slo = CoralogixSLO(
        id="slo-re2",
        name="Old Managed RE2 SLO",
        raw={
            "id": "slo-re2",
            "name": "Old Managed RE2 SLO",
            "labels": {"managed_by": "monitoring-yaml"},
            "requestBasedMetricSli": {
                "goodEvents": {"query": 'sum(sum_over_time({__name__=~"fixed_[[:alpha:]]+_cx_docs_total"}[1m]))'},
                "totalEvents": {"query": "sum(sum_over_time(other_cx_docs_total[1m]))"},
            },
        },
    )
    attached_alert = CoralogixAlertDef(
        id="alert-attached-re2",
        properties={
            "name": "Manual Alert on RE2 SLO",
            "enabled": True,
            "entityLabels": {},
            "sloThreshold": {"sloDefinition": {"sloId": "slo-re2"}},
        },
    )
    plan_re2 = build_plan(
        rendered,
        [attached_alert],
        live_e2ms=[fixed_e2m],
        live_slos=[re2_orphan_slo],
        prune_orphans=True,
    )
    assert next(c for c in plan_re2.slo_changes if c.name == "Old Managed RE2 SLO").action == "ORPHAN"
    assert next(c for c in plan_re2.e2m_changes if c.name == "fixed_good").action == "ORPHAN"

    # 3) Bare label-only selectors (`{region="us"}`, `up or {region="us"}`, `{custom__name__="api"}`)
    #    all retain candidate E2Ms as ORPHAN (including on a retained orphaned SLO with attached alert)
    for idx, q in enumerate(
        (
            'sum(sum_over_time({region="us"}[1m]))',
            'sum(sum_over_time(up[1m])) or sum(sum_over_time(up or {region="us"}[1m]))',
            'sum(sum_over_time({custom__name__="api"}[1m]))',
        )
    ):
        slo_id = f"slo-lbl-{idx}"
        lbl_slo = CoralogixSLO(
            id=slo_id,
            name=f"Label-Only SLO {idx}",
            raw={
                "id": slo_id,
                "name": f"Label-Only SLO {idx}",
                "labels": {"managed_by": "monitoring-yaml"},
                "requestBasedMetricSli": {
                    "goodEvents": {"query": q},
                    "totalEvents": {"query": "sum(sum_over_time(other_cx_docs_total[1m]))"},
                },
            },
        )
        lbl_alert = CoralogixAlertDef(
            id=f"alert-lbl-{idx}",
            properties={
                "name": f"Attached {idx}",
                "enabled": True,
                "entityLabels": {},
                "sloThreshold": {"sloDefinition": {"sloId": slo_id}},
            },
        )
        plan_lbl = build_plan(
            rendered,
            [lbl_alert],
            live_e2ms=[orphan_e2m],
            live_slos=[lbl_slo],
            prune_orphans=True,
        )
        assert next(c for c in plan_lbl.slo_changes if c.name == f"Label-Only SLO {idx}").action == "ORPHAN"
        assert next(c for c in plan_lbl.e2m_changes if c.name == "checkout_legacy").action == "ORPHAN"

    # 4) Newly introduced reference in a desired SLO (via custom promql_template) protects orphan_e2m
    ref_toml = SLO_MONTU_TOML.replace(
        'promql_template = "sum(sum_over_time({metric}[1m]))"',
        'promql_template = "sum(sum_over_time({metric}[1m])) + sum(sum_over_time(checkout_legacy_cx_docs_total[1m]))"',
    )
    (repo_dir / "montu.toml").write_text(ref_toml)
    rendered_ref = render_estate(load_config(str(repo_dir)))
    plan_ref = build_plan(
        rendered_ref,
        [],
        live_e2ms=[orphan_e2m],
        live_slos=[],
        prune_orphans=True,
    )
    orphan_entry2 = next(c for c in plan_ref.e2m_changes if c.name == "checkout_legacy")
    assert orphan_entry2.action == "ORPHAN"
    assert "[SVC][checkout] checkout-availability" in orphan_entry2.detail


def test_partial_apply_failure_does_not_count_pending_items_as_succeeded_mutations(tmp_path: Path):
    """Additional Finding (Medium): PENDING lines must not be counted in PartialApplyError.applied."""
    spec_with_regular_alert = (
        VALID_REQUEST_SLO_SPEC
        + textwrap.dedent(
            """
            alerts:
              - kind: custom
                name: failing-regular
                priority: P2
                dataprime: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'"
                condition:
                  operator: more_than
                  threshold: 1
                  window_minutes: 5
                runbook: Regular alert.
            """
        )
    )
    repo_dir = _setup_slo_repo(tmp_path, spec_with_regular_alert)
    rendered = render_estate(load_config(str(repo_dir)))

    # E2Ms already exist (UNCHANGED); SLO create defers on no-data (PENDING); SLO alerts PENDING;
    # then creating the regular alert fails -> 0 actual mutations succeeded!
    e2m_be = FakeE2MBackend()
    for e in rendered.e2ms:
        e2m_be.create_e2m(e.create_params)
    slo_be = FakeSLOBackend(no_data_on_create=True)

    class FailingAlertsBackend(FakeAlertsBackend):
        def create_alert(self, properties: dict[str, Any]) -> CoralogixAlertDef:
            raise RuntimeError("simulated alert 500")

    plan = build_plan(rendered, [], live_e2ms=e2m_be.list_e2ms(), live_slos=[])
    with pytest.raises(PartialApplyError) as exc_info:
        execute_plan(plan, FailingAlertsBackend(), e2m_backend=e2m_be, slo_backend=slo_be)
    assert exc_info.value.applied == []
    md = format_partial_apply_markdown(exc_info.value, len(plan.actionable))
    assert "**Succeeded before failure**: `0`" in md
    assert "Succeeded mutations" not in md


def test_duplicate_orphaned_live_names_conflict_and_block_apply_across_all_three_types(tmp_path: Path):
    """Finding #4: duplicate live names for orphaned E2Ms, SLOs, and alerts produce CONFLICT and 0 writes."""
    repo_dir = _setup_slo_repo(
        tmp_path,
        "version: 1\napp:\n  slug: checkout\n  subsystem: checkout-api\nenv: production\nslack_channel: '#ops-alerts'\nalerts:\n  - kind: custom\n    name: keep\n    priority: P3\n    dataprime: \"source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'\"\n    condition:\n      operator: more_than\n      threshold: 1\n      window_minutes: 5\n    runbook: Keep.\n",
    )
    rendered = render_estate(load_config(str(repo_dir)))

    dup_e2ms = [
        CoralogixE2M(id="e1", name="dup_e2m", raw={"id": "e1", "name": "dup_e2m", "description": "[managed_by=monitoring-yaml] a"}),
        CoralogixE2M(id="e2", name="dup_e2m", raw={"id": "e2", "name": "dup_e2m", "description": "[managed_by=monitoring-yaml] b"}),
    ]
    dup_slos = [
        CoralogixSLO(id="s1", name="dup_slo", raw={"id": "s1", "name": "dup_slo", "labels": {"managed_by": "monitoring-yaml"}}),
        CoralogixSLO(id="s2", name="dup_slo", raw={"id": "s2", "name": "dup_slo", "labels": {"managed_by": "monitoring-yaml"}}),
    ]
    dup_alerts = [
        CoralogixAlertDef(id="a1", properties={"name": "dup_alert", "enabled": True, "entityLabels": {"managed_by": "monitoring-yaml"}}),
        CoralogixAlertDef(id="a2", properties={"name": "dup_alert", "enabled": True, "entityLabels": {"managed_by": "monitoring-yaml"}}),
    ]

    plan = build_plan(rendered, dup_alerts, live_e2ms=dup_e2ms, live_slos=dup_slos, prune_orphans=True)
    assert any(c.resource_type == "e2m" and c.action == "CONFLICT" and c.name == "dup_e2m" for c in plan.conflicts)
    assert any(c.resource_type == "slo" and c.action == "CONFLICT" and c.name == "dup_slo" for c in plan.conflicts)
    assert any(c.resource_type == "alert" and c.action == "CONFLICT" and c.name == "dup_alert" for c in plan.conflicts)

    a_be, e_be, s_be = FakeAlertsBackend(dup_alerts), FakeE2MBackend(dup_e2ms), FakeSLOBackend(dup_slos)
    with pytest.raises(PartialApplyError, match="conflicts"):
        apply_plan(plan, a_be, e2m_backend=e_be, slo_backend=s_be, allow_orphan_delete=True)
    assert a_be.created == [] and a_be.replaced == []
    assert e_be.deleted == [] and s_be.deleted == []


def test_relinking_existing_managed_alert_to_new_slo_preserves_ui_settings(tmp_path: Path):
    """Finding #5: relinking an existing managed alert when creating its SLO preserves caseSettings and email recipients."""
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    rendered = render_estate(load_config(str(repo_dir)))

    email_wh = {
        "minutes": 60,
        "notifyOn": "NOTIFY_ON_TRIGGERED_ONLY_UNSPECIFIED",
        "integration": {"recipients": {"emails": ["oncall@example.com"]}},
    }
    case_settings = {"autoResolve": False, "destinations": ["pager"]}
    existing_alert = CoralogixAlertDef(
        id="alert-existing",
        properties={
            **copy.deepcopy(rendered.slo_alerts[0].properties),
            "caseSettings": case_settings,
            "notificationGroup": {
                "groupByKeys": [],
                "destinations": [],
                "webhooks": [
                    *copy.deepcopy(rendered.slo_alerts[0].properties["notificationGroup"]["webhooks"]),
                    email_wh,
                ],
            },
        },
    )
    e2m_be = FakeE2MBackend()
    for e in rendered.e2ms:
        e2m_be.create_e2m(e.create_params)
    alerts_be = FakeAlertsBackend([existing_alert])
    slo_be = FakeSLOBackend(alerts_backend=alerts_be)

    plan = build_plan(rendered, alerts_be.list_alerts(), live_e2ms=e2m_be.list_e2ms(), live_slos=[])
    assert plan.slo_changes[0].action == "CREATE"
    assert plan.changes[0].action == "PENDING" and plan.changes[0].alert_id == "alert-existing"

    exec_res = execute_plan(plan, alerts_be, e2m_backend=e2m_be, slo_backend=slo_be)
    assert len(alerts_be.replaced) == 1
    rep_id, rep_props = alerts_be.replaced[0]
    assert rep_id == "alert-existing"
    assert rep_props["sloThreshold"]["sloDefinition"]["sloId"] == "slo-1"
    assert rep_props["caseSettings"] == case_settings
    assert email_wh in rep_props["notificationGroup"]["webhooks"]
    assert "| `alert` | `UPDATE` |" in format_plan_markdown(exec_res.plan, mode="apply")


def test_reconciler_conflicts_on_unmanaged_slo_and_e2m(tmp_path: Path):
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    rendered = render_estate(load_config(str(repo_dir)))

    unmanaged_e2m = CoralogixE2M(
        id="e2m-manual",
        name=rendered.e2ms[0].name,
        raw={"id": "e2m-manual", "name": rendered.e2ms[0].name, "description": "hand-made"},
    )
    unmanaged_slo = CoralogixSLO(
        id="slo-manual",
        name="[SVC][checkout] checkout-availability",
        raw={"id": "slo-manual", "name": "[SVC][checkout] checkout-availability", "labels": {}},
    )
    plan = build_plan(rendered, [], live_e2ms=[unmanaged_e2m], live_slos=[unmanaged_slo])
    assert len(plan.conflicts) == 2
    assert any(c.resource_type == "e2m" and c.action == "CONFLICT" for c in plan.conflicts)
    assert any(c.resource_type == "slo" and c.action == "CONFLICT" for c in plan.conflicts)
    with pytest.raises(PartialApplyError, match="conflicts"):
        apply_plan(plan, FakeAlertsBackend(), e2m_backend=FakeE2MBackend(), slo_backend=FakeSLOBackend())


def test_run_render_json_and_plan_permission_error_exit_code(tmp_path: Path, monkeypatch, capsys):
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    cfg = load_config(str(repo_dir))

    assert run_render(cfg) == 0
    out = json.loads(capsys.readouterr().out)
    assert set(out) == {"events2metrics", "slos", "alerts"}
    assert len(out["events2metrics"]) == 2
    assert len(out["slos"]) == 1
    assert len(out["alerts"]) == 2

    monkeypatch.setenv("CORALOGIX_ALERTS_API_KEY", "fake-key")
    import montu.providers.coralogix.client as cx_client

    def deny_slo(_method: str, url: str, _headers: dict[str, str], _body: bytes | None) -> tuple[int, bytes]:
        if "/alerts/" in url:
            return 200, b'{"alertDefs": [], "pagination": {"nextPageToken": ""}}'
        if "/events2metrics/" in url:
            return 200, b'{"e2m": []}'
        return 403, b'{"message":"missing SLO permission"}'

    monkeypatch.setattr(cx_client, "_urllib_transport", deny_slo)
    assert run_plan(cfg) == 2
    err = capsys.readouterr().err
    assert "SLO:READCONFIG" in err
    assert "CORALOGIX_ALERTS_API_KEY" in err


def test_alert_only_repo_skips_slo_apis_and_orphan_e2m_guard(tmp_path: Path, monkeypatch):
    alert_only_toml = SLO_MONTU_TOML.replace(
        textwrap.dedent(
            """
            [providers.coralogix.slo]
            e2m_permutations_limit = 100
            promql_template = "sum(sum_over_time({metric}[1m]))"
            """
        ).strip(),
        "",
    )
    alert_only_spec = textwrap.dedent(
        """
        version: 1
        app:
          slug: checkout
          subsystem: checkout-api
        env: production
        slack_channel: "#ops-alerts"
        alerts:
          - kind: custom
            name: ping
            priority: P3
            dataprime: "source logs | filter $l.subsystemname == 'checkout-api' && $d.route == 'checkout_pay'"
            condition:
              operator: more_than
              threshold: 1
              window_minutes: 5
            runbook: Check.
        """
    )
    repo_dir = _setup_slo_repo(tmp_path, alert_only_spec, toml_override=alert_only_toml)
    monkeypatch.setenv("CORALOGIX_ALERTS_API_KEY", "fake-key")
    import montu.providers.coralogix.client as cx_client

    seen_urls: list[str] = []

    def alerts_only_transport(_method: str, url: str, _headers: dict[str, str], _body: bytes | None) -> tuple[int, bytes]:
        seen_urls.append(url)
        if "/alerts/" in url:
            return 200, b'{"alertDefs": [], "pagination": {"nextPageToken": ""}}'
        return 403, b'{"message":"alerts-only key"}'

    monkeypatch.setattr(cx_client, "_urllib_transport", alerts_only_transport)
    assert run_plan(load_config(str(repo_dir))) == 0
    assert all("/alerts/" in u for u in seen_urls)


def test_canonicalize_slo_handles_sli_definition_server_mirroring(tmp_path: Path):
    repo_dir = _setup_slo_repo(tmp_path, VALID_REQUEST_SLO_SPEC)
    rendered = render_estate(load_config(str(repo_dir)))
    live_e2ms = [
        CoralogixE2M(
            id=f"e-{idx}",
            name=e.name,
            raw={
                **{k: v for k, v in e.create_params.items() if k != "permutationsLimit"},
                "id": f"e-{idx}",
                "permutations": {"limit": e.create_params["permutationsLimit"], "hasExceededLimit": False},
                "createTime": "2026-01-01T00:00:00Z",
            },
        )
        for idx, e in enumerate(rendered.e2ms)
    ]
    slo_desired = rendered.slos[0]
    live_slo = CoralogixSLO(
        id="slo-1",
        name=slo_desired.name,
        raw={
            "id": "slo-1",
            "name": slo_desired.name,
            "description": slo_desired.properties["description"],
            "targetThresholdPercentage": slo_desired.properties["targetThresholdPercentage"],
            "sloTimeFrame": slo_desired.properties["sloTimeFrame"],
            "labels": slo_desired.properties["labels"],
            "sliDefinition": {
                "requestBased": {
                    "custom": slo_desired.properties["requestBasedMetricSli"]
                }
            },
            "createTime": "2026-01-01T00:00:00Z",
            "revision": {"revision": 1},
            "sloType": "SLO_TYPE_REQUEST",
        },
    )
    plan = build_plan(rendered, [], live_e2ms=live_e2ms, live_slos=[live_slo])
    assert [c.action for c in plan.slo_changes] == ["UNCHANGED"]
