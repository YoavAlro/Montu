"""Exact-name planner and applier for Coralogix AlertDefs v3, Events2Metrics v2, and SLOs v1."""

from __future__ import annotations

import copy
import difflib
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Literal, Protocol

from montu.config import Config
from montu.providers.coralogix.client import (
    CoralogixAlertDef,
    CoralogixAlertsClient,
    CoralogixE2M,
    CoralogixE2MClient,
    CoralogixHttpError,
    CoralogixPermissionError,
    CoralogixSLO,
    CoralogixSLOsClient,
    is_no_metric_data_error,
)
from montu.providers.coralogix.renderer import (
    ProviderSettings,
    RenderedAlert,
    RenderedE2M,
    RenderedSLO,
    RenderedSLOAlert,
    RenderResult,
    SkippedAlert,
    SpecRenderError,
    render_estate,
)

PlanAction = Literal[
    "CREATE",
    "UPDATE",
    "RESET",
    "DISABLE",
    "DELETE",
    "PENDING",
    "ORPHAN",
    "UNCHANGED",
    "CONFLICT",
]
ResourceType = Literal["alert", "e2m", "slo"]

DRIFT_EXIT_CODE = 3
_TYPE_BLOCKS = (
    "logsThreshold",
    "logsAnomaly",
    "logsRatioThreshold",
    "logsTimeRelativeThreshold",
    "metricThreshold",
    "sloThreshold",
)
_ACTIONABLE_ACTIONS = frozenset({"CREATE", "UPDATE", "RESET", "DISABLE", "DELETE"})

_PROMQL_NAME_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9_])__name__(?![A-Za-z0-9_])")
_PROMQL_NAME_MATCHER_RE = re.compile(
    r"""(?<![A-Za-z0-9_])__name__\s*(=~|!~|=|!=)\s*(?:"((?:\\.|[^"\\])*)"|'((?:\\.|[^'\\])*)'|`([^`]*)`)"""
)
_PROMQL_SELECTOR_BLOCK_RE = re.compile(r"""\{((?:"(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|`[^`]*`|[^}])*)\}""")
_PROMQL_RE2_ONLY_RE = re.compile(r"""\[\[:|\\[pP]\{|\(\?-""")
_PROMQL_PRECEDING_IDENT_RE = re.compile(r"([A-Za-z0-9_:]+)\s*$")
_PROMQL_KEYWORDS = frozenset(
    {
        "and",
        "or",
        "unless",
        "by",
        "without",
        "on",
        "ignoring",
        "group_left",
        "group_right",
        "bool",
        "offset",
        "atan2",
        "start",
        "end",
        "inf",
        "nan",
    }
)


class AlertsBackend(Protocol):
    def list_alerts(self) -> list[CoralogixAlertDef]: ...
    def create_alert(self, properties: dict[str, Any]) -> CoralogixAlertDef: ...
    def replace_alert(self, alert_id: str, properties: dict[str, Any]) -> CoralogixAlertDef: ...


class E2MBackend(Protocol):
    def list_e2ms(self) -> list[CoralogixE2M]: ...
    def create_e2m(self, params: dict[str, Any]) -> CoralogixE2M: ...
    def replace_e2m(self, e2m_id: str, e2m: dict[str, Any]) -> CoralogixE2M: ...
    def delete_e2m(self, e2m_id: str) -> None: ...


class SLOBackend(Protocol):
    def list_slos(self) -> list[CoralogixSLO]: ...
    def create_slo(self, slo: dict[str, Any]) -> CoralogixSLO: ...
    def replace_slo(self, slo_id: str, slo: dict[str, Any]) -> CoralogixSLO: ...
    def delete_slo(self, slo_id: str) -> None: ...


class PartialApplyError(RuntimeError):
    """Raised when `apply_plan` fails partway, carrying already-applied status lines."""

    def __init__(self, message: str, *, applied: list[str], failed_name: str):
        super().__init__(message)
        self.applied = applied
        self.failed_name = failed_name


@dataclass
class PlannedChange:
    action: PlanAction
    name: str
    spec_path: str = ""
    alert_id: str = ""
    payload: dict[str, Any] = field(default_factory=dict)
    diff_lines: list[str] = field(default_factory=list)
    categories: tuple[str, ...] = ()
    detail: str = ""
    resource_type: ResourceType = "alert"
    slo_name: str = ""
    pending_e2m_names: tuple[str, ...] = ()


@dataclass
class Plan:
    changes: list[PlannedChange]
    skipped: list[SkippedAlert] = field(default_factory=list)
    unmanaged_count: int = 0
    already_disabled_count: int = 0
    e2m_changes: list[PlannedChange] = field(default_factory=list)
    slo_changes: list[PlannedChange] = field(default_factory=list)
    unmanaged_e2m_count: int = 0
    unmanaged_slo_count: int = 0

    @property
    def has_slo_resources(self) -> bool:
        return bool(
            self.e2m_changes
            or self.slo_changes
            or self.unmanaged_e2m_count
            or self.unmanaged_slo_count
            or any(c.slo_name for c in self.changes)
        )

    @property
    def all_changes(self) -> list[PlannedChange]:
        return [*self.e2m_changes, *self.slo_changes, *self.changes]

    @property
    def conflicts(self) -> list[PlannedChange]:
        return [change for change in self.all_changes if change.action == "CONFLICT"]

    @property
    def resets(self) -> list[PlannedChange]:
        return [change for change in (*self.slo_changes, *self.e2m_changes) if change.action == "RESET"]

    @property
    def deletes(self) -> list[PlannedChange]:
        return [change for change in (*self.slo_changes, *self.e2m_changes) if change.action == "DELETE"]

    @property
    def actionable(self) -> list[PlannedChange]:
        return [change for change in self.all_changes if change.action in _ACTIONABLE_ACTIONS]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {"CREATE": 0, "UPDATE": 0, "DISABLE": 0, "UNCHANGED": 0, "CONFLICT": 0}
        for item in self.changes:
            out[item.action] = out.get(item.action, 0) + 1
        return out

    def resource_counts(self, items: list[PlannedChange]) -> dict[str, int]:
        out: dict[str, int] = {
            "CREATE": 0,
            "UPDATE": 0,
            "RESET": 0,
            "DISABLE": 0,
            "DELETE": 0,
            "PENDING": 0,
            "ORPHAN": 0,
            "UNCHANGED": 0,
            "CONFLICT": 0,
        }
        for item in items:
            out[item.action] = out.get(item.action, 0) + 1
        return out


@dataclass
class ApplyResult:
    """Apply output lines plus the post-apply plan reflecting actual runtime outcomes."""

    lines: list[str]
    plan: Plan


@dataclass(frozen=True)
class _OrphanPlan:
    changes: list[PlannedChange]
    already_disabled: int


def is_managed(properties: dict[str, Any], managed_values: frozenset[str]) -> bool:
    labels = properties.get("entityLabels") or {}
    return isinstance(labels, dict) and labels.get("managed_by") in managed_values


def is_managed_slo(raw: dict[str, Any], managed_values: frozenset[str]) -> bool:
    labels = raw.get("labels") or {}
    return isinstance(labels, dict) and labels.get("managed_by") in managed_values


def is_managed_e2m(raw: dict[str, Any], managed_values: frozenset[str]) -> bool:
    """E2M rules have no entity labels map; ownership is recorded in description."""
    desc = str(raw.get("description") or "")
    return any(f"[managed_by={val}]" in desc for val in managed_values)


def merge_for_replace(desired: dict[str, Any], live: dict[str, Any]) -> dict[str, Any]:
    """Build the full-replace payload, preserving UI-owned `caseSettings` and email recipients."""
    merged = copy.deepcopy(desired)
    if "caseSettings" in live and live["caseSettings"] is not None:
        merged["caseSettings"] = copy.deepcopy(live["caseSettings"])

    live_webhooks = (live.get("notificationGroup") or {}).get("webhooks") or []
    extra_email_webhooks = [
        copy.deepcopy(wh)
        for wh in live_webhooks
        if isinstance(wh, dict) and (wh.get("integration") or {}).get("recipients")
    ]
    if extra_email_webhooks:
        merged["notificationGroup"]["webhooks"].extend(extra_email_webhooks)
    return merged


def _normalize_numbers(obj: Any) -> Any:
    if isinstance(obj, dict):
        return {key: _normalize_numbers(val) for key, val in obj.items()}
    if isinstance(obj, list):
        return [_normalize_numbers(val) for val in obj]
    if isinstance(obj, float) and obj.is_integer():
        return int(obj)
    return obj


def canonicalize_props(props: dict[str, Any]) -> dict[str, Any]:
    """Normalize Coralogix server-filled defaults so converged alerts compare equal."""
    norm = copy.deepcopy(props)
    for server_default_empty in ("deleted", "notificationGroupExcess", "dataSources"):
        if norm.get(server_default_empty) in (False, None, []):
            norm.pop(server_default_empty, None)
    if norm.get("activeOn") is None:
        norm.pop("activeOn", None)
    elif isinstance(norm.get("activeOn"), dict):
        for slot in ("startTime", "endTime"):
            if isinstance(norm["activeOn"].get(slot), dict):
                norm["activeOn"][slot].setdefault("hours", 0)
                norm["activeOn"][slot].setdefault("minutes", 0)
    norm["phantomMode"] = bool(norm.get("phantomMode", False))
    norm["enabled"] = bool(norm.get("enabled", True))
    norm["groupByKeys"] = list(norm.get("groupByKeys") or [])

    ng = norm.get("notificationGroup") or {}
    ng["groupByKeys"] = list(ng.get("groupByKeys") or [])
    ng["destinations"] = list(ng.get("destinations") or [])
    webhooks = list(ng.get("webhooks") or [])
    ng["webhooks"] = sorted(webhooks, key=lambda item: json.dumps(item, sort_keys=True))
    norm["notificationGroup"] = ng

    for block_key in _TYPE_BLOCKS:
        block = norm.get(block_key)
        if not isinstance(block, dict):
            continue
        if block.get("evaluationDelayMs") in (0, None):
            block.pop("evaluationDelayMs", None)
        ndp = block.get("noDataPolicy")
        if isinstance(ndp, dict) and ndp.get("state") in (None, "", "NO_DATA_POLICY_STATE_UNSPECIFIED"):
            block.pop("noDataPolicy", None)
        uvm = block.get("undetectedValuesManagement")
        if isinstance(uvm, dict) and not uvm.get("triggerUndetectedValues"):
            block.pop("undetectedValuesManagement", None)
        if block_key in ("logsThreshold", "logsAnomaly", "logsTimeRelativeThreshold"):
            _normalize_log_filter_holder(block)
        elif block_key == "logsRatioThreshold":
            for side in ("numerator", "denominator"):
                holder = block.get(side)
                if isinstance(holder, dict):
                    _normalize_simple_filter(holder)
            block.setdefault("notificationPayloadFilter", [])
        elif block_key == "sloThreshold":
            _normalize_slo_threshold(block)

    return _normalize_numbers(norm)


def _normalize_slo_threshold(block: dict[str, Any]) -> None:
    for mode_key in ("burnRate", "errorBudget"):
        sub = block.get(mode_key)
        if not isinstance(sub, dict):
            continue
        rules = list(sub.get("rules") or [])
        sub["rules"] = sorted(
            rules,
            key=lambda r: (
                str(((r or {}).get("override") or {}).get("priority") or ""),
                float(((r or {}).get("condition") or {}).get("threshold") or 0),
            ),
        )
        if mode_key == "burnRate":
            for window_kind in ("single", "dual"):
                holder = sub.get(window_kind)
                if isinstance(holder, dict) and isinstance(holder.get("timeDuration"), dict):
                    td = holder["timeDuration"]
                    if td.get("duration") is not None:
                        td["duration"] = str(td["duration"])


def _normalize_log_filter_holder(block: dict[str, Any]) -> None:
    block.setdefault("notificationPayloadFilter", [])
    lf = block.get("logsFilter")
    if isinstance(lf, dict):
        _normalize_simple_filter(lf)


def _normalize_simple_filter(lf: dict[str, Any]) -> None:
    sf = lf.get("simpleFilter")
    if not isinstance(sf, dict):
        return
    sf["luceneQuery"] = sf.get("luceneQuery") or ""
    label_filters = sf.setdefault("labelFilters", {})
    for field in ("env", "serviceName"):
        if label_filters.get(field) == []:
            del label_filters[field]
    label_filters["applicationName"] = list(label_filters.get("applicationName") or [])
    label_filters["severities"] = list(label_filters.get("severities") or [])
    subs = list(label_filters.get("subsystemName") or [])
    for sub_entry in subs:
        sub_entry.setdefault("operation", "LOG_FILTER_OPERATION_TYPE_IS_OR_UNSPECIFIED")
    label_filters["subsystemName"] = sorted(
        subs, key=lambda sub_entry: (sub_entry.get("value", ""), sub_entry.get("operation", ""))
    )


def canonicalize_e2m(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize Coralogix E2M POST (`permutationsLimit`) and GET/PUT (`permutations.limit`) shapes."""
    norm = copy.deepcopy(raw)
    for server_ro in ("id", "createTime", "updateTime", "isInternal"):
        norm.pop(server_ro, None)
    if not norm.get("dataSource"):
        norm.pop("dataSource", None)

    limit = norm.pop("permutationsLimit", None)
    perms = norm.pop("permutations", None)
    if limit is None and isinstance(perms, dict):
        limit = perms.get("limit")
    if limit is not None:
        norm["permutationsLimit"] = int(limit)

    norm["description"] = str(norm.get("description") or "")
    norm["metricFields"] = list(norm.get("metricFields") or [])
    labels = list(norm.get("metricLabels") or [])
    norm["metricLabels"] = sorted(
        labels, key=lambda item: (str(item.get("targetLabel") or ""), str(item.get("sourceField") or ""))
    )
    lq = norm.get("logsQuery")
    if isinstance(lq, dict):
        for field in ("envFilters", "servicenameFilters"):
            if lq.get(field) == []:
                del lq[field]
        if not lq.get("alias"):
            lq.pop("alias", None)
        lq["lucene"] = str(lq.get("lucene") or "")
        lq["applicationnameFilters"] = sorted(str(x) for x in (lq.get("applicationnameFilters") or []))
        lq["subsystemnameFilters"] = sorted(str(x) for x in (lq.get("subsystemnameFilters") or []))
        lq["severityFilters"] = sorted(str(x) for x in (lq.get("severityFilters") or []))
    return _normalize_numbers(norm)


def e2m_replace_payload(create_params: dict[str, Any], live_id: str) -> dict[str, Any]:
    """Convert rendered `E2MCreateParams` into the `PUT /events2metrics/events2metrics/v2` body."""
    body = copy.deepcopy(create_params)
    limit = body.pop("permutationsLimit", None)
    body["id"] = live_id
    if limit is not None:
        body["permutations"] = {"limit": int(limit)}
    return body


def canonicalize_slo(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize Coralogix SLO payloads across server read-only fields and SLI schema aliases."""
    norm = copy.deepcopy(raw)
    for server_ro in (
        "id",
        "createTime",
        "updateTime",
        "creator",
        "grouping",
        "revision",
        "sloType",
        "type",
        "apmSliMetadata",
    ):
        norm.pop(server_ro, None)
    if norm.get("productType") in (None, "", "SLO_PRODUCT_TYPE_UNSPECIFIED"):
        norm.pop("productType", None)
    if norm.get("ownershipTags") in (None, {}):
        norm.pop("ownershipTags", None)
    norm["description"] = str(norm.get("description") or "")
    norm["labels"] = dict(norm.get("labels") or {})

    sli_def = norm.pop("sliDefinition", None)
    req_legacy = norm.pop("requestBasedMetricSli", None)
    win_legacy = norm.pop("windowBasedMetricSli", None)

    canonical_sli: dict[str, Any] = {}
    if isinstance(sli_def, dict):
        if isinstance(sli_def.get("requestBased"), dict):
            custom = sli_def["requestBased"].get("custom") or {}
            canonical_sli = {
                "kind": "request_based",
                "goodEvents": {"query": str((custom.get("goodEvents") or {}).get("query") or "")},
                "totalEvents": {"query": str((custom.get("totalEvents") or {}).get("query") or "")},
            }
        elif isinstance(sli_def.get("windowBased"), dict):
            wb = sli_def["windowBased"]
            custom = wb.get("custom") or {}
            canonical_sli = {
                "kind": "window_based",
                "query": {"query": str((custom.get("query") or {}).get("query") or "")},
                "window": str(wb.get("window") or ""),
                "comparisonOperator": str(custom.get("comparisonOperator") or ""),
                "threshold": custom.get("threshold"),
                "missingDataStrategy": str(
                    wb.get("missingDataStrategy") or "MISSING_DATA_STRATEGY_UNCOUNTED"
                ),
            }
    elif isinstance(req_legacy, dict):
        canonical_sli = {
            "kind": "request_based",
            "goodEvents": {"query": str((req_legacy.get("goodEvents") or {}).get("query") or "")},
            "totalEvents": {"query": str((req_legacy.get("totalEvents") or {}).get("query") or "")},
        }
    elif isinstance(win_legacy, dict):
        canonical_sli = {
            "kind": "window_based",
            "query": {"query": str((win_legacy.get("query") or {}).get("query") or "")},
            "window": str(win_legacy.get("window") or ""),
            "comparisonOperator": str(win_legacy.get("comparisonOperator") or ""),
            "threshold": win_legacy.get("threshold"),
            "missingDataStrategy": str(
                win_legacy.get("missingDataStrategy") or "MISSING_DATA_STRATEGY_UNCOUNTED"
            ),
        }
    if canonical_sli:
        norm["sli"] = canonical_sli
    return _normalize_numbers(norm)


def classify_slo_change(
    live_norm: dict[str, Any], desired_norm: dict[str, Any]
) -> tuple[bool, tuple[str, ...]]:
    """Classify SLO diff categories and whether the change resets the error budget."""
    reset_cats: list[str] = []
    meta_cats: list[str] = []
    if live_norm.get("targetThresholdPercentage") != desired_norm.get("targetThresholdPercentage"):
        reset_cats.append("target")
    if live_norm.get("sloTimeFrame") != desired_norm.get("sloTimeFrame"):
        reset_cats.append("timeFrame")
    if live_norm.get("sli") != desired_norm.get("sli"):
        reset_cats.append("sli")
    if live_norm.get("description") != desired_norm.get("description"):
        meta_cats.append("description")
    if live_norm.get("labels") != desired_norm.get("labels"):
        meta_cats.append("labels")
    if live_norm.get("ownershipTags") != desired_norm.get("ownershipTags"):
        meta_cats.append("ownershipTags")
    cats = [*reset_cats, *meta_cats] or ["other"]
    return bool(reset_cats), tuple(cats)


def classify_e2m_change(live_norm: dict[str, Any], desired_norm: dict[str, Any]) -> tuple[str, ...]:
    cats: list[str] = []
    if live_norm.get("logsQuery") != desired_norm.get("logsQuery"):
        cats.append("query")
    if live_norm.get("metricLabels") != desired_norm.get("metricLabels"):
        cats.append("metricLabels")
    if live_norm.get("metricFields") != desired_norm.get("metricFields"):
        cats.append("metricFields")
    if live_norm.get("permutationsLimit") != desired_norm.get("permutationsLimit"):
        cats.append("permutations")
    if live_norm.get("description") != desired_norm.get("description"):
        cats.append("description")
    return tuple(cats or ["other"])


def classify_update_categories(live_norm: dict[str, Any], desired_norm: dict[str, Any]) -> tuple[str, ...]:
    cats: list[str] = []
    if live_norm.get("enabled") != desired_norm.get("enabled"):
        cats.append("re-enable" if desired_norm.get("enabled") else "disable")
    if live_norm.get("type") != desired_norm.get("type") or _query_slice(live_norm) != _query_slice(desired_norm):
        cats.append("query")
    if (
        live_norm.get("priority") != desired_norm.get("priority")
        or live_norm.get("activeOn") != desired_norm.get("activeOn")
        or live_norm.get("groupByKeys") != desired_norm.get("groupByKeys")
        or _rules_slice(live_norm) != _rules_slice(desired_norm)
    ):
        cats.append("condition")
    if (
        live_norm.get("incidentsSettings") != desired_norm.get("incidentsSettings")
        or live_norm.get("notificationGroup") != desired_norm.get("notificationGroup")
    ):
        cats.append("notifications")
    if live_norm.get("entityLabels") != desired_norm.get("entityLabels"):
        cats.append("labels")
    if live_norm.get("description") != desired_norm.get("description"):
        cats.append("description")
    return tuple(cats or ["other"])


def _query_slice(norm: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for block_key in _TYPE_BLOCKS:
        block = norm.get(block_key)
        if not isinstance(block, dict):
            continue
        out[block_key] = {
            k: block.get(k)
            for k in ("logsFilter", "metricFilter", "numerator", "denominator", "sloDefinition")
            if k in block
        }
    return out


def _rules_slice(norm: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for block_key in _TYPE_BLOCKS:
        block = norm.get(block_key)
        if not isinstance(block, dict):
            continue
        out[block_key] = {
            k: block.get(k)
            for k in (
                "rules",
                "anomalyAlertSettings",
                "missingValues",
                "undetectedValuesManagement",
                "burnRate",
                "errorBudget",
            )
            if k in block
        }
    return out


def _extract_slo_promql_queries(slo_raw: dict[str, Any]) -> list[str]:
    queries: list[str] = []
    req_legacy = slo_raw.get("requestBasedMetricSli")
    if isinstance(req_legacy, dict):
        for side in ("goodEvents", "totalEvents"):
            q = (req_legacy.get(side) or {}).get("query")
            if isinstance(q, str) and q:
                queries.append(q)
    win_legacy = slo_raw.get("windowBasedMetricSli")
    if isinstance(win_legacy, dict):
        q = (win_legacy.get("query") or {}).get("query")
        if isinstance(q, str) and q:
            queries.append(q)
    sli_def = slo_raw.get("sliDefinition")
    if isinstance(sli_def, dict):
        rb = sli_def.get("requestBased")
        if isinstance(rb, dict) and isinstance(rb.get("custom"), dict):
            for side in ("goodEvents", "totalEvents"):
                q = (rb["custom"].get(side) or {}).get("query")
                if isinstance(q, str) and q:
                    queries.append(q)
        wb = sli_def.get("windowBased")
        if isinstance(wb, dict) and isinstance(wb.get("custom"), dict):
            q = (wb["custom"].get("query") or {}).get("query")
            if isinstance(q, str) and q:
                queries.append(q)
    return queries


def _e2m_emitted_metric_names(e2m_raw: dict[str, Any], e2m_name: str) -> list[str]:
    names = [f"{e2m_name}_cx_docs_total"]
    for mf in e2m_raw.get("metricFields") or []:
        if not isinstance(mf, dict):
            continue
        base = mf.get("targetBaseMetricName")
        if isinstance(base, str) and base:
            names.append(base)
        for agg in mf.get("aggregations") or []:
            if isinstance(agg, dict):
                tname = agg.get("targetMetricName")
                if isinstance(tname, str) and tname:
                    names.append(tname)
    return names


def _eval_name_matcher(op: str, val: str, metric_name: str) -> bool:
    """Conservatively check if a PromQL `__name__` matcher can match `metric_name`."""
    if op == "=":
        return val == metric_name
    if op == "!=":
        return val != metric_name
    # PromQL uses RE2 syntax (e.g. [[:alpha:]], \p{...}); Python `re` parses POSIX classes
    # silently as literal characters, so retain conservatively when RE2-only syntax appears.
    if _PROMQL_RE2_ONLY_RE.search(val):
        return True
    try:
        matched = re.fullmatch(val, metric_name) is not None
    except re.error:
        return True
    return matched if op == "=~" else not matched


def _promql_may_reference_metric(query: str, metric_name: str) -> bool:
    """Conservative PromQL check: True unless `query` can be proven not to select `metric_name`."""
    if re.search(rf"(?<![A-Za-z0-9_:])({re.escape(metric_name)})(?![A-Za-z0-9_:])", query):
        return True

    # Inspect every `{...}` label selector block (handles bare `{region="us"}`, `up or {region="us"}`,
    # `{custom__name__="api"}`, and `{__name__=~"..."}`).
    for sel_match in _PROMQL_SELECTOR_BLOCK_RE.finditer(query):
        start = sel_match.start()
        body = sel_match.group(1)
        prev_ident = _PROMQL_PRECEDING_IDENT_RE.search(query[:start])
        has_metric_prefix = (
            prev_ident is not None and prev_ident.group(1).lower() not in _PROMQL_KEYWORDS
        )

        if _PROMQL_NAME_TOKEN_RE.search(body):
            name_matchers = list(_PROMQL_NAME_MATCHER_RE.finditer(body))
            if not name_matchers:
                return True
            # All __name__ matchers in one selector are ANDed; if every one can match, retain.
            if all(
                _eval_name_matcher(
                    m.group(1),
                    next(g for g in m.groups()[1:] if g is not None)
                    .replace('\\"', '"')
                    .replace("\\'", "'")
                    .replace("\\\\", "\\"),
                    metric_name,
                )
                for m in name_matchers
            ):
                return True
        elif not has_metric_prefix:
            # Bare label-only selector (e.g. `{region="us"}`, `up or {region="us"}`,
            # `{custom__name__="api"}`) has no __name__ filter and can match any metric.
            return True

    # Fallback: if `__name__` appeared outside a parsed selector block, retain conservatively.
    if _PROMQL_NAME_TOKEN_RE.search(query) and not _PROMQL_SELECTOR_BLOCK_RE.search(query):
        return True
    return False


def _slo_may_reference_e2m(slo_raw: dict[str, Any], e2m_raw: dict[str, Any], e2m_name: str) -> bool:
    queries = _extract_slo_promql_queries(slo_raw)
    if not queries:
        return False
    candidates = _e2m_emitted_metric_names(e2m_raw, e2m_name)
    return any(
        _promql_may_reference_metric(q, cand) for q in queries for cand in candidates
    )


def _index_attached_alerts_by_slo_id(
    live_alerts: list[CoralogixAlertDef],
) -> dict[str, list[CoralogixAlertDef]]:
    attached: dict[str, list[CoralogixAlertDef]] = {}
    for live in live_alerts:
        slo_id = str(
            (((live.properties.get("sloThreshold") or {}).get("sloDefinition") or {}).get("sloId"))
            or ""
        )
        if slo_id:
            attached.setdefault(slo_id, []).append(live)
    return attached


def build_plan(
    rendered: RenderResult,
    live_alerts: list[CoralogixAlertDef],
    *,
    live_e2ms: list[CoralogixE2M] | None = None,
    live_slos: list[CoralogixSLO] | None = None,
    managed_by_label: str = "monitoring-yaml",
    managed_by_values: frozenset[str] = frozenset({"monitoring-yaml"}),
    prune_orphans: bool = False,
) -> Plan:
    e2m_changes: list[PlannedChange] = []
    slo_changes: list[PlannedChange] = []
    unmanaged_e2m_count = 0
    unmanaged_slo_count = 0
    live_slo_id_by_name: dict[str, str] = {}

    live_e2m_list = live_e2ms or []
    live_slo_list = live_slos or []

    # Pre-compute uniquely matched managed E2M names so SLO planning knows which metrics already exist.
    e2m_groups: dict[str, list[CoralogixE2M]] = {}
    for live_e2m in live_e2m_list:
        e2m_groups.setdefault(live_e2m.name, []).append(live_e2m)
    existing_e2m_names = {
        name
        for name, group in e2m_groups.items()
        if len(group) == 1 and is_managed_e2m(group[0].raw, managed_by_values)
    }

    attached_alerts_by_slo_id = _index_attached_alerts_by_slo_id(live_alerts)

    # Plan SLOs before finalizing E2M orphan deletion so we know the exact post-apply SLO set.
    deleted_slo_ids: set[str] = set()
    if live_slos is not None or rendered.slos:
        slo_changes, unmanaged_slo_count, live_slo_id_by_name, deleted_slo_ids = _plan_slos(
            rendered.slos,
            live_slo_list,
            existing_e2m_names=existing_e2m_names,
            attached_alerts_by_slo_id=attached_alerts_by_slo_id,
            managed_by_label=managed_by_label,
            managed_by_values=managed_by_values,
            prune_orphans=prune_orphans,
        )

    if live_e2ms is not None or rendered.e2ms:
        # Post-apply SLO payloads that must keep their E2M rules intact:
        # - all live SLOs not planned for deletion (unmanaged, retained orphans, and current live managed SLOs)
        # - all desired SLO payloads (catches newly introduced metric references via custom templates)
        post_apply_slos: list[tuple[str, dict[str, Any]]] = [
            (s.name, s.raw) for s in live_slo_list if s.id not in deleted_slo_ids
        ]
        post_apply_slos.extend((s.name, s.properties) for s in rendered.slos)

        e2m_changes, unmanaged_e2m_count = _plan_e2ms(
            rendered.e2ms,
            live_e2m_list,
            live_slo_names=set(live_slo_id_by_name),
            post_apply_slos=post_apply_slos,
            managed_by_label=managed_by_label,
            managed_by_values=managed_by_values,
            prune_orphans=prune_orphans,
        )

    live_by_name: dict[str, list[CoralogixAlertDef]] = {}
    unmanaged_count = 0
    for live in live_alerts:
        if not is_managed(live.properties, managed_by_values):
            unmanaged_count += 1
        name = str(live.properties.get("name") or "")
        live_by_name.setdefault(name, []).append(live)

    changes = [
        _plan_desired_one(desired, live_by_name.get(desired.name, []), managed_by_values, managed_by_label)
        for desired in rendered.alerts
    ]
    for slo_alert in rendered.slo_alerts:
        changes.append(
            _plan_slo_alert_one(
                slo_alert,
                live_by_name.get(slo_alert.name, []),
                live_slo_id=live_slo_id_by_name.get(slo_alert.slo_name),
                managed_by_values=managed_by_values,
                managed_by_label=managed_by_label,
            )
        )

    orphan_plan = _plan_orphans(rendered, live_alerts, managed_by_values, managed_by_label)
    changes.extend(orphan_plan.changes)

    return Plan(
        changes=changes,
        skipped=list(rendered.skipped),
        unmanaged_count=unmanaged_count,
        already_disabled_count=orphan_plan.already_disabled,
        e2m_changes=e2m_changes,
        slo_changes=slo_changes,
        unmanaged_e2m_count=unmanaged_e2m_count,
        unmanaged_slo_count=unmanaged_slo_count,
    )


def _plan_e2ms(
    desired_e2ms: list[RenderedE2M],
    live_e2ms: list[CoralogixE2M],
    *,
    live_slo_names: set[str],
    post_apply_slos: list[tuple[str, dict[str, Any]]],
    managed_by_label: str,
    managed_by_values: frozenset[str],
    prune_orphans: bool,
) -> tuple[list[PlannedChange], int]:
    live_by_name: dict[str, list[CoralogixE2M]] = {}
    unmanaged_count = 0
    for live in live_e2ms:
        if not is_managed_e2m(live.raw, managed_by_values):
            unmanaged_count += 1
        live_by_name.setdefault(live.name, []).append(live)

    changes: list[PlannedChange] = []
    desired_names: set[str] = set()

    for desired in desired_e2ms:
        desired_names.add(desired.name)
        matches = live_by_name.get(desired.name, [])
        if not matches:
            created_lines = json.dumps(
                canonicalize_e2m(desired.create_params), indent=2, sort_keys=True
            ).splitlines()
            diff = list(
                difflib.unified_diff(
                    [], created_lines, fromfile="/dev/null", tofile=desired.spec_path, lineterm=""
                )
            )
            changes.append(
                PlannedChange(
                    action="CREATE",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    payload=desired.create_params,
                    diff_lines=diff,
                    resource_type="e2m",
                    slo_name=desired.slo_name,
                )
            )
            continue

        if len(matches) > 1:
            ids = ", ".join(m.id for m in matches)
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=ids,
                    detail=f"multiple live Events2Metrics rules share this exact name (ids={ids}); deduplicate in Coralogix first",
                    resource_type="e2m",
                    slo_name=desired.slo_name,
                )
            )
            continue

        target = matches[0]
        if not is_managed_e2m(target.raw, managed_by_values):
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    detail=(
                        f"live Events2Metrics rule exists without [managed_by={managed_by_label}] "
                        f"marker in description (id={target.id}); refusing to overwrite an unmanaged rule"
                    ),
                    resource_type="e2m",
                    slo_name=desired.slo_name,
                )
            )
            continue

        live_norm = canonicalize_e2m(target.raw)
        desired_norm = canonicalize_e2m(desired.create_params)
        left = json.dumps(live_norm, indent=2, sort_keys=True).splitlines()
        right = json.dumps(desired_norm, indent=2, sort_keys=True).splitlines()
        diff = list(
            difflib.unified_diff(
                left, right, fromfile=f"live ({target.id})", tofile=desired.spec_path, lineterm=""
            )
        )
        if not diff:
            changes.append(
                PlannedChange(
                    action="UNCHANGED",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    resource_type="e2m",
                    slo_name=desired.slo_name,
                )
            )
        else:
            cats = classify_e2m_change(live_norm, desired_norm)
            is_sli_filter_reset = (
                desired.slo_name in live_slo_names
                and any(cat in ("query", "metricLabels") for cat in cats)
            )
            if is_sli_filter_reset:
                changes.append(
                    PlannedChange(
                        action="RESET",
                        name=desired.name,
                        spec_path=desired.spec_path,
                        alert_id=target.id,
                        payload=e2m_replace_payload(desired.create_params, target.id),
                        diff_lines=diff,
                        categories=cats,
                        detail=(
                            f"SLI FILTER CHANGE: mutates event selection for live SLO {desired.slo_name!r} "
                            "with no backfill; pass --allow-slo-reset to apply"
                        ),
                        resource_type="e2m",
                        slo_name=desired.slo_name,
                    )
                )
            else:
                changes.append(
                    PlannedChange(
                        action="UPDATE",
                        name=desired.name,
                        spec_path=desired.spec_path,
                        alert_id=target.id,
                        payload=e2m_replace_payload(desired.create_params, target.id),
                        diff_lines=diff,
                        categories=cats,
                        resource_type="e2m",
                        slo_name=desired.slo_name,
                    )
                )

    # Orphaned managed E2M rules — group by exact name first so duplicates surface as CONFLICT.
    for name in sorted(live_by_name):
        if name in desired_names:
            continue
        group = live_by_name[name]
        if not any(is_managed_e2m(item.raw, managed_by_values) for item in group):
            continue
        if len(group) > 1:
            ids = ", ".join(item.id for item in group)
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=name,
                    alert_id=ids,
                    detail=(
                        f"multiple live Events2Metrics rules share orphaned name {name!r} "
                        f"(ids={ids}); deduplicate in Coralogix first"
                    ),
                    resource_type="e2m",
                )
            )
            continue

        live = group[0]
        referencing_slos = sorted(
            {
                slo_name
                for slo_name, slo_raw in post_apply_slos
                if _slo_may_reference_e2m(slo_raw, live.raw, live.name)
            }
        )
        if prune_orphans and not referencing_slos:
            changes.append(
                PlannedChange(
                    action="DELETE",
                    name=live.name,
                    alert_id=live.id,
                    detail="orphaned managed Events2Metrics rule; deleting because --prune-orphans was passed",
                    resource_type="e2m",
                )
            )
        else:
            extra = (
                f"still referenced by SLO(s) {referencing_slos}; refusing to delete"
                if prune_orphans and referencing_slos
                else "Events2Metrics rules have no disable flag — left intact; pass --prune-orphans to delete"
            )
            changes.append(
                PlannedChange(
                    action="ORPHAN",
                    name=live.name,
                    alert_id=live.id,
                    detail=f"orphaned managed Events2Metrics rule (no spec entry); {extra}",
                    resource_type="e2m",
                )
            )

    return changes, unmanaged_count


def _plan_slos(
    desired_slos: list[RenderedSLO],
    live_slos: list[CoralogixSLO],
    *,
    existing_e2m_names: set[str],
    attached_alerts_by_slo_id: dict[str, list[CoralogixAlertDef]],
    managed_by_label: str,
    managed_by_values: frozenset[str],
    prune_orphans: bool,
) -> tuple[list[PlannedChange], int, dict[str, str], set[str]]:
    live_by_name: dict[str, list[CoralogixSLO]] = {}
    unmanaged_count = 0
    for live in live_slos:
        if not is_managed_slo(live.raw, managed_by_values):
            unmanaged_count += 1
        live_by_name.setdefault(live.name, []).append(live)

    changes: list[PlannedChange] = []
    live_slo_id_by_name: dict[str, str] = {}
    desired_names: set[str] = set()
    deleted_slo_ids: set[str] = set()

    for desired in desired_slos:
        desired_names.add(desired.name)
        matches = live_by_name.get(desired.name, [])
        missing_e2ms = tuple(name for name in desired.e2m_names if name not in existing_e2m_names)
        if not matches:
            if missing_e2ms:
                changes.append(
                    PlannedChange(
                        action="PENDING",
                        name=desired.name,
                        spec_path=desired.spec_path,
                        payload=desired.properties,
                        detail=(
                            "waiting for Events2Metrics rule(s) to be created and emit data "
                            f"before SLO creation ({', '.join(missing_e2ms)}); re-run apply once data flows"
                        ),
                        resource_type="slo",
                        slo_name=desired.name,
                        pending_e2m_names=missing_e2ms,
                    )
                )
                continue
            created_lines = json.dumps(
                canonicalize_slo(desired.properties), indent=2, sort_keys=True
            ).splitlines()
            diff = list(
                difflib.unified_diff(
                    [], created_lines, fromfile="/dev/null", tofile=desired.spec_path, lineterm=""
                )
            )
            changes.append(
                PlannedChange(
                    action="CREATE",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    payload=desired.properties,
                    diff_lines=diff,
                    resource_type="slo",
                    slo_name=desired.name,
                )
            )
            continue

        if len(matches) > 1:
            ids = ", ".join(m.id for m in matches)
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=ids,
                    detail=f"multiple live SLOs share this exact name (ids={ids}); deduplicate in Coralogix first",
                    resource_type="slo",
                    slo_name=desired.name,
                )
            )
            continue

        target = matches[0]
        if not is_managed_slo(target.raw, managed_by_values):
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    detail=(
                        f"live SLO exists without managed_by={managed_by_label} (id={target.id}); "
                        "refusing to overwrite an unmanaged SLO"
                    ),
                    resource_type="slo",
                    slo_name=desired.name,
                )
            )
            continue

        live_slo_id_by_name[desired.name] = target.id
        live_norm = canonicalize_slo(target.raw)
        desired_norm = canonicalize_slo(desired.properties)
        left = json.dumps(live_norm, indent=2, sort_keys=True).splitlines()
        right = json.dumps(desired_norm, indent=2, sort_keys=True).splitlines()
        diff = list(
            difflib.unified_diff(
                left, right, fromfile=f"live ({target.id})", tofile=desired.spec_path, lineterm=""
            )
        )
        if not diff:
            changes.append(
                PlannedChange(
                    action="UNCHANGED",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    resource_type="slo",
                    slo_name=desired.name,
                )
            )
            continue

        is_reset, categories = classify_slo_change(live_norm, desired_norm)
        if is_reset:
            e2m_note = (
                f" (will create new E2M rule(s) {', '.join(missing_e2ms)} first and switch SLO once data flows)"
                if missing_e2ms
                else ""
            )
            changes.append(
                PlannedChange(
                    action="RESET",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    payload=desired.properties,
                    diff_lines=diff,
                    categories=categories,
                    detail=(
                        "BUDGET RESET: changing SLI, target, or timeFrame starts a new SLO "
                        f"revision with a fresh error budget (no backfill){e2m_note}; "
                        "pass --allow-slo-reset to apply"
                    ),
                    resource_type="slo",
                    slo_name=desired.name,
                    pending_e2m_names=missing_e2ms,
                )
            )
        else:
            changes.append(
                PlannedChange(
                    action="UPDATE",
                    name=desired.name,
                    spec_path=desired.spec_path,
                    alert_id=target.id,
                    payload=desired.properties,
                    diff_lines=diff,
                    categories=categories,
                    resource_type="slo",
                    slo_name=desired.name,
                )
            )

    # Orphaned managed SLOs — group by exact name first so duplicates surface as CONFLICT.
    for name in sorted(live_by_name):
        if name in desired_names:
            continue
        group = live_by_name[name]
        if not any(is_managed_slo(item.raw, managed_by_values) for item in group):
            continue
        if len(group) > 1:
            ids = ", ".join(item.id for item in group)
            changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=name,
                    alert_id=ids,
                    detail=(
                        f"multiple live SLOs share orphaned name {name!r} "
                        f"(ids={ids}); deduplicate in Coralogix first"
                    ),
                    resource_type="slo",
                    slo_name=name,
                )
            )
            continue

        live = group[0]
        attached = attached_alerts_by_slo_id.get(live.id) or []
        if prune_orphans and not attached:
            deleted_slo_ids.add(live.id)
            changes.append(
                PlannedChange(
                    action="DELETE",
                    name=live.name,
                    alert_id=live.id,
                    detail="orphaned managed SLO; deleting because --prune-orphans was passed",
                    resource_type="slo",
                    slo_name=live.name,
                )
            )
        elif prune_orphans and attached:
            alert_ids = ", ".join(sorted(a.id for a in attached))
            changes.append(
                PlannedChange(
                    action="ORPHAN",
                    name=live.name,
                    alert_id=live.id,
                    detail=(
                        f"orphaned managed SLO kept intact: {len(attached)} live alert(s) remain attached "
                        f"(alert ids={alert_ids}); Coralogix cascades SLO deletion to attached alerts — "
                        "delete or detach those alerts first"
                    ),
                    resource_type="slo",
                    slo_name=live.name,
                )
            )
        else:
            changes.append(
                PlannedChange(
                    action="ORPHAN",
                    name=live.name,
                    alert_id=live.id,
                    detail=(
                        "orphaned managed SLO (no spec entry); SLOs have no disable flag — "
                        "left intact (its alerts are disabled); pass --prune-orphans to delete"
                    ),
                    resource_type="slo",
                    slo_name=live.name,
                )
            )

    return changes, unmanaged_count, live_slo_id_by_name, deleted_slo_ids


def _plan_slo_alert_one(
    desired: RenderedSLOAlert,
    matches: list[CoralogixAlertDef],
    *,
    live_slo_id: str | None,
    managed_by_values: frozenset[str],
    managed_by_label: str,
) -> PlannedChange:
    if live_slo_id is None:
        # Still detect collisions with unmanaged/duplicate alerts even while pending.
        if len(matches) > 1:
            ids = ", ".join(m.id for m in matches)
            return PlannedChange(
                action="CONFLICT",
                name=desired.name,
                spec_path=desired.spec_path,
                alert_id=ids,
                detail=f"multiple live alerts share this exact name (ids={ids}); deduplicate in Coralogix first",
                slo_name=desired.slo_name,
            )
        if len(matches) == 1 and not is_managed(matches[0].properties, managed_by_values):
            return PlannedChange(
                action="CONFLICT",
                name=desired.name,
                spec_path=desired.spec_path,
                alert_id=matches[0].id,
                detail=(
                    f"live alert exists without managed_by={managed_by_label} (id={matches[0].id}); "
                    "refusing to overwrite an unlabeled alert"
                ),
                slo_name=desired.slo_name,
            )
        # Preserve UI-maintained caseSettings and email recipients if relinking an existing alert.
        payload = (
            merge_for_replace(desired.properties, matches[0].properties)
            if matches
            else copy.deepcopy(desired.properties)
        )
        return PlannedChange(
            action="PENDING",
            name=desired.name,
            spec_path=desired.spec_path,
            alert_id=matches[0].id if matches else "",
            payload=payload,
            detail=f"waiting for SLO {desired.slo_name!r} to be created before linking sloId",
            slo_name=desired.slo_name,
        )

    resolved_props = copy.deepcopy(desired.properties)
    resolved_props["sloThreshold"]["sloDefinition"]["sloId"] = live_slo_id
    wrapped = RenderedAlert(
        name=desired.name,
        spec_path=desired.spec_path,
        profile=desired.profile,
        kind=f"slo:{desired.alert_kind}",
        properties=resolved_props,
    )
    change = _plan_desired_one(wrapped, matches, managed_by_values, managed_by_label)
    change.slo_name = desired.slo_name
    return change


def _plan_desired_one(
    desired: RenderedAlert,
    matches: list[CoralogixAlertDef],
    managed_by_values: frozenset[str],
    managed_by_label: str,
) -> PlannedChange:
    if not matches:
        created_lines = json.dumps(canonicalize_props(desired.properties), indent=2, sort_keys=True).splitlines()
        create_diff = list(
            difflib.unified_diff([], created_lines, fromfile="/dev/null", tofile=desired.spec_path, lineterm="")
        )
        return PlannedChange(
            action="CREATE",
            name=desired.name,
            spec_path=desired.spec_path,
            payload=desired.properties,
            diff_lines=create_diff,
        )

    if len(matches) > 1:
        ids = ", ".join(match.id for match in matches)
        return PlannedChange(
            action="CONFLICT",
            name=desired.name,
            spec_path=desired.spec_path,
            alert_id=ids,
            detail=f"multiple live alerts share this exact name (ids={ids}); deduplicate in Coralogix first",
        )

    target = matches[0]
    if not is_managed(target.properties, managed_by_values):
        return PlannedChange(
            action="CONFLICT",
            name=desired.name,
            spec_path=desired.spec_path,
            alert_id=target.id,
            detail=(
                f"live alert exists without managed_by={managed_by_label} (id={target.id}); "
                "refusing to overwrite an unlabeled alert"
            ),
        )

    replacement = merge_for_replace(desired.properties, target.properties)
    live_norm = canonicalize_props(target.properties)
    desired_norm = canonicalize_props(replacement)
    left = json.dumps(live_norm, indent=2, sort_keys=True).splitlines()
    right = json.dumps(desired_norm, indent=2, sort_keys=True).splitlines()
    diff = list(
        difflib.unified_diff(
            left, right, fromfile=f"live ({target.id})", tofile=desired.spec_path, lineterm=""
        )
    )
    if not diff:
        return PlannedChange(
            action="UNCHANGED",
            name=desired.name,
            spec_path=desired.spec_path,
            alert_id=target.id,
        )
    return PlannedChange(
        action="UPDATE",
        name=desired.name,
        spec_path=desired.spec_path,
        alert_id=target.id,
        payload=replacement,
        diff_lines=diff,
        categories=classify_update_categories(live_norm, desired_norm),
    )


def _plan_orphans(
    rendered: RenderResult,
    live_alerts: list[CoralogixAlertDef],
    managed_by_values: frozenset[str],
    managed_by_label: str,
) -> _OrphanPlan:
    desired_names = {item.name for item in rendered.alerts} | {item.name for item in rendered.slo_alerts}
    skipped_names = {item.name for item in rendered.skipped}
    orphan_changes: list[PlannedChange] = []
    already_disabled = 0

    live_by_name: dict[str, list[CoralogixAlertDef]] = {}
    for live in live_alerts:
        name = str(live.properties.get("name") or "")
        live_by_name.setdefault(name, []).append(live)

    for name in sorted(live_by_name):
        if name in desired_names or name in skipped_names:
            continue
        group = live_by_name[name]
        if not any(is_managed(item.properties, managed_by_values) for item in group):
            continue
        if len(group) > 1:
            ids = ", ".join(item.id for item in group)
            orphan_changes.append(
                PlannedChange(
                    action="CONFLICT",
                    name=name,
                    alert_id=ids,
                    detail=(
                        f"multiple live alerts share orphaned name {name!r} "
                        f"(ids={ids}); deduplicate in Coralogix first"
                    ),
                )
            )
            continue

        live = group[0]
        if not live.properties.get("enabled", True):
            already_disabled += 1
            continue
        disabled_props = copy.deepcopy(live.properties)
        disabled_props["enabled"] = False
        disabled_props.setdefault("entityLabels", {})["managed_by"] = managed_by_label
        for server_ro in ("deleted", "notificationGroupExcess"):
            disabled_props.pop(server_ro, None)
        if disabled_props.get("dataSources") in (None, []):
            disabled_props.pop("dataSources", None)
        orphan_changes.append(
            PlannedChange(
                action="DISABLE",
                name=name,
                alert_id=live.id,
                payload=disabled_props,
                detail="orphaned managed alert (no spec entry); disabling, never deleting",
            )
        )
    return _OrphanPlan(changes=orphan_changes, already_disabled=already_disabled)


def emit_plan_warnings(plan: Plan, *, max_auto_disable: int = 3) -> None:
    for change in plan.slo_changes:
        if change.action == "RESET":
            cats = ", ".join(change.categories)
            print(
                f"::warning::SLO error budget RESET planned: {change.name} (id={change.alert_id}) "
                f"[{cats}] — starts a new revision with no backfill; apply will refuse unless "
                "--allow-slo-reset is passed."
            )
        elif change.action == "ORPHAN":
            print(
                f"::warning::Orphaned managed SLO left intact: {change.name} "
                f"(id={change.alert_id}) — {change.detail}"
            )
    for change in plan.e2m_changes:
        if change.action == "RESET":
            cats = ", ".join(change.categories)
            print(
                f"::warning::Events2Metrics SLI filter RESET planned: {change.name} "
                f"(id={change.alert_id}) [{cats}] — apply will refuse unless --allow-slo-reset is passed."
            )
        elif change.action == "ORPHAN":
            print(
                f"::warning::Orphaned managed Events2Metrics rule left intact: "
                f"{change.name} (id={change.alert_id}) — {change.detail}"
            )
    for change in plan.changes:
        if change.action == "DISABLE":
            print(f"::warning::Orphaned managed alert will be disabled on merge: {change.name} (id={change.alert_id})")
        elif change.action == "UPDATE" and "re-enable" in change.categories:
            print(
                f"::warning::Live-disabled managed alert will be re-enabled on merge: {change.name} "
                f"(id={change.alert_id}); set `enabled: false` + `disabled_reason` in {change.spec_path} to keep it off"
            )
    disable_count = plan.counts()["DISABLE"]
    if disable_count > max_auto_disable:
        print(
            f"::warning::Plan disables {disable_count} alerts, exceeding max_auto_disable={max_auto_disable}; "
            "apply on main will refuse unless --allow-mass-disable is passed."
        )


def _format_change_lines(changes: list[PlannedChange]) -> list[str]:
    lines: list[str] = []
    for change in changes:
        if change.action == "UNCHANGED":
            continue
        tags = f" [{', '.join(change.categories)}]" if change.categories else ""
        loc = f" [{change.spec_path}]" if change.spec_path else ""
        id_note = f" (id={change.alert_id})" if change.alert_id else ""
        extra = f" — {change.detail}" if change.detail else ""
        lines.append(f"  {change.action:<9} {change.name}{tags}{id_note}{loc}{extra}")
        for dline in change.diff_lines:
            lines.append(f"      {dline}")
    return lines


def format_plan_text(plan: Plan, *, heading: str = "Coralogix Alert Plan") -> str:
    counts = plan.counts()
    lines: list[str] = []
    if plan.has_slo_resources:
        ec = plan.resource_counts(plan.e2m_changes)
        sc = plan.resource_counts(plan.slo_changes)
        ac = plan.resource_counts(plan.changes)
        e2m_reset_note = f", {ec['RESET']} reset" if ec["RESET"] else ""
        lines.append(
            f"Coralogix Events2Metrics Plan: {ec['CREATE']} create, {ec['UPDATE']} update{e2m_reset_note}, "
            f"{ec['ORPHAN']} orphan, {ec['DELETE']} delete, {ec['UNCHANGED']} unchanged "
            f"({plan.unmanaged_e2m_count} unmanaged untouched)"
        )
        lines.extend(_format_change_lines(plan.e2m_changes))
        lines.append(
            f"Coralogix SLO Plan: {sc['CREATE']} create, {sc['UPDATE']} update, "
            f"{sc['RESET']} reset, {sc['PENDING']} pending, {sc['ORPHAN']} orphan, "
            f"{sc['DELETE']} delete, {sc['UNCHANGED']} unchanged "
            f"({plan.unmanaged_slo_count} unmanaged untouched)"
        )
        lines.extend(_format_change_lines(plan.slo_changes))
        pending_note = f", {ac['PENDING']} pending" if ac["PENDING"] else ""
        lines.append(
            f"{heading}: {ac['CREATE']} create, {ac['UPDATE']} update, "
            f"{ac['DISABLE']} disable{pending_note}, {ac['UNCHANGED']} unchanged "
            f"({plan.unmanaged_count} unlabeled/vendor untouched, "
            f"{plan.already_disabled_count} orphaned already disabled)"
        )
        for skip_item in plan.skipped:
            lines.append(f"  SKIP      {skip_item.name} ({skip_item.spec_path}) — {skip_item.reason}")
        lines.extend(_format_change_lines(plan.changes))
        return "\n".join(lines)

    lines.append(
        f"{heading}: {counts['CREATE']} create, {counts['UPDATE']} update, "
        f"{counts['DISABLE']} disable, {counts['UNCHANGED']} unchanged "
        f"({plan.unmanaged_count} unlabeled/vendor untouched, "
        f"{plan.already_disabled_count} orphaned already disabled)"
    )
    for skip_item in plan.skipped:
        lines.append(f"  SKIP      {skip_item.name} ({skip_item.spec_path}) — {skip_item.reason}")
    lines.extend(_format_change_lines(plan.changes))
    return "\n".join(lines)


def format_plan_markdown(plan: Plan, *, mode: str) -> str:
    counts = plan.counts()
    title = "Coralogix Alerts — Dry-Run Plan" if mode == "plan" else "Coralogix Alerts — Applied"
    if plan.has_slo_resources:
        title = (
            "Coralogix Monitoring (Alerts & SLOs) — Dry-Run Plan"
            if mode == "plan"
            else "Coralogix Monitoring (Alerts & SLOs) — Applied"
        )
    md = [f"## {title}", ""]
    if plan.has_slo_resources:
        ec = plan.resource_counts(plan.e2m_changes)
        sc = plan.resource_counts(plan.slo_changes)
        ac = plan.resource_counts(plan.changes)
        md.extend(
            [
                (
                    f"- **Events2Metrics**: Create `{ec['CREATE']}` · Update `{ec['UPDATE']}` · "
                    f"Reset `{ec['RESET']}` · Orphan `{ec['ORPHAN']}` · "
                    f"Delete `{ec['DELETE']}` · Unchanged `{ec['UNCHANGED']}`"
                ),
                (
                    f"- **SLOs**: Create `{sc['CREATE']}` · Update `{sc['UPDATE']}` · "
                    f"**Reset** `{sc['RESET']}` · Pending `{sc['PENDING']}` · "
                    f"Orphan `{sc['ORPHAN']}` · Delete `{sc['DELETE']}` · Unchanged `{sc['UNCHANGED']}`"
                ),
                (
                    f"- **Alerts**: Create `{ac['CREATE']}` · Update `{ac['UPDATE']}` · "
                    f"Disable `{ac['DISABLE']}` · Pending `{ac['PENDING']}` · Unchanged `{ac['UNCHANGED']}`"
                ),
                "",
            ]
        )
        shown = [change for change in plan.all_changes if change.action != "UNCHANGED"]
        if shown:
            md.extend(["| Resource | Action | Name | Changed | Spec / Notes |", "|---|---|---|---|---|"])
            for change in shown:
                changed_col = ", ".join(f"`{cat}`" for cat in change.categories) if change.categories else "—"
                note = change.detail or change.spec_path or "—"
                md.append(
                    f"| `{change.resource_type}` | `{change.action}` | `{change.name}` | {changed_col} | {note} |"
                )
            md.append("")
    else:
        md.extend(
            [
                (
                    f"- **Create**: `{counts['CREATE']}` · **Update**: `{counts['UPDATE']}` · "
                    f"**Disable**: `{counts['DISABLE']}` · **Unchanged**: `{counts['UNCHANGED']}`"
                ),
                (
                    f"- **Untouched unlabeled/vendor alerts**: `{plan.unmanaged_count}` · "
                    f"**Already-disabled orphans**: `{plan.already_disabled_count}`"
                ),
                "",
            ]
        )
        shown = [change for change in plan.changes if change.action != "UNCHANGED"]
        if shown:
            md.extend(["| Action | Alert | Changed | Spec / Notes |", "|---|---|---|---|"])
            for change in shown:
                changed_col = ", ".join(f"`{cat}`" for cat in change.categories) if change.categories else "—"
                note = change.detail or change.spec_path or "—"
                md.append(f"| `{change.action}` | `{change.name}` | {changed_col} | {note} |")
            md.append("")

    for change in shown:
        if change.diff_lines:
            tag_suffix = f" ({', '.join(change.categories)})" if change.categories else ""
            md.extend(
                [
                    f"<details><summary>Diff: <code>{change.name}</code>{tag_suffix}</summary>",
                    "",
                    "```diff",
                    *change.diff_lines,
                    "```",
                    "</details>",
                    "",
                ]
            )
    return "\n".join(md)


def format_partial_apply_markdown(err: PartialApplyError, total_planned: int) -> str:
    md = [
        "## Coralogix Alerts — Partial Apply (Failed)",
        "",
        f"- **Succeeded before failure**: `{len(err.applied)}` / `{total_planned}`",
        f"- **Failed on**: `{err.failed_name}` — `{err}`",
        "- Re-running `apply` is idempotent and will converge the remaining resources.",
        "",
    ]
    if err.applied:
        md.extend(["### Succeeded mutations", "", "```text", *err.applied, "```", ""])
    return "\n".join(md)


def write_step_summary(markdown: str) -> None:
    summary_path = os.getenv("GITHUB_STEP_SUMMARY")
    if not summary_path:
        return
    with open(summary_path, "a", encoding="utf-8") as handle:
        handle.write(markdown + "\n")


def execute_plan(
    plan: Plan,
    backend: AlertsBackend,
    *,
    e2m_backend: E2MBackend | None = None,
    slo_backend: SLOBackend | None = None,
    max_auto_disable: int = 3,
    allow_mass_disable: bool = False,
    allow_slo_reset: bool = False,
    allow_orphan_delete: bool = False,
) -> ApplyResult:
    """Apply `plan` and return both status lines and an outcome `Plan` reflecting runtime results."""
    if plan.conflicts:
        raise PartialApplyError(
            "refusing to apply plan with conflicts", applied=[], failed_name=plan.conflicts[0].name
        )
    if plan.resets and not allow_slo_reset:
        names = ", ".join(c.name for c in plan.resets)
        raise PartialApplyError(
            f"refusing to reset error budget / SLI on {len(plan.resets)} resource(s) ({names}); "
            "changing SLI, target, or timeFrame starts a new revision with no backfill — "
            "pass --allow-slo-reset if intentional",
            applied=[],
            failed_name=plan.resets[0].name,
        )
    disable_count = plan.counts()["DISABLE"]
    if disable_count > max_auto_disable and not allow_mass_disable:
        raise PartialApplyError(
            f"refusing to disable {disable_count} managed alerts in one run "
            f"(max_auto_disable={max_auto_disable}); pass --allow-mass-disable if intentional",
            applied=[],
            failed_name="max_auto_disable",
        )
    delete_count = len(plan.deletes)
    if delete_count > 0 and not allow_orphan_delete:
        raise PartialApplyError(
            f"refusing to delete {delete_count} orphaned SLO/Events2Metrics resource(s) "
            "without --prune-orphans",
            applied=[],
            failed_name=plan.deletes[0].name,
        )
    if delete_count > max_auto_disable and not allow_mass_disable:
        raise PartialApplyError(
            f"refusing to delete {delete_count} orphaned SLO/Events2Metrics resource(s) in one run "
            f"(max_auto_disable={max_auto_disable}); pass --allow-mass-disable if intentional",
            applied=[],
            failed_name="max_auto_disable",
        )

    outcome = copy.deepcopy(plan)
    results: list[str] = []
    applied_mutations: list[str] = []

    # Phase 1: Events2Metrics CREATE / UPDATE / RESET
    for idx, change in enumerate(plan.e2m_changes):
        if change.action not in ("CREATE", "UPDATE", "RESET"):
            continue
        if e2m_backend is None:
            raise PartialApplyError(
                f"Events2Metrics backend required to {change.action} {change.name!r}",
                applied=list(applied_mutations),
                failed_name=change.name,
            )
        try:
            if change.action == "CREATE":
                created = e2m_backend.create_e2m(change.payload)
                outcome.e2m_changes[idx].alert_id = created.id
                line = f"CREATED  [E2M] {change.name} (id={created.id})"
            elif change.action == "RESET":
                updated = e2m_backend.replace_e2m(change.alert_id, change.payload)
                line = f"RESET    [E2M] {change.name} (id={updated.id or change.alert_id})"
            else:
                updated = e2m_backend.replace_e2m(change.alert_id, change.payload)
                line = f"UPDATED  [E2M] {change.name} (id={updated.id or change.alert_id})"
            results.append(line)
            applied_mutations.append(line)
        except Exception as exc:
            raise PartialApplyError(
                f"failed during {change.action} of E2M {change.name!r} "
                f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                applied=list(applied_mutations),
                failed_name=change.name,
            ) from exc

    # Phase 2: SLO CREATE / UPDATE / RESET (defer gracefully if metric has no data yet)
    created_slo_ids: dict[str, str] = {}
    deferred_slos: set[str] = set()
    for idx, change in enumerate(plan.slo_changes):
        if change.action == "PENDING":
            deferred_slos.add(change.name)
            results.append(f"PENDING  [SLO] {change.name} — {change.detail}")
            continue
        if change.action not in ("CREATE", "UPDATE", "RESET"):
            continue
        if slo_backend is None:
            raise PartialApplyError(
                f"SLO backend required to {change.action} {change.name!r}",
                applied=list(applied_mutations),
                failed_name=change.name,
            )
        # If an approved SLO RESET depends on newly created E2M rules, wait for data before switching.
        if change.action == "RESET" and change.pending_e2m_names:
            deferred_slos.add(change.name)
            detail = (
                f"new Events2Metrics rule(s) created ({', '.join(change.pending_e2m_names)}); "
                "re-run apply with --allow-slo-reset once new metrics report data"
            )
            outcome.slo_changes[idx].action = "PENDING"
            outcome.slo_changes[idx].detail = detail
            results.append(f"PENDING  [SLO] {change.name} — {detail}")
            continue
        try:
            if change.action == "CREATE":
                try:
                    created = slo_backend.create_slo(change.payload)
                except CoralogixHttpError as exc:
                    if is_no_metric_data_error(exc):
                        deferred_slos.add(change.name)
                        detail = "metric not yet reporting data; re-run apply once data flows"
                        outcome.slo_changes[idx].action = "PENDING"
                        outcome.slo_changes[idx].detail = detail
                        print(
                            f"::warning::SLO {change.name!r} deferred because metric is not yet "
                            "reporting data; re-run apply once data flows."
                        )
                        results.append(f"PENDING  [SLO] {change.name} — {detail}")
                        continue
                    raise
                created_slo_ids[change.name] = created.id
                outcome.slo_changes[idx].alert_id = created.id
                line = f"CREATED  [SLO] {change.name} (id={created.id})"
                results.append(line)
                applied_mutations.append(line)
            elif change.action == "UPDATE":
                updated = slo_backend.replace_slo(change.alert_id, change.payload)
                line = f"UPDATED  [SLO] {change.name} (id={updated.id or change.alert_id})"
                results.append(line)
                applied_mutations.append(line)
            elif change.action == "RESET":
                try:
                    updated = slo_backend.replace_slo(change.alert_id, change.payload)
                except CoralogixHttpError as exc:
                    if is_no_metric_data_error(exc):
                        deferred_slos.add(change.name)
                        detail = "new metric not yet reporting data; re-run apply with --allow-slo-reset once data flows"
                        outcome.slo_changes[idx].action = "PENDING"
                        outcome.slo_changes[idx].detail = detail
                        print(
                            f"::warning::SLO reset for {change.name!r} deferred because the new "
                            "metric is not yet reporting data; re-run apply with --allow-slo-reset once data flows."
                        )
                        results.append(f"PENDING  [SLO] {change.name} — {detail}")
                        continue
                    raise
                line = (
                    f"RESET    [SLO] {change.name} (id={updated.id or change.alert_id}) "
                    "(new revision; error budget reset)"
                )
                results.append(line)
                applied_mutations.append(line)
        except Exception as exc:
            raise PartialApplyError(
                f"failed during {change.action} of SLO {change.name!r} "
                f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                applied=list(applied_mutations),
                failed_name=change.name,
            ) from exc

    # Phase 3: Alerts CREATE / UPDATE / DISABLE (plus newly-unblocked SLO alerts!)
    for idx, change in enumerate(plan.changes):
        if change.action == "PENDING":
            resolved_id = created_slo_ids.get(change.slo_name)
            if resolved_id:
                payload = copy.deepcopy(change.payload)
                payload["sloThreshold"]["sloDefinition"]["sloId"] = resolved_id
                try:
                    if change.alert_id:
                        updated = backend.replace_alert(change.alert_id, payload)
                        outcome.changes[idx].action = "UPDATE"
                        outcome.changes[idx].alert_id = updated.id or change.alert_id
                        outcome.changes[idx].detail = f"linked to newly created SLO {resolved_id}"
                        line = f"UPDATED  {change.name} (id={updated.id or change.alert_id})"
                    else:
                        created = backend.create_alert(payload)
                        outcome.changes[idx].action = "CREATE"
                        outcome.changes[idx].alert_id = created.id
                        outcome.changes[idx].detail = f"linked to newly created SLO {resolved_id}"
                        line = f"CREATED  {change.name} (id={created.id})"
                    results.append(line)
                    applied_mutations.append(line)
                except Exception as exc:
                    raise PartialApplyError(
                        f"failed during CREATE of SLO alert {change.name!r} "
                        f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                        applied=list(applied_mutations),
                        failed_name=change.name,
                    ) from exc
            else:
                reason = (
                    f"SLO {change.slo_name!r} deferred until metrics report data"
                    if change.slo_name in deferred_slos
                    else change.detail
                )
                outcome.changes[idx].detail = reason
                results.append(f"PENDING  {change.name} — {reason}")
            continue

        # Defer CREATE/UPDATE of alerts whose parent SLO reset was deferred so they do not
        # go live against the old SLO revision.
        if change.action in ("CREATE", "UPDATE") and change.slo_name and change.slo_name in deferred_slos:
            reason = f"deferred until SLO {change.slo_name!r} reset completes"
            outcome.changes[idx].action = "PENDING"
            outcome.changes[idx].detail = reason
            results.append(f"PENDING  {change.name} — {reason}")
            continue

        if change.action not in ("CREATE", "UPDATE", "DISABLE"):
            continue
        try:
            if change.action == "CREATE":
                created = backend.create_alert(change.payload)
                outcome.changes[idx].alert_id = created.id
                line = f"CREATED  {change.name} (id={created.id})"
            elif change.action == "UPDATE":
                updated = backend.replace_alert(change.alert_id, change.payload)
                line = f"UPDATED  {change.name} (id={updated.id or change.alert_id})"
            else:
                backend.replace_alert(change.alert_id, change.payload)
                line = f"DISABLED {change.name} (id={change.alert_id})"
            results.append(line)
            applied_mutations.append(line)
        except Exception as exc:
            raise PartialApplyError(
                f"failed during {change.action} of {change.name!r} "
                f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                applied=list(applied_mutations),
                failed_name=change.name,
            ) from exc

    # Phase 4: Explicit orphan deletes (SLOs first, then E2M rules)
    for change in plan.slo_changes:
        if change.action != "DELETE":
            continue
        if slo_backend is None:
            raise PartialApplyError(
                f"SLO backend required to DELETE {change.name!r}",
                applied=list(applied_mutations),
                failed_name=change.name,
            )
        try:
            slo_backend.delete_slo(change.alert_id)
            line = f"DELETED  [SLO] {change.name} (id={change.alert_id})"
            results.append(line)
            applied_mutations.append(line)
        except Exception as exc:
            raise PartialApplyError(
                f"failed during DELETE of SLO {change.name!r} "
                f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                applied=list(applied_mutations),
                failed_name=change.name,
            ) from exc

    for change in plan.e2m_changes:
        if change.action != "DELETE":
            continue
        if e2m_backend is None:
            raise PartialApplyError(
                f"Events2Metrics backend required to DELETE {change.name!r}",
                applied=list(applied_mutations),
                failed_name=change.name,
            )
        try:
            e2m_backend.delete_e2m(change.alert_id)
            line = f"DELETED  [E2M] {change.name} (id={change.alert_id})"
            results.append(line)
            applied_mutations.append(line)
        except Exception as exc:
            raise PartialApplyError(
                f"failed during DELETE of E2M {change.name!r} "
                f"({len(applied_mutations)} prior change(s) succeeded): {exc}",
                applied=list(applied_mutations),
                failed_name=change.name,
            ) from exc

    return ApplyResult(lines=results, plan=outcome)


def apply_plan(
    plan: Plan,
    backend: AlertsBackend,
    *,
    e2m_backend: E2MBackend | None = None,
    slo_backend: SLOBackend | None = None,
    max_auto_disable: int = 3,
    allow_mass_disable: bool = False,
    allow_slo_reset: bool = False,
    allow_orphan_delete: bool = False,
) -> list[str]:
    return execute_plan(
        plan,
        backend,
        e2m_backend=e2m_backend,
        slo_backend=slo_backend,
        max_auto_disable=max_auto_disable,
        allow_mass_disable=allow_mass_disable,
        allow_slo_reset=allow_slo_reset,
        allow_orphan_delete=allow_orphan_delete,
    ).lines


def _read_api_key(env_var: str, purpose: str) -> str:
    api_key = os.getenv(env_var, "").strip()
    if not api_key:
        print(f"{env_var} is not set ({purpose}).", file=sys.stderr)
        raise SystemExit(2)
    return api_key


def _resolve_domain(settings: ProviderSettings) -> str:
    return os.getenv(settings.domain_env, settings.domain).strip() or settings.domain


def _build_live_client(settings: ProviderSettings) -> CoralogixAlertsClient:
    api_key = _read_api_key(
        settings.api_key_env,
        "requires Coralogix alerts:ReadConfig / alerts:UpdateConfig permissions",
    )
    return CoralogixAlertsClient(
        api_key=api_key, domain=_resolve_domain(settings), api_key_env=settings.api_key_env
    )


def _build_slo_clients(
    settings: ProviderSettings,
) -> tuple[CoralogixE2MClient, CoralogixSLOsClient]:
    domain = _resolve_domain(settings)
    e2m_env = settings.slo.e2m_api_key_env or settings.api_key_env
    slo_env = settings.slo.slo_api_key_env or settings.api_key_env
    e2m_key = _read_api_key(
        e2m_env,
        "requires LOGS.EVENTS2METRICS:READCONFIG / LOGS.EVENTS2METRICS:UPDATECONFIG permissions",
    )
    slo_key = _read_api_key(
        slo_env,
        "requires SLO:READCONFIG / SLO:UPDATECONFIG permissions",
    )
    return (
        CoralogixE2MClient(api_key=e2m_key, domain=domain, api_key_env=e2m_env),
        CoralogixSLOsClient(api_key=slo_key, domain=domain, api_key_env=slo_env),
    )


def _needs_slo_apis(settings: ProviderSettings, rendered: RenderResult) -> bool:
    return bool(settings.slo.enabled or rendered.slos or rendered.e2ms or rendered.slo_alerts)


def run_render(config: Config, only_paths: list[str] | None = None) -> int:
    try:
        result = render_estate(config, only_paths)
    except SpecRenderError as exc:
        loc = f"{exc.spec_path}: " if exc.spec_path else ""
        print(f"montu render error: {loc}{exc}", file=sys.stderr)
        return 1
    if result.e2ms or result.slos or result.slo_alerts:
        payload: Any = {
            "events2metrics": [
                {"spec": item.spec_path, "e2m": item.create_params} for item in result.e2ms
            ],
            "slos": [
                {"spec": item.spec_path, "slo": item.properties} for item in result.slos
            ],
            "alerts": [
                {"spec": item.spec_path, "alertDefProperties": item.properties}
                for item in (*result.alerts, *result.slo_alerts)
            ],
        }
    else:
        payload = [
            {"spec": item.spec_path, "alertDefProperties": item.properties} for item in result.alerts
        ]
    print(json.dumps(payload, indent=2, sort_keys=True))
    return 0


def run_plan(
    config: Config, *, fail_on_drift: bool = False, prune_orphans: bool = False
) -> int:
    try:
        settings = ProviderSettings.from_config(config)
        rendered = render_estate(config)
    except SpecRenderError as exc:
        loc = f"{exc.spec_path}: " if exc.spec_path else ""
        print(f"montu plan error: {loc}{exc}", file=sys.stderr)
        return 1
    backend = _build_live_client(settings)
    use_slo = _needs_slo_apis(settings, rendered)
    e2m_client: CoralogixE2MClient | None = None
    slo_client: CoralogixSLOsClient | None = None
    if use_slo:
        e2m_client, slo_client = _build_slo_clients(settings)
    try:
        live_alerts = backend.list_alerts()
        live_e2ms = e2m_client.list_e2ms() if e2m_client is not None else None
        live_slos = slo_client.list_slos() if slo_client is not None else None
    except CoralogixPermissionError as exc:
        print(f"montu plan permission error: {exc}", file=sys.stderr)
        return 2

    plan = build_plan(
        rendered,
        live_alerts,
        live_e2ms=live_e2ms,
        live_slos=live_slos,
        managed_by_label=settings.managed_by_label,
        managed_by_values=settings.managed_by_values,
        prune_orphans=prune_orphans,
    )
    emit_plan_warnings(plan, max_auto_disable=settings.max_auto_disable)
    print(format_plan_text(plan))
    write_step_summary(format_plan_markdown(plan, mode="plan"))
    if plan.conflicts:
        return 1
    if fail_on_drift and plan.actionable:
        return DRIFT_EXIT_CODE
    return 0


def run_apply(
    config: Config,
    *,
    allow_mass_disable: bool = False,
    allow_slo_reset: bool = False,
    prune_orphans: bool = False,
) -> int:
    try:
        settings = ProviderSettings.from_config(config)
        rendered = render_estate(config)
    except SpecRenderError as exc:
        loc = f"{exc.spec_path}: " if exc.spec_path else ""
        print(f"montu apply error: {loc}{exc}", file=sys.stderr)
        return 1
    backend = _build_live_client(settings)
    use_slo = _needs_slo_apis(settings, rendered)
    e2m_client: CoralogixE2MClient | None = None
    slo_client: CoralogixSLOsClient | None = None
    if use_slo:
        e2m_client, slo_client = _build_slo_clients(settings)
    try:
        live_alerts = backend.list_alerts()
        live_e2ms = e2m_client.list_e2ms() if e2m_client is not None else None
        live_slos = slo_client.list_slos() if slo_client is not None else None
    except CoralogixPermissionError as exc:
        print(f"montu apply permission error: {exc}", file=sys.stderr)
        return 2

    plan = build_plan(
        rendered,
        live_alerts,
        live_e2ms=live_e2ms,
        live_slos=live_slos,
        managed_by_label=settings.managed_by_label,
        managed_by_values=settings.managed_by_values,
        prune_orphans=prune_orphans,
    )
    emit_plan_warnings(plan, max_auto_disable=settings.max_auto_disable)
    print(format_plan_text(plan, heading="Coralogix Alert Apply Plan"))
    if plan.conflicts:
        write_step_summary(format_plan_markdown(plan, mode="plan"))
        return 1
    try:
        result = execute_plan(
            plan,
            backend,
            e2m_backend=e2m_client,
            slo_backend=slo_client,
            max_auto_disable=settings.max_auto_disable,
            allow_mass_disable=allow_mass_disable,
            allow_slo_reset=allow_slo_reset,
            allow_orphan_delete=prune_orphans,
        )
    except PartialApplyError as exc:
        for line in exc.applied:
            print(f"  {line}")
        print(f"montu apply error: {exc}", file=sys.stderr)
        write_step_summary(format_partial_apply_markdown(exc, len(plan.actionable)))
        return 1
    for line in result.lines:
        print(f"  {line}")
    if not result.lines:
        print("  No changes needed — live Coralogix matches monitoring.yaml.")
    write_step_summary(format_plan_markdown(result.plan, mode="apply"))
    return 0
