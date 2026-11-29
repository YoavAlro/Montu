"""Config-driven Coralogix AlertDefs v3 renderer.

Reads profile, label, webhook, and kind-template rules from `montu.toml` (`[providers.coralogix]`,
`[profiles.<p>.providers.coralogix]`, `[profiles.<p>.kinds.<k>.providers.coralogix]`) and compiles
checked-in `monitoring.yaml` specs into deterministic `alertDefProperties` mappings.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import re
import string
from dataclasses import dataclass, field
from typing import Any

import yaml

from montu.config import Config, Profile
from montu.lint import Linter, format_slo_alert_name, format_slo_name
from montu.providers.coralogix.dataprime import (
    CompileError,
    SimpleLogFilter,
    SubsystemFilter,
    compile_filter_query,
    compile_ratio_query,
)
from montu.repo import discover, discover_all


class SpecRenderError(ValueError):
    """Raised when a spec cannot be rendered deterministically into Coralogix v3 JSON."""

    def __init__(self, message: str, *, spec_path: str = ""):
        super().__init__(message)
        self.spec_path = spec_path


NOTIFY_TRIGGERED_ONLY = "NOTIFY_ON_TRIGGERED_ONLY_UNSPECIFIED"
NOTIFY_TRIGGERED_AND_RESOLVED = "NOTIFY_ON_TRIGGERED_AND_RESOLVED"
SUBSYSTEM_OP_IS = "LOG_FILTER_OPERATION_TYPE_IS_OR_UNSPECIFIED"

LOGS_TIME_WINDOWS: dict[int, str] = {
    5: "LOGS_TIME_WINDOW_VALUE_MINUTES_5_OR_UNSPECIFIED",
    10: "LOGS_TIME_WINDOW_VALUE_MINUTES_10",
    15: "LOGS_TIME_WINDOW_VALUE_MINUTES_15",
    20: "LOGS_TIME_WINDOW_VALUE_MINUTES_20",
    30: "LOGS_TIME_WINDOW_VALUE_MINUTES_30",
    60: "LOGS_TIME_WINDOW_VALUE_HOUR_1",
    120: "LOGS_TIME_WINDOW_VALUE_HOURS_2",
    240: "LOGS_TIME_WINDOW_VALUE_HOURS_4",
    360: "LOGS_TIME_WINDOW_VALUE_HOURS_6",
    720: "LOGS_TIME_WINDOW_VALUE_HOURS_12",
    1440: "LOGS_TIME_WINDOW_VALUE_HOURS_24",
    2160: "LOGS_TIME_WINDOW_VALUE_HOURS_36",
}

MAX_WINDOW_MINUTES = max(LOGS_TIME_WINDOWS)

LOGS_RATIO_TIME_WINDOWS: dict[int, str] = {
    minutes: enum_name.replace("LOGS_TIME_WINDOW_VALUE_", "LOGS_RATIO_TIME_WINDOW_VALUE_")
    for minutes, enum_name in LOGS_TIME_WINDOWS.items()
    if minutes != 20
}

PRIORITIES: dict[str, str] = {
    "P1": "ALERT_DEF_PRIORITY_P1",
    "P2": "ALERT_DEF_PRIORITY_P2",
    "P3": "ALERT_DEF_PRIORITY_P3",
    "P4": "ALERT_DEF_PRIORITY_P4",
    "P5": "ALERT_DEF_PRIORITY_P5_OR_UNSPECIFIED",
}

DAYS_OF_WEEK: dict[str, str] = {
    "monday": "DAY_OF_WEEK_MONDAY_OR_UNSPECIFIED",
    "tuesday": "DAY_OF_WEEK_TUESDAY",
    "wednesday": "DAY_OF_WEEK_WEDNESDAY",
    "thursday": "DAY_OF_WEEK_THURSDAY",
    "friday": "DAY_OF_WEEK_FRIDAY",
    "saturday": "DAY_OF_WEEK_SATURDAY",
    "sunday": "DAY_OF_WEEK_SUNDAY",
}

TIME_RELATIVE_COMPARED_TO: dict[str, str] = {
    "previous_hour": "LOGS_TIME_RELATIVE_COMPARED_TO_PREVIOUS_HOUR_OR_UNSPECIFIED",
    "same_hour_yesterday": "LOGS_TIME_RELATIVE_COMPARED_TO_SAME_HOUR_YESTERDAY",
    "same_hour_last_week": "LOGS_TIME_RELATIVE_COMPARED_TO_SAME_HOUR_LAST_WEEK",
    "yesterday": "LOGS_TIME_RELATIVE_COMPARED_TO_YESTERDAY",
    "same_day_last_week": "LOGS_TIME_RELATIVE_COMPARED_TO_SAME_DAY_LAST_WEEK",
    "same_day_last_month": "LOGS_TIME_RELATIVE_COMPARED_TO_SAME_DAY_LAST_MONTH",
}

TIME_RELATIVE_WINDOWS: dict[str, int] = {
    "previous_hour": 60,
    "same_hour_yesterday": 60,
    "same_hour_last_week": 60,
    "yesterday": 1440,
    "same_day_last_week": 1440,
    "same_day_last_month": 1440,
}

ALLOWED_CONDITION_KEYS = frozenset(
    {"operator", "threshold", "window_minutes", "eval_every_minutes", "group_by", "ratio", "compared_to"}
)
ALLOWED_RATIO_KEYS = frozenset({"numerator", "denominator", "min_total"})

SLO_TIME_FRAMES: dict[str, str] = {
    "1d": "SLO_TIME_FRAME_1_DAY",
    "7d": "SLO_TIME_FRAME_7_DAYS",
    "14d": "SLO_TIME_FRAME_14_DAYS",
    "21d": "SLO_TIME_FRAME_21_DAYS",
    "28d": "SLO_TIME_FRAME_28_DAYS",
    "30d": "SLO_TIME_FRAME_30_DAYS",
    "calendar_month": "SLO_TIME_FRAME_CALENDAR_MONTH",
}

SLO_WINDOW_SLICE_ENUMS: dict[str, str] = {
    "1m": "WINDOW_SLO_WINDOW_1_MINUTE",
    "5m": "WINDOW_SLO_WINDOW_5_MINUTES",
}

SLO_COMPARISON_OPERATORS: dict[str, str] = {
    "greater_than": "COMPARISON_OPERATOR_GREATER_THAN",
    "greater_than_or_equals": "COMPARISON_OPERATOR_GREATER_THAN_OR_EQUALS",
    "less_than": "COMPARISON_OPERATOR_LESS_THAN",
    "less_than_or_equals": "COMPARISON_OPERATOR_LESS_THAN_OR_EQUALS",
}

SLO_MISSING_DATA_STRATEGIES: dict[str, str] = {
    "uncounted": "MISSING_DATA_STRATEGY_UNCOUNTED",
    "good": "MISSING_DATA_STRATEGY_GOOD",
    "bad": "MISSING_DATA_STRATEGY_BAD",
}

_PRIORITY_RANK: dict[str, int] = {"P1": 1, "P2": 2, "P3": 3, "P4": 4, "P5": 5}
_E2M_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")
_E2M_TARGET_LABEL_RE = re.compile(r"^[A-Za-z0-9_/-]+$")
_E2M_LABEL_MAX_LEN = 255
_E2M_NAME_MAX_LEN = 255
_WHOLE_HOURS_RE = re.compile(r"^([1-9]\d*)h$")
DEFAULT_SLO_PROMQL_TEMPLATE = "sum(sum_over_time({metric}[1m]))"
DEFAULT_SLO_WINDOW_PROMQL_TEMPLATE = "sum(sum_over_time({metric}[1m]))"
DEFAULT_E2M_PERMUTATIONS_LIMIT = 100

_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_PROMQL_REGEX_META = re.compile(r"([.+*?^$()\[\]{}|\\])")
_PARAGRAPH_SPLIT_RE = re.compile(r"\n\s*\n")


def pending_slo_id(slo_name: str) -> str:
    """Deterministic placeholder sloId used before a live SLO exists."""
    return f"<pending-slo-id:{slo_name}>"


def sanitize_e2m_name(raw: str) -> str:
    """Convert an arbitrary SLO name into a deterministic Prometheus-safe E2M metric prefix."""
    cleaned = _E2M_NON_ALNUM_RE.sub("_", raw.lower()).strip("_")
    if not cleaned:
        cleaned = "slo"
    if not cleaned[0].isalpha():
        cleaned = f"slo_{cleaned}"
    return cleaned


@dataclass(frozen=True)
class SloProviderSettings:
    enabled: bool = False
    promql_template: str = DEFAULT_SLO_PROMQL_TEMPLATE
    window_promql_template: str = DEFAULT_SLO_WINDOW_PROMQL_TEMPLATE
    e2m_permutations_limit: int = DEFAULT_E2M_PERMUTATIONS_LIMIT
    e2m_name_template: str = ""
    error_budget_threshold_scale: float = 1.0
    sli_schema: str = "legacy"
    slo_api_key_env: str = ""
    e2m_api_key_env: str = ""

    @classmethod
    def from_raw(cls, raw_slo: Any, default_api_key_env: str) -> SloProviderSettings:
        if raw_slo is None:
            return cls(
                enabled=False,
                slo_api_key_env=default_api_key_env,
                e2m_api_key_env=default_api_key_env,
            )
        if not isinstance(raw_slo, dict):
            raise SpecRenderError("[providers.coralogix.slo] must be a table")
        limit = raw_slo.get("e2m_permutations_limit", DEFAULT_E2M_PERMUTATIONS_LIMIT)
        if not isinstance(limit, int) or isinstance(limit, bool) or not (1 <= limit <= 10_000_000):
            raise SpecRenderError(
                f"[providers.coralogix.slo] e2m_permutations_limit must be an integer in 1..10000000, got {limit!r}"
            )
        scale = raw_slo.get("error_budget_threshold_scale", 1.0)
        if not isinstance(scale, (int, float)) or isinstance(scale, bool) or scale <= 0:
            raise SpecRenderError(
                f"[providers.coralogix.slo] error_budget_threshold_scale must be > 0, got {scale!r}"
            )
        sli_schema = str(raw_slo.get("sli_schema") or "legacy").strip()
        if sli_schema not in ("legacy", "sli_definition"):
            raise SpecRenderError(
                f"[providers.coralogix.slo] sli_schema must be 'legacy' or 'sli_definition', got {sli_schema!r}"
            )
        return cls(
            enabled=bool(raw_slo.get("enabled", True)),
            promql_template=str(raw_slo.get("promql_template") or DEFAULT_SLO_PROMQL_TEMPLATE),
            window_promql_template=str(
                raw_slo.get("window_promql_template") or DEFAULT_SLO_WINDOW_PROMQL_TEMPLATE
            ),
            e2m_permutations_limit=limit,
            e2m_name_template=str(raw_slo.get("e2m_name_template") or ""),
            error_budget_threshold_scale=float(scale),
            sli_schema=sli_schema,
            slo_api_key_env=str(raw_slo.get("slo_api_key_env") or default_api_key_env),
            e2m_api_key_env=str(raw_slo.get("e2m_api_key_env") or default_api_key_env),
        )


@dataclass(frozen=True)
class ProviderSettings:
    domain: str
    api_key_env: str
    domain_env: str
    managed_by_label: str
    managed_by_values: frozenset[str]
    max_auto_disable: int
    default_incident_minutes: int
    default_renotify_minutes: int
    webhooks: dict[str, int]
    slo: SloProviderSettings = field(default_factory=SloProviderSettings)

    @classmethod
    def from_config(cls, config: Config) -> ProviderSettings:
        raw = config.providers.get("coralogix")
        if not isinstance(raw, dict):
            raise SpecRenderError("montu.toml defines no [providers.coralogix]")
        domain = str(raw.get("domain") or "").strip()
        if not domain:
            raise SpecRenderError("[providers.coralogix] requires non-empty `domain`")
        managed_by = str(raw.get("managed_by_label") or "monitoring-yaml").strip()
        legacy = [str(item) for item in (raw.get("legacy_managed_by_labels") or [])]
        raw_webhooks = raw.get("webhooks") or {}
        if not isinstance(raw_webhooks, dict):
            raise SpecRenderError("[providers.coralogix.webhooks] must be a table")
        webhooks: dict[str, int] = {}
        for ch, wh_id in raw_webhooks.items():
            if not isinstance(wh_id, int) or isinstance(wh_id, bool):
                raise SpecRenderError(
                    f"[providers.coralogix.webhooks] {ch!r} must be an integer webhook externalId"
                )
            webhooks[str(ch)] = wh_id
        api_key_env = str(raw.get("api_key_env") or "CORALOGIX_ALERTS_API_KEY")
        return cls(
            domain=domain,
            api_key_env=api_key_env,
            domain_env=str(raw.get("domain_env") or "CORALOGIX_DOMAIN"),
            managed_by_label=managed_by,
            managed_by_values=frozenset({managed_by, *legacy}),
            max_auto_disable=int(raw.get("max_auto_disable", 3)),
            default_incident_minutes=int(raw.get("default_incident_minutes", 10)),
            default_renotify_minutes=int(raw.get("default_renotify_minutes", 60)),
            webhooks=webhooks,
            slo=SloProviderSettings.from_raw(raw.get("slo"), api_key_env),
        )


@dataclass(frozen=True)
class RenderedAlert:
    name: str
    spec_path: str
    profile: str
    kind: str
    properties: dict[str, Any]


@dataclass(frozen=True)
class RenderedE2M:
    name: str
    slo_name: str
    stream: str
    spec_path: str
    profile: str
    create_params: dict[str, Any]


@dataclass(frozen=True)
class RenderedSLO:
    name: str
    slo_key: str
    spec_path: str
    profile: str
    e2m_names: tuple[str, ...]
    properties: dict[str, Any]


@dataclass(frozen=True)
class RenderedSLOAlert:
    name: str
    slo_name: str
    spec_path: str
    profile: str
    alert_kind: str
    properties: dict[str, Any]


@dataclass(frozen=True)
class SkippedAlert:
    name: str
    spec_path: str
    reason: str


@dataclass(frozen=True)
class RenderResult:
    alerts: list[RenderedAlert]
    skipped: list[SkippedAlert]
    e2ms: list[RenderedE2M] = field(default_factory=list)
    slos: list[RenderedSLO] = field(default_factory=list)
    slo_alerts: list[RenderedSLOAlert] = field(default_factory=list)


@dataclass(frozen=True)
class CountCondition:
    condition_type: str
    threshold: int | float


@dataclass(frozen=True)
class _AlertContext:
    ctx: str
    spec_path: str
    config: Config
    profile: Profile
    app: dict[str, Any]
    env: str
    alert_name: str
    description: str
    enabled: bool
    priority_enum: str
    subsystem: str
    labels: dict[str, str]
    webhook_id: int
    incident_minutes: int
    renotify_minutes: int
    notify_on_enum: str
    active_on: dict[str, Any] | None


def render_estate(config: Config, only_paths: list[str] | None = None) -> RenderResult:
    """Render every discovered spec (or `only_paths`) and verify cross-spec name uniqueness."""
    settings = ProviderSettings.from_config(config)
    requested = set(only_paths) if only_paths else None
    rendered: list[RenderedAlert] = []
    skipped: list[SkippedAlert] = []
    e2ms: list[RenderedE2M] = []
    slos: list[RenderedSLO] = []
    slo_alerts: list[RenderedSLOAlert] = []
    seen_names: dict[str, str] = {}
    seen_slo_names: dict[str, str] = {}
    seen_e2m_names: dict[str, str] = {}
    matched: set[str] = set()

    linter = Linter(config)
    schema_seen: dict[str, str] = {}
    schema_seen_slos: dict[str, str] = {}

    for profile in config.profiles.values():
        if requested is None:
            for glob_pat in profile.spec_globs:
                if not discover(config.root, glob_pat):
                    raise SpecRenderError(
                        f"profile {profile.name!r} spec_glob {glob_pat!r} matched 0 files"
                    )
        hits = discover_all(config.root, profile.spec_globs)
        for rel in hits:
            if requested is not None and rel not in requested:
                continue
            matched.add(rel)
            abs_path = os.path.join(config.root, rel)
            try:
                with open(abs_path, encoding="utf-8") as handle:
                    spec = yaml.safe_load(handle)
            except (OSError, yaml.YAMLError) as exc:
                raise SpecRenderError(f"invalid YAML: {exc}", spec_path=rel) from exc
            if not isinstance(spec, dict):
                raise SpecRenderError("top-level YAML must be a mapping", spec_path=rel)
            raw_app = spec.get("app")
            app_dict = raw_app if isinstance(raw_app, dict) else {}
            schema_errors = [
                f
                for f in linter.check_spec_schema(
                    spec, raw_app, app_dict, rel, profile, schema_seen, schema_seen_slos
                )
                if f.is_error
            ]
            if schema_errors:
                first = schema_errors[0]
                raise SpecRenderError(f"{first.code}: {first.message}", spec_path=rel)
            spec_res = render_spec(
                spec, config=config, profile=profile, settings=settings, spec_path=rel
            )
            for item in spec_res.alerts:
                _record_unique(item.name, rel, seen_names, kind="alert")
                rendered.append(item)
            for skip_item in spec_res.skipped:
                _record_unique(skip_item.name, rel, seen_names, kind="alert")
                skipped.append(skip_item)
            for e2m_item in spec_res.e2ms:
                _record_unique(e2m_item.name, rel, seen_e2m_names, kind="Events2Metrics rule")
                e2ms.append(e2m_item)
            for slo_item in spec_res.slos:
                _record_unique(slo_item.name, rel, seen_slo_names, kind="SLO")
                slos.append(slo_item)
            for slo_alert_item in spec_res.slo_alerts:
                _record_unique(slo_alert_item.name, rel, seen_names, kind="alert")
                slo_alerts.append(slo_alert_item)

    if requested is not None:
        unmatched = sorted(requested - matched)
        if unmatched:
            raise SpecRenderError(
                f"path(s) did not match any montu.toml profile spec_glob: {unmatched}",
                spec_path=unmatched[0],
            )
    return RenderResult(
        alerts=rendered,
        skipped=skipped,
        e2ms=e2ms,
        slos=slos,
        slo_alerts=slo_alerts,
    )


def _record_unique(
    name: str, spec_path: str, seen_names: dict[str, str], *, kind: str = "alert"
) -> None:
    prev = seen_names.get(name)
    if prev is not None:
        raise SpecRenderError(
            f"duplicate {kind} name {name!r} in {spec_path} and {prev}", spec_path=spec_path
        )
    seen_names[name] = spec_path


def render_spec(
    spec: dict[str, Any],
    *,
    config: Config,
    profile: Profile,
    settings: ProviderSettings,
    spec_path: str,
) -> RenderResult:
    env = spec.get("env")
    if env != config.env:
        raise SpecRenderError(f"refusing env={env!r}; expected {config.env!r}", spec_path=spec_path)

    app = spec.get("app")
    if not isinstance(app, dict):
        raise SpecRenderError("app must be a mapping", spec_path=spec_path)
    owner_id = app.get(config.id_field)
    base_unit = app.get(config.unit_field)
    if not isinstance(owner_id, str) or not owner_id or not isinstance(base_unit, str) or not base_unit:
        raise SpecRenderError(
            f"app.{config.id_field} and app.{config.unit_field} are required strings",
            spec_path=spec_path,
        )

    raw_alerts = spec.get("alerts") or []
    raw_slos = spec.get("slos") or []
    needs_webhook = bool(raw_alerts) or any(
        isinstance(s, dict) and bool(s.get("alerts")) for s in raw_slos
    )
    channel = (spec.get("slack_channel") or "").strip() if isinstance(spec.get("slack_channel"), str) else ""
    webhook_id: int | None = None
    if channel:
        webhook_id = settings.webhooks.get(channel)
        if webhook_id is None:
            raise SpecRenderError(
                f"unknown slack_channel {channel!r}; add its Coralogix outbound webhook externalId "
                "to [providers.coralogix.webhooks] in montu.toml",
                spec_path=spec_path,
            )
    elif needs_webhook:
        raise SpecRenderError(
            "slack_channel is empty; cannot render alerts without a webhook", spec_path=spec_path
        )

    spec_incident_min = _optional_positive_int(
        spec.get("incident_minutes"),
        "incident_minutes",
        spec_path,
        settings.default_incident_minutes,
        spec_path=spec_path,
    )
    spec_renotify_min = _optional_positive_int(
        spec.get("renotify_minutes"),
        "renotify_minutes",
        spec_path,
        settings.default_renotify_minutes,
        spec_path=spec_path,
    )

    labels = _build_labels(profile, settings, app, env, spec_path)
    out: list[RenderedAlert] = []
    skipped: list[SkippedAlert] = []

    for idx, entry in enumerate(raw_alerts):
        if not isinstance(entry, dict):
            raise SpecRenderError(f"alerts[{idx}] must be a mapping", spec_path=spec_path)
        kind = str(entry.get("kind") or "")
        declared = profile.kinds.get(kind)
        if kind != "custom" and declared is None:
            raise SpecRenderError(
                f"alerts[{idx}]: unsupported alert kind {kind!r} for profile {profile.name!r}",
                spec_path=spec_path,
            )
        cx_kind = (declared.providers.get("coralogix") if declared else None) or {}
        archetype = str(cx_kind.get("type") or ("custom" if kind == "custom" else ""))
        if not archetype:
            raise SpecRenderError(
                f"alerts[{idx}] ({kind}): missing [profiles.{profile.name}.kinds.{kind}.providers.coralogix] type",
                spec_path=spec_path,
            )

        suffix = entry.get("name") if kind == "custom" else kind
        if not isinstance(suffix, str) or not suffix.strip():
            raise SpecRenderError(f"alerts[{idx}] missing alert name/kind", spec_path=spec_path)
        alert_name = _format_alert_name(config, profile, app, suffix.strip(), env, spec_path)

        skip_fields = cx_kind.get("skip_when_empty") or []
        if skip_fields and any(not entry.get(f) for f in skip_fields):
            skipped.append(
                SkippedAlert(
                    name=alert_name,
                    spec_path=spec_path,
                    reason=f"{'/'.join(skip_fields)} empty (discovery pending)",
                )
            )
            continue

        assert webhook_id is not None
        actx = _build_alert_context(
            entry,
            idx=idx,
            spec_path=spec_path,
            config=config,
            profile=profile,
            app=app,
            env=env,
            alert_name=alert_name,
            base_subsystem=base_unit,
            labels=labels,
            webhook_id=webhook_id,
            default_incident_min=spec_incident_min,
            default_renotify_min=spec_renotify_min,
        )
        props = _dispatch_archetype(archetype, cx_kind, entry, actx)
        out.append(
            RenderedAlert(
                name=alert_name,
                spec_path=spec_path,
                profile=profile.name,
                kind=kind,
                properties=props,
            )
        )

    e2ms, slos, slo_alerts = _render_slos(
        raw_slos,
        config=config,
        profile=profile,
        settings=settings,
        app=app,
        env=env,
        base_unit=base_unit,
        labels=labels,
        webhook_id=webhook_id,
        default_incident_min=spec_incident_min,
        default_renotify_min=spec_renotify_min,
        spec_path=spec_path,
    )

    return RenderResult(
        alerts=out,
        skipped=skipped,
        e2ms=e2ms,
        slos=slos,
        slo_alerts=slo_alerts,
    )


def _dispatch_archetype(
    archetype: str, cx_kind: dict[str, Any], entry: dict[str, Any], actx: _AlertContext
) -> dict[str, Any]:
    if archetype == "custom":
        return _render_custom(entry, actx)
    if archetype == "logs_anomaly":
        return _render_logs_anomaly(cx_kind, entry, actx)
    if archetype == "logs_threshold":
        return _render_logs_threshold_kind(cx_kind, entry, actx)
    if archetype == "logs_ratio":
        return _render_logs_ratio_kind(cx_kind, entry, actx)
    if archetype == "metric_promql":
        return _render_metric_promql_kind(cx_kind, entry, actx)
    raise SpecRenderError(
        f"{actx.ctx}: unknown Coralogix kind archetype {archetype!r}", spec_path=actx.spec_path
    )


def _build_alert_context(
    entry: dict[str, Any],
    *,
    idx: int,
    spec_path: str,
    config: Config,
    profile: Profile,
    app: dict[str, Any],
    env: str,
    alert_name: str,
    base_subsystem: str,
    labels: dict[str, str],
    webhook_id: int,
    default_incident_min: int,
    default_renotify_min: int,
) -> _AlertContext:
    ctx = f"{spec_path} alerts[{idx}] ({alert_name})"
    enabled = _parse_enabled(entry, ctx, spec_path)
    incident_min = _optional_positive_int(
        entry.get("incident_minutes"),
        "incident_minutes",
        ctx,
        default_incident_min,
        spec_path=spec_path,
    )
    renotify_min = _optional_positive_int(
        entry.get("renotify_minutes"),
        "renotify_minutes",
        ctx,
        default_renotify_min,
        spec_path=spec_path,
    )
    notify_resolved = entry.get("notify_on_resolved", False)
    if not isinstance(notify_resolved, bool):
        raise SpecRenderError(f"{ctx}: notify_on_resolved must be a boolean", spec_path=spec_path)
    return _AlertContext(
        ctx=ctx,
        spec_path=spec_path,
        config=config,
        profile=profile,
        app=app,
        env=env,
        alert_name=alert_name,
        description=_clean_description(entry),
        enabled=enabled,
        priority_enum=_priority_enum(entry.get("priority"), ctx, spec_path),
        subsystem=str(entry.get(config.unit_field) or base_subsystem),
        labels=labels,
        webhook_id=webhook_id,
        incident_minutes=incident_min,
        renotify_minutes=renotify_min,
        notify_on_enum=NOTIFY_TRIGGERED_AND_RESOLVED if notify_resolved else NOTIFY_TRIGGERED_ONLY,
        active_on=_parse_active_hours(entry.get("active_hours"), ctx, spec_path),
    )


def _parse_enabled(entry: dict[str, Any], ctx: str, spec_path: str) -> bool:
    raw = entry.get("enabled", True)
    if not isinstance(raw, bool):
        raise SpecRenderError(f"{ctx}: enabled must be a boolean, got {raw!r}", spec_path=spec_path)
    if not raw:
        reason = entry.get("disabled_reason")
        if not isinstance(reason, str) or not reason.strip():
            raise SpecRenderError(
                f"{ctx}: enabled=false requires a non-empty disabled_reason", spec_path=spec_path
            )
    return raw


def _build_labels(
    profile: Profile, settings: ProviderSettings, app: dict[str, Any], env: str, spec_path: str
) -> dict[str, str]:
    prof_cx = profile.providers.get("coralogix") or {}
    label_templates = prof_cx.get("labels") or {}
    out: dict[str, str] = {"managed_by": settings.managed_by_label}
    ctx_vars = {**app, "env": env}
    for key, tmpl in label_templates.items():
        try:
            out[str(key)] = str(tmpl).format(**ctx_vars)
        except KeyError as exc:
            raise SpecRenderError(
                f"missing app field {exc} required by profile {profile.name!r} label {key!r}",
                spec_path=spec_path,
            ) from exc
    return out


def _format_alert_name(
    config: Config, profile: Profile, app: dict[str, Any], suffix: str, env: str, spec_path: str
) -> str:
    if not profile.name_template:
        raise SpecRenderError(
            f"profile {profile.name!r} requires `name_template` to render Coralogix alert names",
            spec_path=spec_path,
        )
    try:
        head = profile.name_template.format(**app, alert=suffix, env=env)
    except KeyError as exc:
        raise SpecRenderError(
            f"missing app field {exc} required by profile {profile.name!r} name_template",
            spec_path=spec_path,
        ) from exc
    if "{env}" not in profile.name_template and env != config.env:
        return f"{head} · {env}"
    return head


def _priority_enum(raw: Any, ctx: str, spec_path: str) -> str:
    val = str(raw or "")
    if val not in PRIORITIES:
        raise SpecRenderError(f"{ctx}: invalid priority {raw!r} (expected P1..P5)", spec_path=spec_path)
    return PRIORITIES[val]


def _check_positive_int(
    val: Any, field_name: str, ctx: str, *, spec_path: str, maximum: int | None = None
) -> int:
    if not isinstance(val, int) or isinstance(val, bool) or val < 1:
        raise SpecRenderError(
            f"{ctx}: {field_name} must be a positive integer, got {val!r}", spec_path=spec_path
        )
    if maximum is not None and val > maximum:
        raise SpecRenderError(
            f"{ctx}: {field_name} ({val}) must not exceed {maximum}", spec_path=spec_path
        )
    return val


def _optional_positive_int(
    val: Any, field_name: str, ctx: str, default: int, *, spec_path: str
) -> int:
    return default if val is None else _check_positive_int(val, field_name, ctx, spec_path=spec_path)


def _check_number(val: Any, field_name: str, ctx: str, *, spec_path: str) -> int | float:
    if not isinstance(val, (int, float)) or isinstance(val, bool) or not math.isfinite(val):
        raise SpecRenderError(
            f"{ctx}: {field_name} must be a finite number, got {val!r}", spec_path=spec_path
        )
    return val


def _logs_window(minutes: Any, ctx: str, *, spec_path: str, ratio: bool = False) -> str:
    win = _check_positive_int(minutes, "window_minutes", ctx, spec_path=spec_path)
    table = LOGS_RATIO_TIME_WINDOWS if ratio else LOGS_TIME_WINDOWS
    if win not in table:
        raise SpecRenderError(
            f"{ctx}: window_minutes={win} is not a valid Coralogix preset {sorted(table)}",
            spec_path=spec_path,
        )
    return table[win]


def _parse_active_hours(raw: Any, ctx: str, spec_path: str) -> dict[str, Any] | None:
    if raw is None:
        return None
    if not isinstance(raw, dict):
        raise SpecRenderError(f"{ctx}: active_hours must be a mapping or null", spec_path=spec_path)
    unknown = set(raw) - {"days", "start", "end"}
    if unknown:
        raise SpecRenderError(
            f"{ctx}: unknown key(s) in active_hours: {sorted(unknown)} (times are always UTC)",
            spec_path=spec_path,
        )
    days_raw = raw.get("days")
    if not isinstance(days_raw, list) or not days_raw:
        raise SpecRenderError(f"{ctx}: active_hours.days must be a non-empty list", spec_path=spec_path)
    days = []
    for day in days_raw:
        key = str(day).lower()
        if key not in DAYS_OF_WEEK:
            raise SpecRenderError(
                f"{ctx}: invalid day {day!r} in active_hours.days", spec_path=spec_path
            )
        days.append(DAYS_OF_WEEK[key])

    start_m = _HHMM_RE.match(str(raw.get("start") or ""))
    end_m = _HHMM_RE.match(str(raw.get("end") or ""))
    if not start_m or not end_m:
        raise SpecRenderError(
            f"{ctx}: active_hours start/end must be HH:MM (00:00..23:59)", spec_path=spec_path
        )
    return {
        "dayOfWeek": days,
        "startTime": {"hours": int(start_m.group(1)), "minutes": int(start_m.group(2))},
        "endTime": {"hours": int(end_m.group(1)), "minutes": int(end_m.group(2))},
    }


def _clean_description(entry: dict[str, Any]) -> str:
    raw_rb = entry.get("runbook")
    runbook = raw_rb.strip() if isinstance(raw_rb, str) else ""
    if not runbook:
        raw_desc = entry.get("description")
        return raw_desc.strip() if isinstance(raw_desc, str) else ""
    paragraphs = [
        " ".join(line.strip() for line in para.splitlines() if line.strip())
        for para in _PARAGRAPH_SPLIT_RE.split(runbook)
    ]
    return "\n\n".join(para for para in paragraphs if para)


def _base_props(
    actx: _AlertContext,
    *,
    alert_type: str,
    group_by_keys: list[str] | None = None,
    notif_group_by_keys: list[str] | None = None,
) -> dict[str, Any]:
    gb = list(group_by_keys or [])
    ng_gb = list(notif_group_by_keys) if notif_group_by_keys is not None else list(gb)
    props: dict[str, Any] = {
        "name": actx.alert_name,
        "description": actx.description,
        "enabled": actx.enabled,
        "priority": actx.priority_enum,
        "type": alert_type,
        "groupByKeys": gb,
        "incidentsSettings": {
            "minutes": actx.incident_minutes,
            "notifyOn": actx.notify_on_enum,
        },
        "notificationGroup": {
            "groupByKeys": ng_gb,
            "webhooks": [
                {
                    "minutes": actx.renotify_minutes,
                    "notifyOn": actx.notify_on_enum,
                    "integration": {"integrationId": actx.webhook_id},
                }
            ],
            "destinations": [],
        },
        "entityLabels": dict(actx.labels),
        "phantomMode": False,
    }
    if actx.active_on is not None:
        props["activeOn"] = actx.active_on
    return props


def _single_subsystem(subsystem: str) -> tuple[SubsystemFilter, ...]:
    return (SubsystemFilter(value=subsystem, operation=SUBSYSTEM_OP_IS),)


def _template_vars(actx: _AlertContext) -> dict[str, Any]:
    return {
        **actx.app,
        "env": actx.env,
        actx.config.unit_field: actx.subsystem,
        "unit": actx.subsystem,
    }


def _compile_kind_filter(cx_kind: dict[str, Any], actx: _AlertContext, *, prefix: str = "") -> SimpleLogFilter:
    dp_key = f"{prefix}dataprime" if prefix else "dataprime"
    lucene_key = f"{prefix}lucene" if prefix else "lucene"
    vars_map = _template_vars(actx)
    if cx_kind.get(dp_key):
        rendered_dp = str(cx_kind[dp_key]).format(**vars_map)
        try:
            return compile_filter_query(rendered_dp)
        except CompileError as exc:
            raise SpecRenderError(
                f"{actx.ctx}: DataPrime template compile error: {exc}", spec_path=actx.spec_path
            ) from exc
    if cx_kind.get(lucene_key) is not None:
        rendered_lucene = str(cx_kind[lucene_key]).format(**vars_map)
        return SimpleLogFilter(
            lucene_query=rendered_lucene,
            subsystems=_single_subsystem(actx.subsystem),
        )
    raise SpecRenderError(
        f"{actx.ctx}: Coralogix kind config requires {dp_key!r} or {lucene_key!r}",
        spec_path=actx.spec_path,
    )


def _render_logs_anomaly(
    cx_kind: dict[str, Any], entry: dict[str, Any], actx: _AlertContext
) -> dict[str, Any]:
    win = _logs_window(entry.get("window_minutes"), actx.ctx, spec_path=actx.spec_path)
    dev = _check_number(entry.get("deviation_pct"), "deviation_pct", actx.ctx, spec_path=actx.spec_path)
    min_thr = _check_number(entry.get("min_threshold"), "min_threshold", actx.ctx, spec_path=actx.spec_path)
    log_filter = _compile_kind_filter(cx_kind, actx)
    props = _base_props(actx, alert_type="ALERT_DEF_TYPE_LOGS_ANOMALY")
    props["logsAnomaly"] = {
        "logsFilter": log_filter.to_coralogix(),
        "rules": [
            {
                "condition": {
                    "minimumThreshold": min_thr,
                    "timeWindow": {"logsTimeWindowSpecificValue": win},
                    "conditionType": "LOGS_ANOMALY_CONDITION_TYPE_MORE_THAN_USUAL_OR_UNSPECIFIED",
                }
            }
        ],
        "notificationPayloadFilter": [],
        "anomalyAlertSettings": {"percentageOfDeviation": dev},
    }
    return props


def _render_logs_ratio_kind(
    cx_kind: dict[str, Any], entry: dict[str, Any], actx: _AlertContext
) -> dict[str, Any]:
    win_min = _check_positive_int(entry.get("window_minutes"), "window_minutes", actx.ctx, spec_path=actx.spec_path)
    win = _logs_window(win_min, actx.ctx, spec_path=actx.spec_path, ratio=True)
    if entry.get("eval_every_minutes") is not None:
        _check_positive_int(
            entry.get("eval_every_minutes"),
            "eval_every_minutes",
            actx.ctx,
            spec_path=actx.spec_path,
            maximum=win_min,
        )
    thr_field = str(cx_kind.get("threshold_field") or "threshold")
    scale = float(cx_kind.get("threshold_scale", 1.0))
    raw_thr = _check_number(entry.get(thr_field), thr_field, actx.ctx, spec_path=actx.spec_path)
    scaled_thr = round(raw_thr * scale, 6)
    if scaled_thr <= 0 or scaled_thr > 1:
        raise SpecRenderError(
            f"{actx.ctx}: scaled ratio threshold must be in (0, 1], got {scaled_thr!r}",
            spec_path=actx.spec_path,
        )
    operator = str(cx_kind.get("operator") or "more_than")
    cond_type = (
        "LOGS_RATIO_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED"
        if operator == "more_than"
        else "LOGS_RATIO_CONDITION_TYPE_LESS_THAN"
    )
    num_filter = _compile_kind_filter(cx_kind, actx, prefix="numerator_")
    den_filter = _compile_kind_filter(cx_kind, actx, prefix="denominator_")
    props = _base_props(actx, alert_type="ALERT_DEF_TYPE_LOGS_RATIO_THRESHOLD")
    props["logsRatioThreshold"] = {
        "numerator": num_filter.to_coralogix(),
        "numeratorAlias": str(cx_kind.get("numerator_alias") or "numerator"),
        "denominator": den_filter.to_coralogix(),
        "denominatorAlias": str(cx_kind.get("denominator_alias") or "denominator"),
        "rules": [
            {
                "condition": {
                    "threshold": scaled_thr,
                    "timeWindow": {"logsRatioTimeWindowSpecificValue": win},
                    "conditionType": cond_type,
                },
                "override": {"priority": actx.priority_enum},
            }
        ],
        "notificationPayloadFilter": [],
        "groupByFor": "LOGS_RATIO_GROUP_BY_FOR_BOTH_OR_UNSPECIFIED",
        "ignoreInfinity": True,
    }
    return props


def _render_logs_threshold_kind(
    cx_kind: dict[str, Any], entry: dict[str, Any], actx: _AlertContext
) -> dict[str, Any]:
    win_min = _check_positive_int(entry.get("window_minutes"), "window_minutes", actx.ctx, spec_path=actx.spec_path)
    win = _logs_window(win_min, actx.ctx, spec_path=actx.spec_path)
    if entry.get("eval_every_minutes") is not None:
        _check_positive_int(
            entry.get("eval_every_minutes"),
            "eval_every_minutes",
            actx.ctx,
            spec_path=actx.spec_path,
            maximum=win_min,
        )
    thr = _check_number(entry.get("threshold"), "threshold", actx.ctx, spec_path=actx.spec_path)
    operator = str(cx_kind.get("operator") or "more_than")
    norm = _normalize_count_condition(operator, thr, actx.ctx, actx.spec_path)
    log_filter = _compile_kind_filter(cx_kind, actx)
    return _build_logs_threshold(
        actx,
        log_filter=log_filter,
        condition_type=norm.condition_type,
        threshold=norm.threshold,
        window_enum=win,
    )


def _render_metric_promql_kind(
    cx_kind: dict[str, Any], entry: dict[str, Any], actx: _AlertContext
) -> dict[str, Any]:
    metric_field = str(cx_kind.get("metric_field") or "metric")
    label_field = str(cx_kind.get("group_label_field") or "queue_label")
    metric = str(entry.get(metric_field) or "").strip()
    qlabel = str(entry.get(label_field) or "").strip()
    if not metric or not qlabel:
        raise SpecRenderError(
            f"{actx.ctx}: {metric_field} and {label_field} must be non-empty strings",
            spec_path=actx.spec_path,
        )
    thr = _check_number(entry.get("threshold"), "threshold", actx.ctx, spec_path=actx.spec_path)
    win_min = _check_positive_int(
        entry.get("window_minutes"),
        "window_minutes",
        actx.ctx,
        spec_path=actx.spec_path,
        maximum=MAX_WINDOW_MINUTES,
    )
    app_val_field = cx_kind.get("selector_value_from_app")
    if app_val_field:
        raw_val = actx.app.get(str(app_val_field))
        if not isinstance(raw_val, str) or not raw_val.strip():
            raise SpecRenderError(
                f"{actx.ctx}: requires non-empty app.{app_val_field}", spec_path=actx.spec_path
            )
        values = [raw_val.strip()]
    else:
        vals_field = str(cx_kind.get("selector_values_field") or "queues")
        raw_vals = entry.get(vals_field)
        if (
            not isinstance(raw_vals, list)
            or not raw_vals
            or not all(isinstance(v, str) and v.strip() for v in raw_vals)
        ):
            raise SpecRenderError(
                f"{actx.ctx}: {vals_field} must be a non-empty list of strings",
                spec_path=actx.spec_path,
            )
        values = [v.strip() for v in raw_vals]

    if len(values) == 1:
        selector = f'{qlabel}="{values[0]}"'
    else:
        escaped = "|".join(_PROMQL_REGEX_META.sub(r"\\\1", item) for item in values)
        selector = f'{qlabel}=~"{escaped}"'

    props = _base_props(
        actx,
        alert_type="ALERT_DEF_TYPE_METRIC_THRESHOLD",
        group_by_keys=[qlabel],
        notif_group_by_keys=[],
    )
    props["metricThreshold"] = {
        "metricFilter": {"promql": f"sum by ({qlabel}) ({metric}{{{selector}}})"},
        "rules": [
            {
                "condition": {
                    "threshold": thr,
                    "forOverPct": 100,
                    "ofTheLast": {"metricTimeWindowDynamicDuration": f"{win_min}m"},
                    "conditionType": "METRIC_THRESHOLD_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED",
                },
                "override": {"priority": actx.priority_enum},
            }
        ],
        "missingValues": {"replaceWithZero": True},
    }
    return props


def _render_custom(entry: dict[str, Any], actx: _AlertContext) -> dict[str, Any]:
    cond = entry.get("condition")
    if not isinstance(cond, dict):
        raise SpecRenderError(
            f"{actx.ctx}: custom condition must be a structured mapping, got {type(cond).__name__}",
            spec_path=actx.spec_path,
        )
    unknown = set(cond) - ALLOWED_CONDITION_KEYS
    if unknown:
        raise SpecRenderError(
            f"{actx.ctx}: unknown key(s) in condition: {sorted(unknown)}", spec_path=actx.spec_path
        )

    operator = cond.get("operator")
    threshold = _check_number(
        cond.get("threshold"), "condition.threshold", actx.ctx, spec_path=actx.spec_path
    )
    win_min = _check_positive_int(
        cond.get("window_minutes"), "condition.window_minutes", actx.ctx, spec_path=actx.spec_path
    )
    if cond.get("eval_every_minutes") is not None:
        _check_positive_int(
            cond.get("eval_every_minutes"),
            "condition.eval_every_minutes",
            actx.ctx,
            spec_path=actx.spec_path,
            maximum=win_min,
        )

    group_by = _parse_group_by(cond.get("group_by"), actx.ctx, actx.spec_path)
    qfield = actx.config.custom_query_field
    dataprime = entry.get(qfield)
    if not isinstance(dataprime, str) or not dataprime.strip():
        raise SpecRenderError(
            f"{actx.ctx}: custom alert requires non-empty {qfield} string", spec_path=actx.spec_path
        )

    ratio_cfg = cond.get("ratio")
    compared_to = cond.get("compared_to")
    if ratio_cfg is not None and compared_to is not None:
        raise SpecRenderError(
            f"{actx.ctx}: condition cannot set both ratio and compared_to", spec_path=actx.spec_path
        )

    if ratio_cfg is not None:
        return _render_custom_ratio(
            actx,
            dataprime=dataprime,
            ratio_cfg=ratio_cfg,
            operator=operator,
            threshold=threshold,
            win_min=win_min,
            group_by=group_by,
        )
    if compared_to is not None:
        return _render_custom_time_relative(
            actx,
            dataprime=dataprime,
            compared_to=compared_to,
            operator=operator,
            threshold=threshold,
            win_min=win_min,
            group_by=group_by,
        )
    return _render_custom_count(
        actx,
        dataprime=dataprime,
        operator=operator,
        threshold=threshold,
        win_min=win_min,
        group_by=group_by,
    )


def _parse_group_by(group_by_raw: Any, ctx: str, spec_path: str) -> list[str]:
    if group_by_raw is None:
        return []
    if (
        not isinstance(group_by_raw, list)
        or not group_by_raw
        or not all(isinstance(field_key, str) and field_key for field_key in group_by_raw)
    ):
        raise SpecRenderError(
            f"{ctx}: condition.group_by must be a non-empty list of field names", spec_path=spec_path
        )
    return [field_key.removeprefix("$d.") for field_key in group_by_raw]


def _render_custom_ratio(
    actx: _AlertContext,
    *,
    dataprime: str,
    ratio_cfg: Any,
    operator: Any,
    threshold: float,
    win_min: int,
    group_by: list[str],
) -> dict[str, Any]:
    if not isinstance(ratio_cfg, dict):
        raise SpecRenderError(f"{actx.ctx}: condition.ratio must be a mapping", spec_path=actx.spec_path)
    unknown_ratio = set(ratio_cfg) - ALLOWED_RATIO_KEYS
    if unknown_ratio:
        raise SpecRenderError(
            f"{actx.ctx}: unknown key(s) in condition.ratio: {sorted(unknown_ratio)}",
            spec_path=actx.spec_path,
        )
    if ratio_cfg.get("min_total") is not None:
        _check_positive_int(
            ratio_cfg.get("min_total"),
            "condition.ratio.min_total",
            actx.ctx,
            spec_path=actx.spec_path,
        )
    if operator not in ("more_than", "less_than"):
        raise SpecRenderError(
            f"{actx.ctx}: ratio alerts support operator more_than or less_than, got {operator!r}",
            spec_path=actx.spec_path,
        )
    if operator == "more_than" and not (0 <= threshold < 1):
        raise SpecRenderError(
            f"{actx.ctx}: ratio threshold for more_than must be a fraction in [0, 1) (e.g. 0.2 for 20%), got {threshold!r}",
            spec_path=actx.spec_path,
        )
    if operator == "less_than" and not (0 < threshold <= 1):
        raise SpecRenderError(
            f"{actx.ctx}: ratio threshold for less_than must be a fraction in (0, 1], got {threshold!r}",
            spec_path=actx.spec_path,
        )

    try:
        compiled = compile_ratio_query(dataprime)
    except CompileError as exc:
        raise SpecRenderError(f"{actx.ctx}: DataPrime compile error: {exc}", spec_path=actx.spec_path) from exc
    if compiled.numerator_alias != ratio_cfg.get("numerator") or compiled.denominator_alias != ratio_cfg.get("denominator"):
        raise SpecRenderError(
            f"{actx.ctx}: condition.ratio ({ratio_cfg.get('numerator')}/{ratio_cfg.get('denominator')}) "
            f"disagrees with DataPrime groupby aliases ({compiled.numerator_alias}/{compiled.denominator_alias})",
            spec_path=actx.spec_path,
        )
    if group_by and tuple(group_by) != compiled.group_by:
        raise SpecRenderError(
            f"{actx.ctx}: condition.group_by {group_by} disagrees with DataPrime groupby {list(compiled.group_by)}",
            spec_path=actx.spec_path,
        )
    effective_gb = list(compiled.group_by)
    ratio_op = (
        "LOGS_RATIO_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED"
        if operator == "more_than"
        else "LOGS_RATIO_CONDITION_TYPE_LESS_THAN"
    )
    win_enum = _logs_window(win_min, actx.ctx, spec_path=actx.spec_path, ratio=True)
    props = _base_props(
        actx,
        alert_type="ALERT_DEF_TYPE_LOGS_RATIO_THRESHOLD",
        group_by_keys=effective_gb,
        notif_group_by_keys=effective_gb,
    )
    props["logsRatioThreshold"] = {
        "numerator": compiled.numerator.to_coralogix(),
        "numeratorAlias": compiled.numerator_alias,
        "denominator": compiled.denominator.to_coralogix(),
        "denominatorAlias": compiled.denominator_alias,
        "rules": [
            {
                "condition": {
                    "threshold": threshold,
                    "timeWindow": {"logsRatioTimeWindowSpecificValue": win_enum},
                    "conditionType": ratio_op,
                },
                "override": {"priority": actx.priority_enum},
            }
        ],
        "notificationPayloadFilter": [],
        "groupByFor": "LOGS_RATIO_GROUP_BY_FOR_BOTH_OR_UNSPECIFIED",
        "ignoreInfinity": True,
    }
    return props


def _render_custom_time_relative(
    actx: _AlertContext,
    *,
    dataprime: str,
    compared_to: Any,
    operator: Any,
    threshold: float,
    win_min: int,
    group_by: list[str],
) -> dict[str, Any]:
    key = str(compared_to)
    if key not in TIME_RELATIVE_COMPARED_TO:
        raise SpecRenderError(f"{actx.ctx}: invalid compared_to {compared_to!r}", spec_path=actx.spec_path)
    if operator not in ("more_than", "less_than"):
        raise SpecRenderError(
            f"{actx.ctx}: time-relative alerts support operator more_than or less_than, got {operator!r}",
            spec_path=actx.spec_path,
        )
    expected_win = TIME_RELATIVE_WINDOWS[key]
    if win_min != expected_win:
        raise SpecRenderError(
            f"{actx.ctx}: compared_to={compared_to!r} compares a {expected_win}m window, got window_minutes={win_min}",
            spec_path=actx.spec_path,
        )
    try:
        log_filter = compile_filter_query(dataprime)
    except CompileError as exc:
        raise SpecRenderError(f"{actx.ctx}: DataPrime compile error: {exc}", spec_path=actx.spec_path) from exc
    rel_op = (
        "LOGS_TIME_RELATIVE_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED"
        if operator == "more_than"
        else "LOGS_TIME_RELATIVE_CONDITION_TYPE_LESS_THAN"
    )
    props = _base_props(
        actx,
        alert_type="ALERT_DEF_TYPE_LOGS_TIME_RELATIVE_THRESHOLD",
        group_by_keys=group_by,
    )
    props["logsTimeRelativeThreshold"] = {
        "logsFilter": log_filter.to_coralogix(),
        "rules": [
            {
                "condition": {
                    "threshold": threshold,
                    "comparedTo": TIME_RELATIVE_COMPARED_TO[key],
                    "conditionType": rel_op,
                },
                "override": {"priority": actx.priority_enum},
            }
        ],
        "ignoreInfinity": False,
        "notificationPayloadFilter": [],
        "undetectedValuesManagement": {
            "triggerUndetectedValues": False,
            "autoRetireTimeframe": "AUTO_RETIRE_TIMEFRAME_NEVER_OR_UNSPECIFIED",
        },
    }
    return props


def _render_custom_count(
    actx: _AlertContext,
    *,
    dataprime: str,
    operator: Any,
    threshold: float,
    win_min: int,
    group_by: list[str],
) -> dict[str, Any]:
    try:
        log_filter = compile_filter_query(dataprime)
    except CompileError as exc:
        raise SpecRenderError(f"{actx.ctx}: DataPrime compile error: {exc}", spec_path=actx.spec_path) from exc
    norm = _normalize_count_condition(operator, threshold, actx.ctx, actx.spec_path)
    win_enum = _logs_window(win_min, actx.ctx, spec_path=actx.spec_path)
    return _build_logs_threshold(
        actx,
        log_filter=log_filter,
        condition_type=norm.condition_type,
        threshold=norm.threshold,
        window_enum=win_enum,
        group_by_keys=group_by,
    )


def _normalize_count_condition(
    operator: Any, threshold: float, ctx: str, spec_path: str
) -> CountCondition:
    if operator == "more_than":
        return CountCondition("LOGS_THRESHOLD_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED", threshold)
    if operator == "less_than":
        return CountCondition("LOGS_THRESHOLD_CONDITION_TYPE_LESS_THAN", threshold)
    if operator == "more_than_or_equals":
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 1:
            raise SpecRenderError(
                f"{ctx}: more_than_or_equals on log counts requires an integer threshold >= 1, got {threshold!r}",
                spec_path=spec_path,
            )
        return CountCondition("LOGS_THRESHOLD_CONDITION_TYPE_MORE_THAN_OR_UNSPECIFIED", threshold - 1)
    if operator == "less_than_or_equals":
        if not isinstance(threshold, int) or isinstance(threshold, bool) or threshold < 0:
            raise SpecRenderError(
                f"{ctx}: less_than_or_equals on log counts requires an integer threshold >= 0, got {threshold!r}",
                spec_path=spec_path,
            )
        return CountCondition("LOGS_THRESHOLD_CONDITION_TYPE_LESS_THAN", threshold + 1)
    raise SpecRenderError(f"{ctx}: invalid condition.operator {operator!r}", spec_path=spec_path)


def _build_logs_threshold(
    actx: _AlertContext,
    *,
    log_filter: SimpleLogFilter,
    condition_type: str,
    threshold: float,
    window_enum: str,
    group_by_keys: list[str] | None = None,
) -> dict[str, Any]:
    props = _base_props(
        actx,
        alert_type="ALERT_DEF_TYPE_LOGS_THRESHOLD",
        group_by_keys=list(group_by_keys or []),
        notif_group_by_keys=[],
    )
    body: dict[str, Any] = {
        "logsFilter": log_filter.to_coralogix(),
        "rules": [
            {
                "condition": {
                    "threshold": threshold,
                    "timeWindow": {"logsTimeWindowSpecificValue": window_enum},
                    "conditionType": condition_type,
                },
                "override": {"priority": actx.priority_enum},
            }
        ],
        "notificationPayloadFilter": [],
    }
    if condition_type == "LOGS_THRESHOLD_CONDITION_TYPE_LESS_THAN":
        body["undetectedValuesManagement"] = {
            "triggerUndetectedValues": True,
            "autoRetireTimeframe": "AUTO_RETIRE_TIMEFRAME_NEVER_OR_UNSPECIFIED",
        }
    props["logsThreshold"] = body
    return props


# --- SLO rendering (Events2Metrics v2 + SLO v2 + AlertDefs v3 sloThreshold) ---


def _render_slos(
    raw_slos: list[Any],
    *,
    config: Config,
    profile: Profile,
    settings: ProviderSettings,
    app: dict[str, Any],
    env: str,
    base_unit: str,
    labels: dict[str, str],
    webhook_id: int | None,
    default_incident_min: int,
    default_renotify_min: int,
    spec_path: str,
) -> tuple[list[RenderedE2M], list[RenderedSLO], list[RenderedSLOAlert]]:
    if not raw_slos:
        return [], [], []

    prof_cx = profile.providers.get("coralogix") or {}
    raw_app_filters = prof_cx.get("e2m_application_filters")
    if raw_app_filters is None:
        raw_app_filters = []
    elif (
        not isinstance(raw_app_filters, list)
        or not all(isinstance(item, str) and item.strip() for item in raw_app_filters)
    ):
        raise SpecRenderError(
            f"[profiles.{profile.name}.providers.coralogix] e2m_application_filters must be a list "
            f"of non-empty strings, got {raw_app_filters!r}",
            spec_path=spec_path,
        )
    vars_map = {**app, "env": env, config.unit_field: base_unit, "unit": base_unit}
    try:
        app_filters = tuple(item.strip().format(**vars_map) for item in raw_app_filters)
    except KeyError as exc:
        raise SpecRenderError(
            f"missing app field {exc} required by profile {profile.name!r} e2m_application_filters",
            spec_path=spec_path,
        ) from exc

    e2ms: list[RenderedE2M] = []
    slos: list[RenderedSLO] = []
    slo_alerts: list[RenderedSLOAlert] = []

    for idx, entry in enumerate(raw_slos):
        if not isinstance(entry, dict):
            raise SpecRenderError(f"slos[{idx}] must be a mapping", spec_path=spec_path)
        slo_key = str(entry.get("name") or "").strip()
        if not slo_key:
            raise SpecRenderError(f"slos[{idx}] requires a non-empty name", spec_path=spec_path)
        slo_name = format_slo_name(config, profile, app, slo_key, env)
        if not slo_name:
            raise SpecRenderError(
                f"profile {profile.name!r} requires `slo_name_template` or `name_template` "
                "to render Coralogix SLO names",
                spec_path=spec_path,
            )
        ctx = f"{spec_path} slos[{idx}] ({slo_name})"

        method = str(entry.get("budgetingMethod") or "")
        time_window = str(entry.get("timeWindow") or "")
        if time_window not in SLO_TIME_FRAMES:
            raise SpecRenderError(
                f"{ctx}: invalid timeWindow {time_window!r}", spec_path=spec_path
            )
        objectives = entry.get("objectives") or {}
        target = _check_number(
            objectives.get("target"), "objectives.target", ctx, spec_path=spec_path
        )
        if not (0 < target < 100):
            raise SpecRenderError(
                f"{ctx}: objectives.target ({target}) must be strictly between 0 and 100",
                spec_path=spec_path,
            )
        indicator = entry.get("indicator")
        if not isinstance(indicator, dict):
            raise SpecRenderError(f"{ctx}: indicator must be a mapping", spec_path=spec_path)

        metric_labels = _render_metric_labels(indicator.get("metricLabels"), ctx, spec_path)

        slo_e2ms: list[RenderedE2M] = []
        sli_fields: dict[str, Any]
        if method == "occurrences":
            good_e2m = _build_e2m_rule(
                dataprime=str(indicator.get("good") or ""),
                stream="good",
                slo_name=slo_name,
                slo_key=slo_key,
                app=app,
                env=env,
                base_unit=base_unit,
                app_filters=app_filters,
                metric_labels=metric_labels,
                settings=settings,
                profile=profile,
                ctx=f"{ctx} indicator.good",
                spec_path=spec_path,
            )
            total_e2m = _build_e2m_rule(
                dataprime=str(indicator.get("total") or ""),
                stream="total",
                slo_name=slo_name,
                slo_key=slo_key,
                app=app,
                env=env,
                base_unit=base_unit,
                app_filters=app_filters,
                metric_labels=metric_labels,
                settings=settings,
                profile=profile,
                ctx=f"{ctx} indicator.total",
                spec_path=spec_path,
            )
            slo_e2ms.extend([good_e2m, total_e2m])
            good_query = _render_slo_promql(
                settings.slo.promql_template, good_e2m.name, ctx=ctx, spec_path=spec_path
            )
            total_query = _render_slo_promql(
                settings.slo.promql_template, total_e2m.name, ctx=ctx, spec_path=spec_path
            )
            req_sli = {
                "goodEvents": {"query": good_query},
                "totalEvents": {"query": total_query},
            }
            if settings.slo.sli_schema == "sli_definition":
                sli_fields = {"sliDefinition": {"requestBased": {"custom": req_sli}}}
            else:
                sli_fields = {"requestBasedMetricSli": req_sli}
        elif method == "timeslices":
            sli_e2m = _build_e2m_rule(
                dataprime=str(indicator.get("query") or ""),
                stream="sli",
                slo_name=slo_name,
                slo_key=slo_key,
                app=app,
                env=env,
                base_unit=base_unit,
                app_filters=app_filters,
                metric_labels=metric_labels,
                settings=settings,
                profile=profile,
                ctx=f"{ctx} indicator.query",
                spec_path=spec_path,
            )
            slo_e2ms.append(sli_e2m)
            win_str = str(indicator.get("window") or "")
            if win_str not in SLO_WINDOW_SLICE_ENUMS:
                raise SpecRenderError(
                    f"{ctx}: invalid indicator.window {win_str!r}", spec_path=spec_path
                )
            op_str = str(indicator.get("operator") or "")
            if op_str not in SLO_COMPARISON_OPERATORS:
                raise SpecRenderError(
                    f"{ctx}: invalid indicator.operator {op_str!r}", spec_path=spec_path
                )
            thr = _check_number(
                indicator.get("threshold"), "indicator.threshold", ctx, spec_path=spec_path
            )
            md_str = str(indicator.get("missingData") or "uncounted")
            if md_str not in SLO_MISSING_DATA_STRATEGIES:
                raise SpecRenderError(
                    f"{ctx}: invalid indicator.missingData {md_str!r}", spec_path=spec_path
                )
            win_query = _render_slo_promql(
                settings.slo.window_promql_template,
                sli_e2m.name,
                window=win_str,
                ctx=ctx,
                spec_path=spec_path,
            )
            if settings.slo.sli_schema == "sli_definition":
                sli_fields = {
                    "sliDefinition": {
                        "windowBased": {
                            "window": SLO_WINDOW_SLICE_ENUMS[win_str],
                            "missingDataStrategy": SLO_MISSING_DATA_STRATEGIES[md_str],
                            "custom": {
                                "query": {"query": win_query},
                                "comparisonOperator": SLO_COMPARISON_OPERATORS[op_str],
                                "threshold": thr,
                            },
                        }
                    }
                }
            else:
                sli_fields = {
                    "windowBasedMetricSli": {
                        "query": {"query": win_query},
                        "window": SLO_WINDOW_SLICE_ENUMS[win_str],
                        "comparisonOperator": SLO_COMPARISON_OPERATORS[op_str],
                        "threshold": thr,
                        "missingDataStrategy": SLO_MISSING_DATA_STRATEGIES[md_str],
                    }
                }
        else:
            raise SpecRenderError(
                f"{ctx}: unsupported budgetingMethod {method!r}", spec_path=spec_path
            )

        slo_desc = _clean_slo_description(entry)
        slo_payload: dict[str, Any] = {
            "name": slo_name,
            "description": slo_desc,
            "targetThresholdPercentage": float(target),
            "sloTimeFrame": SLO_TIME_FRAMES[time_window],
            "labels": dict(labels),
            **sli_fields,
        }
        e2ms.extend(slo_e2ms)
        slos.append(
            RenderedSLO(
                name=slo_name,
                slo_key=slo_key,
                spec_path=spec_path,
                profile=profile.name,
                e2m_names=tuple(item.name for item in slo_e2ms),
                properties=slo_payload,
            )
        )

        slo_runbook = entry.get("runbook")
        for aidx, alert_entry in enumerate(entry.get("alerts") or []):
            assert webhook_id is not None
            slo_alerts.append(
                _render_slo_alert(
                    alert_entry,
                    aidx=aidx,
                    slo_name=slo_name,
                    slo_key=slo_key,
                    slo_runbook=slo_runbook if isinstance(slo_runbook, str) else "",
                    config=config,
                    profile=profile,
                    settings=settings,
                    app=app,
                    env=env,
                    base_unit=base_unit,
                    labels=labels,
                    webhook_id=webhook_id,
                    default_incident_min=default_incident_min,
                    default_renotify_min=default_renotify_min,
                    spec_path=spec_path,
                )
            )

    return e2ms, slos, slo_alerts


def e2m_filter_hash(logs_query: dict[str, Any], metric_labels: list[dict[str, str]]) -> str:
    """Short deterministic fingerprint of an E2M rule's event-selection query and labels."""
    canonical = {
        "logsQuery": {
            "lucene": str(logs_query.get("lucene") or ""),
            "applicationnameFilters": sorted(str(x) for x in (logs_query.get("applicationnameFilters") or [])),
            "subsystemnameFilters": sorted(str(x) for x in (logs_query.get("subsystemnameFilters") or [])),
            "severityFilters": sorted(str(x) for x in (logs_query.get("severityFilters") or [])),
        },
        "metricLabels": sorted(
            (str(lbl.get("targetLabel") or ""), str(lbl.get("sourceField") or ""))
            for lbl in metric_labels
        ),
    }
    digest = hashlib.sha256(json.dumps(canonical, sort_keys=True).encode("utf-8")).hexdigest()
    return digest[:8]


def _format_e2m_name(
    settings: ProviderSettings,
    slo_name: str,
    slo_key: str,
    stream: str,
    filter_hash: str,
    app: dict[str, Any],
    env: str,
    spec_path: str,
) -> str:
    if settings.slo.e2m_name_template:
        tmpl = settings.slo.e2m_name_template
        try:
            parsed_fields = {
                fname
                for _, fname, _, _ in string.Formatter().parse(tmpl)
                if fname is not None
            }
            raw = tmpl.format(
                **app,
                slo=slo_key,
                slo_name=slo_name,
                stream=stream,
                filter_hash=filter_hash,
                env=env,
            )
        except KeyError as exc:
            raise SpecRenderError(
                f"missing field {exc} required by [providers.coralogix.slo] e2m_name_template",
                spec_path=spec_path,
            ) from exc
        except ValueError as exc:
            raise SpecRenderError(
                f"invalid [providers.coralogix.slo] e2m_name_template {tmpl!r}: {exc}",
                spec_path=spec_path,
            ) from exc
        sanitized = sanitize_e2m_name(raw)
        if (
            "filter_hash" in parsed_fields
            and len(sanitized) <= _E2M_NAME_MAX_LEN
            and filter_hash in sanitized
        ):
            return sanitized
        suffix = f"_{filter_hash}"
        prefix = sanitized[: _E2M_NAME_MAX_LEN - len(suffix)].rstrip("_") or "slo"
        return f"{prefix}{suffix}"
    suffix = f"_{stream}_{filter_hash}"
    prefix = sanitize_e2m_name(slo_name)[: _E2M_NAME_MAX_LEN - len(suffix)].rstrip("_") or "slo"
    return f"{prefix}{suffix}"


def _build_e2m_rule(
    *,
    dataprime: str,
    stream: str,
    slo_name: str,
    slo_key: str,
    app: dict[str, Any],
    env: str,
    base_unit: str,
    app_filters: tuple[str, ...],
    metric_labels: list[dict[str, str]],
    settings: ProviderSettings,
    profile: Profile,
    ctx: str,
    spec_path: str,
) -> RenderedE2M:
    try:
        compiled = compile_filter_query(dataprime)
        logs_query = compiled.to_e2m_logs_query(
            default_subsystem=base_unit, application_filters=app_filters
        )
    except CompileError as exc:
        raise SpecRenderError(
            f"{ctx}: DataPrime compile error: {exc}", spec_path=spec_path
        ) from exc

    fhash = e2m_filter_hash(logs_query, metric_labels)
    rule_name = _format_e2m_name(
        settings, slo_name, slo_key, stream, fhash, app, env, spec_path
    )
    create_params: dict[str, Any] = {
        "name": rule_name,
        "description": (
            f"[managed_by={settings.managed_by_label}] SLO {slo_name} ({stream} events)"
        ),
        "type": "E2M_TYPE_LOGS2METRICS",
        "logsQuery": logs_query,
        "metricLabels": list(metric_labels),
        "metricFields": [],
        "permutationsLimit": settings.slo.e2m_permutations_limit,
    }
    return RenderedE2M(
        name=rule_name,
        slo_name=slo_name,
        stream=stream,
        spec_path=spec_path,
        profile=profile.name,
        create_params=create_params,
    )


def _render_metric_labels(raw: Any, ctx: str, spec_path: str) -> list[dict[str, str]]:
    if not raw:
        return []
    out: list[dict[str, str]] = []
    for lidx, item in enumerate(raw):
        source = str(item.get("source") or "").strip().removeprefix("$d.")
        target = str(item.get("target") or "").strip()
        if not source or not target:
            raise SpecRenderError(
                f"{ctx}: indicator.metricLabels[{lidx}] requires non-empty source and target",
                spec_path=spec_path,
            )
        if len(source) > _E2M_LABEL_MAX_LEN:
            raise SpecRenderError(
                f"{ctx}: indicator.metricLabels[{lidx}].source length ({len(source)}) exceeds max {_E2M_LABEL_MAX_LEN}",
                spec_path=spec_path,
            )
        if len(target) > _E2M_LABEL_MAX_LEN:
            raise SpecRenderError(
                f"{ctx}: indicator.metricLabels[{lidx}].target length ({len(target)}) exceeds max {_E2M_LABEL_MAX_LEN}",
                spec_path=spec_path,
            )
        if not _E2M_TARGET_LABEL_RE.match(target):
            raise SpecRenderError(
                f"{ctx}: indicator.metricLabels[{lidx}].target {target!r} must match ^[A-Za-z0-9_/-]+$",
                spec_path=spec_path,
            )
        out.append({"sourceField": source, "targetLabel": target})
    return out


def _render_slo_promql(
    template: str,
    e2m_name: str,
    *,
    window: str = "1m",
    ctx: str,
    spec_path: str,
) -> str:
    metric = f"{e2m_name}_cx_docs_total"
    try:
        return template.format(metric=metric, e2m_name=e2m_name, window=window)
    except KeyError as exc:
        raise SpecRenderError(
            f"{ctx}: invalid placeholder {exc} in Coralogix SLO PromQL template {template!r}",
            spec_path=spec_path,
        ) from exc


def _clean_slo_description(entry: dict[str, Any]) -> str:
    raw_desc = entry.get("description")
    if isinstance(raw_desc, str) and raw_desc.strip():
        return raw_desc.strip()
    return _clean_description(entry)


def _render_slo_alert(
    alert_entry: dict[str, Any],
    *,
    aidx: int,
    slo_name: str,
    slo_key: str,
    slo_runbook: str,
    config: Config,
    profile: Profile,
    settings: ProviderSettings,
    app: dict[str, Any],
    env: str,
    base_unit: str,
    labels: dict[str, str],
    webhook_id: int,
    default_incident_min: int,
    default_renotify_min: int,
    spec_path: str,
) -> RenderedSLOAlert:
    kind = str(alert_entry.get("kind") or "")
    suffix = str(alert_entry.get("name") or kind).strip()
    alert_name = format_slo_alert_name(config, profile, app, slo_key, suffix, env)
    if not alert_name:
        raise SpecRenderError(
            f"profile {profile.name!r} requires `name_template` to render Coralogix SLO alert names",
            spec_path=spec_path,
        )
    ctx = f"{spec_path} slo({slo_name}).alerts[{aidx}] ({alert_name})"

    raw_rules = alert_entry.get("rules") or []
    if not isinstance(raw_rules, list) or not (1 <= len(raw_rules) <= 5):
        raise SpecRenderError(f"{ctx}: rules must contain 1 to 5 items", spec_path=spec_path)

    rendered_rules: list[dict[str, Any]] = []
    highest_prio = "P5"
    seen_prios: set[str] = set()
    for ridx, rule in enumerate(raw_rules):
        prio = str(rule.get("priority") or "")
        if prio not in PRIORITIES:
            raise SpecRenderError(
                f"{ctx}.rules[{ridx}]: invalid priority {prio!r}", spec_path=spec_path
            )
        if prio in seen_prios:
            raise SpecRenderError(
                f"{ctx}.rules[{ridx}]: duplicate priority {prio!r}", spec_path=spec_path
            )
        seen_prios.add(prio)
        if _PRIORITY_RANK[prio] < _PRIORITY_RANK[highest_prio]:
            highest_prio = prio

        raw_thr = _check_number(
            rule.get("threshold"), f"rules[{ridx}].threshold", ctx, spec_path=spec_path
        )
        thr_val: int | float = (
            round(raw_thr * settings.slo.error_budget_threshold_scale, 6)
            if kind == "error_budget" and settings.slo.error_budget_threshold_scale != 1.0
            else raw_thr
        )
        rendered_rules.append(
            {
                "condition": {"threshold": thr_val},
                "override": {"priority": PRIORITIES[prio]},
            }
        )

    effective_entry = dict(alert_entry)
    effective_entry["priority"] = highest_prio
    if not (isinstance(effective_entry.get("runbook"), str) and effective_entry["runbook"].strip()):
        effective_entry["runbook"] = slo_runbook

    actx = _build_alert_context(
        effective_entry,
        idx=aidx,
        spec_path=spec_path,
        config=config,
        profile=profile,
        app=app,
        env=env,
        alert_name=alert_name,
        base_subsystem=base_unit,
        labels=labels,
        webhook_id=webhook_id,
        default_incident_min=default_incident_min,
        default_renotify_min=default_renotify_min,
    )

    slo_threshold: dict[str, Any] = {
        "sloDefinition": {"sloId": pending_slo_id(slo_name)},
    }
    if kind == "burn_rate":
        mode = str(alert_entry.get("mode") or "")
        if mode not in ("single", "dual"):
            raise SpecRenderError(
                f"{ctx}: burn_rate mode must be 'single' or 'dual', got {mode!r}",
                spec_path=spec_path,
            )
        lw = str(alert_entry.get("lookbackWindow") or "")
        match = _WHOLE_HOURS_RE.match(lw)
        if not match:
            raise SpecRenderError(
                f"{ctx}: burn_rate lookbackWindow must be whole hours (e.g. '1h'), got {lw!r}",
                spec_path=spec_path,
            )
        slo_threshold["burnRate"] = {
            "rules": rendered_rules,
            mode: {
                "timeDuration": {
                    "duration": match.group(1),
                    "unit": "DURATION_UNIT_HOURS",
                }
            },
        }
    elif kind == "error_budget":
        slo_threshold["errorBudget"] = {"rules": rendered_rules}
    else:
        raise SpecRenderError(f"{ctx}: unsupported SLO alert kind {kind!r}", spec_path=spec_path)

    props = _base_props(
        actx,
        alert_type="ALERT_DEF_TYPE_SLO_THRESHOLD",
        group_by_keys=[],
        notif_group_by_keys=[],
    )
    props["sloThreshold"] = slo_threshold
    return RenderedSLOAlert(
        name=alert_name,
        slo_name=slo_name,
        spec_path=spec_path,
        profile=profile.name,
        alert_kind=kind,
        properties=props,
    )
