"""The lint engine: validate every spec against the code it pins.

Always validates ALL specs a profile's glob discovers — never fix-on-touch — because
drift is usually caused by code changes (a unit rename, a variant flip, a renamed log
identifier) while the spec itself sits untouched.
"""

from __future__ import annotations

import math
import os
import re
from dataclasses import dataclass

import yaml

from montu.config import Config, FieldTypeRule, KindSpec, Profile, ValueRule
from montu.repo import (
    discover,
    discover_all,
    extract_units,
    identifier_exists,
    read_inventory,
)

_HHMM_RE = re.compile(r"^([01]\d|2[0-3]):([0-5]\d)$")
_WHOLE_HOURS_RE = re.compile(r"^([1-9]\d*)h$")
_E2M_TARGET_LABEL_RE = re.compile(r"^[A-Za-z0-9_/-]+$")
_E2M_LABEL_MAX_LEN = 255
_SLO_TIMESLICE_PER_HOUR: dict[str, int] = {"1m": 60, "5m": 12}

SLO_BUDGETING_METHODS = ("occurrences", "timeslices")
SLO_TIME_WINDOWS = ("1d", "7d", "14d", "21d", "28d", "30d", "calendar_month")
SLO_TIMESLICE_WINDOWS = ("1m", "5m")
SLO_TIMESLICE_OPERATORS = (
    "greater_than",
    "greater_than_or_equals",
    "less_than",
    "less_than_or_equals",
)
SLO_MISSING_DATA_STRATEGIES = ("uncounted", "good", "bad")
SLO_ALERT_KINDS = ("burn_rate", "error_budget")
SLO_BURN_RATE_MODES = ("single", "dual")
SLO_PRIORITIES = ("P1", "P2", "P3", "P4", "P5")
SLO_DAYS_OF_WEEK = (
    "monday",
    "tuesday",
    "wednesday",
    "thursday",
    "friday",
    "saturday",
    "sunday",
)
SLO_ALLOWED_KEYS = frozenset(
    {
        "name",
        "description",
        "budgetingMethod",
        "timeWindow",
        "objectives",
        "indicator",
        "expectedHourlyVolume",
        "runbook",
        "alerts",
    }
)
SLO_OCCURRENCES_INDICATOR_KEYS = frozenset({"good", "total", "metricLabels"})
SLO_TIMESLICES_INDICATOR_KEYS = frozenset(
    {"query", "window", "operator", "threshold", "missingData", "metricLabels"}
)
SLO_ALERT_COMMON_KEYS = frozenset(
    {
        "kind",
        "name",
        "rules",
        "runbook",
        "enabled",
        "disabled_reason",
        "notify_on_resolved",
        "incident_minutes",
        "renotify_minutes",
        "active_hours",
    }
)
SLO_BURN_RATE_EXTRA_KEYS = frozenset({"mode", "lookbackWindow"})
SLO_ALERT_RULE_KEYS = frozenset({"priority", "threshold"})
SLO_METRIC_LABEL_KEYS = frozenset({"source", "target"})
SLO_ACTIVE_HOURS_KEYS = frozenset({"days", "start", "end"})


@dataclass
class Finding:
    path: str
    code: str
    message: str
    is_error: bool = True

    def render(self) -> str:
        kind = "error" if self.is_error else "warning"
        return f"{self.path}:1: {kind} {self.code}: {self.message}"


class Linter:
    def __init__(self, config: Config):
        self.config = config
        self._units: set[str] | None = None

    def lint(self, only_paths: list[str] | None = None) -> tuple[list[Finding], int]:
        """Lint every discovered spec (or `only_paths`); returns (findings, spec count)."""
        findings: list[Finding] = []
        total = 0
        matched_paths: set[str] = set()
        seen_names: dict[str, str] = {}
        seen_slo_names: dict[str, str] = {}

        for profile in self.config.profiles.values():
            if only_paths is None and self.config.strict_keys:
                for glob_pat in profile.spec_globs:
                    if not discover(self.config.root, glob_pat):
                        findings.append(
                            Finding(
                                "montu.toml",
                                "E-SCHEMA",
                                f"profile {profile.name!r} spec_glob {glob_pat!r} matched 0 files",
                            )
                        )
            all_rels = discover_all(self.config.root, profile.spec_globs)
            spec_rels = (
                [rel for rel in all_rels if rel in only_paths]
                if only_paths is not None
                else all_rels
            )
            matched_paths.update(spec_rels)
            total += len(spec_rels)
            for rel in spec_rels:
                findings.extend(self._lint_spec(rel, profile, seen_names, seen_slo_names))
            if only_paths is None:
                findings.extend(self._uncovered(profile, spec_rels))

        if only_paths is not None:
            for requested in only_paths:
                if requested not in matched_paths:
                    findings.append(
                        Finding(
                            requested,
                            "E-SCHEMA",
                            "path matches no profile spec_glob in montu.toml",
                        )
                    )

        if self.config.providers and not any(f.is_error for f in findings):
            from montu.providers import lint_providers

            findings.extend(lint_providers(self.config, only_paths))

        return findings, total

    # --- per-spec checks -------------------------------------------------------

    def _lint_spec(
        self,
        rel: str,
        profile: Profile,
        seen_names: dict[str, str],
        seen_slo_names: dict[str, str],
    ) -> list[Finding]:
        abs_path = os.path.join(self.config.root, rel)
        try:
            with open(abs_path, encoding="utf-8") as handle:
                spec = yaml.safe_load(handle)
        except (OSError, yaml.YAMLError) as exc:
            return [Finding(rel, "E-YAML", f"unparseable: {exc}")]
        if not isinstance(spec, dict):
            return [Finding(rel, "E-YAML", "top level must be a mapping")]

        raw_app = spec.get("app")
        app = raw_app if isinstance(raw_app, dict) else {}
        findings = self.check_spec_schema(
            spec, raw_app, app, rel, profile, seen_names, seen_slo_names
        )
        findings.extend(self._check_paths(app, abs_path, rel, profile))
        findings.extend(self._check_inventory_and_fields(app, abs_path, rel, profile))
        findings.extend(self._check_unit(app, rel, profile))
        findings.extend(self._check_identifiers(spec, rel, profile))
        findings.extend(self._check_file_refs(spec, abs_path, rel, profile))
        return findings

    def check_spec_schema(
        self,
        spec: dict,
        raw_app: object,
        app: dict,
        rel: str,
        profile: Profile,
        seen_names: dict[str, str],
        seen_slo_names: dict[str, str] | None = None,
    ) -> list[Finding]:
        if seen_slo_names is None:
            seen_slo_names = {}
        findings: list[Finding] = []

        def err(msg: str) -> None:
            findings.append(Finding(rel, "E-SCHEMA", msg))

        if self.config.strict_keys:
            allowed_root = {
                "version",
                "app",
                "env",
                "slack_channel",
                "alerts",
                "slos",
                *self.config.spec_fields,
                *profile.file_ref_fields,
            }
            extra_root = sorted(set(spec) - allowed_root)
            if extra_root:
                err(f"unknown top-level key(s): {extra_root}")

        for spec_field, rule in self.config.spec_field_types.items():
            val, type_err = _resolve_field(spec, spec_field)
            if type_err is not None:
                err(type_err)
            elif val is not None:
                msg = _validate_type_rule(spec, spec_field, val, rule)
                if msg is not None:
                    findings.append(Finding(rel, "E-VALUE", msg))

        if spec.get("version") != 1:
            err("version must be 1")

        if not isinstance(raw_app, dict):
            err("app must be a mapping")
        else:
            required_app = {
                self.config.id_field,
                self.config.unit_field,
                *profile.required_fields,
            }
            if self.config.strict_keys:
                extra_app = sorted(set(app) - required_app)
                if extra_app:
                    err(f"unknown key(s) in app: {extra_app}")
            for field_name in sorted(required_app):
                if not isinstance(app.get(field_name), str) or not app.get(field_name):
                    err(f"app.{field_name} is required and must be a non-empty string")

        if spec.get("env") != self.config.env:
            err(f"env must be {self.config.env!r} — the contract supports no other environment")
        if "slack_channel" not in spec:
            err("slack_channel is required (empty string until the webhook exists)")

        has_slos_key = "slos" in spec and spec.get("slos") is not None
        alerts = spec.get("alerts")
        if alerts is None and has_slos_key:
            alerts = []
        elif not isinstance(alerts, list) or (not alerts and not has_slos_key):
            err("alerts must be a non-empty list (or declare a non-empty slos list)")
            alerts = []

        valid_kinds = set(profile.kinds) | {"custom"}
        builtin_custom = ("name", self.config.custom_query_field, "condition")
        for i, alert in enumerate(alerts):
            if not isinstance(alert, dict):
                err(f"alerts[{i}] must be a mapping")
                continue
            kind = alert.get("kind")
            if kind not in valid_kinds:
                err(
                    f"alerts[{i}].kind {kind!r} not in {sorted(valid_kinds)} "
                    f"for profile {profile.name!r}"
                )
                continue
            declared = profile.kinds.get(kind)
            required = declared.required if declared else ()
            if kind == "custom":
                required = tuple(dict.fromkeys(builtin_custom + required))
            reported_prefixes: set[str] = set()
            for field_name in required:
                if _ancestor_reported(field_name, reported_prefixes):
                    continue
                value, type_err = _resolve_field(alert, field_name)
                if type_err is not None:
                    prefix = type_err.split(" ", 1)[0]
                    if prefix not in reported_prefixes:
                        err(f"alerts[{i}] ({kind}) {type_err}")
                        reported_prefixes.add(prefix)
                elif value is None:
                    err(f"alerts[{i}] ({kind}) requires {field_name}")
                    reported_prefixes.add(field_name)

            if self.config.strict_keys:
                findings.extend(
                    self._check_unknown_alert_keys(
                        alert, i, kind, declared, profile, rel, reported_prefixes
                    )
                )

            findings.extend(
                self._check_values_and_types(
                    alert, i, kind, declared, profile, rel, reported_prefixes
                )
            )
            self._check_unique_alert_name(
                spec, app, alert, i, kind, profile, rel, seen_names, findings
            )
            raw_runbook = alert.get("runbook")
            if not (raw_runbook.strip() if isinstance(raw_runbook, str) else ""):
                findings.append(
                    Finding(
                        rel,
                        "W-NO-RUNBOOK",
                        f"alerts[{i}] ({kind}) has no runbook — when it fires, the alert "
                        "description carries no triage instructions",
                        is_error=False,
                    )
                )

        if has_slos_key:
            findings.extend(
                self._check_slos(spec, app, rel, profile, seen_names, seen_slo_names)
            )
        return findings

    def _declared_alert_paths(
        self, kind: str, declared: KindSpec | None, profile: Profile
    ) -> set[str]:
        paths: set[str] = {"kind", "runbook", *profile.common_alert_fields}
        paths.update(profile.field_types)
        paths.update(profile.common_allowed_values)
        for rule in profile.common_requires_when:
            paths.add(rule.spec_field)
            paths.update(rule.require)
        if kind == "custom":
            paths.update(("name", self.config.custom_query_field, "condition"))
        if declared is not None:
            paths.update(declared.required)
            paths.update(declared.optional)
            paths.update(declared.allowed_values)
            paths.update(declared.field_types)
            for rule in declared.requires_when:
                paths.add(rule.spec_field)
                paths.update(rule.require)
        return paths

    def _check_unknown_alert_keys(
        self,
        alert: dict,
        index: int,
        kind: str,
        declared: KindSpec | None,
        profile: Profile,
        rel: str,
        reported_prefixes: set[str],
    ) -> list[Finding]:
        declared_paths = self._declared_alert_paths(kind, declared, profile)
        children_by_prefix: dict[str, set[str]] = {}
        for field_path in declared_paths:
            parts = field_path.split(".")
            for depth in range(len(parts)):
                prefix = ".".join(parts[:depth])
                children_by_prefix.setdefault(prefix, set()).add(parts[depth])

        findings: list[Finding] = []

        def walk(mapping: dict, prefix: str) -> None:
            allowed_here = children_by_prefix.get(prefix, set())
            extra = sorted(set(mapping) - allowed_here)
            if extra:
                where = f" in {prefix}" if prefix else ""
                findings.append(
                    Finding(
                        rel,
                        "E-SCHEMA",
                        f"alerts[{index}] ({kind}) unknown key(s){where}: {extra}",
                    )
                )
            for key in sorted(set(mapping) & allowed_here):
                val = mapping[key]
                if val is None:
                    continue
                sub = f"{prefix}.{key}" if prefix else key
                if sub in children_by_prefix:
                    if not isinstance(val, dict):
                        if sub not in reported_prefixes:
                            findings.append(
                                Finding(
                                    rel,
                                    "E-SCHEMA",
                                    f"alerts[{index}] ({kind}) {sub} must be a mapping, "
                                    f"got {type(val).__name__}",
                                )
                            )
                            reported_prefixes.add(sub)
                    else:
                        walk(val, sub)
                elif (
                    isinstance(val, dict)
                    and not (kind == "custom" and sub == "condition")
                    and sub not in reported_prefixes
                ):
                    findings.append(
                        Finding(
                            rel,
                            "E-SCHEMA",
                            f"alerts[{index}] ({kind}) {sub} must not be a mapping",
                        )
                    )
                    reported_prefixes.add(sub)

        walk(alert, "")
        return findings

    def _check_values_and_types(
        self,
        alert: dict,
        index: int,
        kind: str,
        declared: KindSpec | None,
        profile: Profile,
        rel: str,
        reported_prefixes: set[str],
    ) -> list[Finding]:
        """Permitted values, scalar/list type rules, and presence/value-gated fields."""
        findings: list[Finding] = []
        allowed_values = {
            **profile.common_allowed_values,
            **(declared.allowed_values if declared else {}),
        }
        field_types = {
            **profile.field_types,
            **(declared.field_types if declared else {}),
        }
        value_rules: tuple[ValueRule, ...] = (
            *profile.common_requires_when,
            *(declared.requires_when if declared else ()),
        )

        def schema_err(prefix: str, msg: str) -> None:
            if prefix not in reported_prefixes:
                findings.append(Finding(rel, "E-SCHEMA", f"alerts[{index}] ({kind}) {msg}"))
                reported_prefixes.add(prefix)

        for spec_field, type_rule in field_types.items():
            if _ancestor_reported(spec_field, reported_prefixes):
                continue
            value, type_err = _resolve_field(alert, spec_field)
            if type_err is not None:
                schema_err(type_err.split(" ", 1)[0], type_err)
                continue
            if value is None:
                continue
            msg = _validate_type_rule(alert, spec_field, value, type_rule)
            if msg is not None:
                findings.append(
                    Finding(rel, "E-VALUE", f"alerts[{index}] ({kind}) {msg}")
                )

        for spec_field, allowed in allowed_values.items():
            if _ancestor_reported(spec_field, reported_prefixes):
                continue
            value, type_err = _resolve_field(alert, spec_field)
            if type_err is not None:
                schema_err(type_err.split(" ", 1)[0], type_err)
                continue
            if value is None:
                continue
            items = value if isinstance(value, list) else [value]
            for item in items:
                if str(item) not in allowed:
                    findings.append(
                        Finding(
                            rel,
                            "E-VALUE",
                            f"alerts[{index}] ({kind}) {spec_field} {item!r} is not one of "
                            f"{list(allowed)}",
                        )
                    )

        for rule in value_rules:
            if _ancestor_reported(rule.spec_field, reported_prefixes):
                continue
            gate_val, type_err = _resolve_field(alert, rule.spec_field)
            if type_err is not None:
                schema_err(type_err.split(" ", 1)[0], type_err)
                continue
            if rule.present:
                triggered = gate_val is not None
            else:
                triggered = gate_val is not None and str(gate_val) == rule.equals
            if not triggered:
                continue
            why = (
                f"when {rule.spec_field} is set"
                if rule.present
                else f"when {rule.spec_field} is {rule.equals!r}"
            )
            for spec_field in rule.require:
                if _ancestor_reported(spec_field, reported_prefixes):
                    continue
                req_val, req_type_err = _resolve_field(alert, spec_field)
                if req_type_err is not None:
                    schema_err(req_type_err.split(" ", 1)[0], req_type_err)
                elif req_val is None:
                    findings.append(
                        Finding(
                            rel,
                            "E-SCHEMA",
                            f"alerts[{index}] ({kind}) requires {spec_field} {why}",
                        )
                    )
                    reported_prefixes.add(spec_field)
        return findings

    def _check_unique_alert_name(
        self,
        spec: dict,
        app: dict,
        alert: dict,
        index: int,
        kind: str,
        profile: Profile,
        rel: str,
        seen_names: dict[str, str],
        findings: list[Finding],
    ) -> None:
        if not profile.name_template:
            return
        raw_suffix = alert.get("name") if kind == "custom" else kind
        if not isinstance(raw_suffix, str) or not raw_suffix.strip():
            return
        env_val = str(spec.get("env") or "")
        try:
            rendered = profile.name_template.format(**app, alert=raw_suffix.strip(), env=env_val)
        except KeyError:
            return
        if "{env}" not in profile.name_template and env_val and env_val != self.config.env:
            rendered = f"{rendered} · {env_val}"
        prev = seen_names.get(rendered)
        if prev is not None:
            findings.append(
                Finding(
                    rel,
                    "E-DUPLICATE",
                    f"alerts[{index}] ({kind}) duplicate alert name {rendered!r} "
                    f"(already declared in {prev})",
                )
            )
        else:
            seen_names[rendered] = rel

    def _check_slos(
        self,
        spec: dict,
        app: dict,
        rel: str,
        profile: Profile,
        seen_alert_names: dict[str, str],
        seen_slo_names: dict[str, str],
    ) -> list[Finding]:
        findings: list[Finding] = []
        raw_slos = spec.get("slos")
        if not isinstance(raw_slos, list) or not raw_slos:
            return [Finding(rel, "E-SCHEMA", "slos must be a non-empty list when declared")]

        env_val = str(spec.get("env") or "")
        min_bad_events = (
            profile.slo_min_bad_events
            if profile.slo_min_bad_events is not None
            else self.config.slo_min_bad_events
        )

        for idx, slo in enumerate(raw_slos):
            if not isinstance(slo, dict):
                findings.append(Finding(rel, "E-SCHEMA", f"slos[{idx}] must be a mapping"))
                continue
            raw_name = slo.get("name")
            label = f"slos[{idx}] ({raw_name})" if isinstance(raw_name, str) and raw_name.strip() else f"slos[{idx}]"

            if self.config.strict_keys:
                extra = sorted(set(slo) - SLO_ALLOWED_KEYS)
                if extra:
                    findings.append(Finding(rel, "E-SCHEMA", f"{label} unknown key(s): {extra}"))

            if not isinstance(raw_name, str) or not raw_name.strip():
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires a non-empty name string"))
                slo_name = ""
            else:
                slo_name = raw_name.strip()

            if "description" in slo and slo["description"] is not None:
                if not isinstance(slo["description"], str):
                    findings.append(
                        Finding(rel, "E-VALUE", f"{label} description must be a string")
                    )

            method = slo.get("budgetingMethod")
            if method is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires budgetingMethod"))
            elif str(method) not in SLO_BUDGETING_METHODS:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} budgetingMethod {method!r} is not one of {list(SLO_BUDGETING_METHODS)}",
                    )
                )

            time_window = slo.get("timeWindow")
            if time_window is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires timeWindow"))
            elif str(time_window) not in SLO_TIME_WINDOWS:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} timeWindow {time_window!r} is not one of {list(SLO_TIME_WINDOWS)}",
                    )
                )

            target_val = self._check_slo_objectives(slo, label, rel, findings)
            self._check_slo_indicator(slo, method, label, rel, findings)

            exp_vol: float | None = None
            if "expectedHourlyVolume" in slo and slo["expectedHourlyVolume"] is not None:
                raw_vol = slo["expectedHourlyVolume"]
                if (
                    not isinstance(raw_vol, (int, float))
                    or isinstance(raw_vol, bool)
                    or not math.isfinite(raw_vol)
                    or raw_vol <= 0
                ):
                    findings.append(
                        Finding(
                            rel,
                            "E-VALUE",
                            f"{label} expectedHourlyVolume must be a finite number > 0, got {raw_vol!r}",
                        )
                    )
                else:
                    exp_vol = float(raw_vol)

            if slo_name:
                rendered_slo_name = format_slo_name(
                    self.config, profile, app, slo_name, env_val
                )
                dedup_key = rendered_slo_name or f"{profile.name}:{app.get(self.config.id_field, '')}:{slo_name}"
                prev = seen_slo_names.get(dedup_key)
                if prev is not None:
                    findings.append(
                        Finding(
                            rel,
                            "E-DUPLICATE",
                            f"{label} duplicate SLO name {dedup_key!r} (already declared in {prev})",
                        )
                    )
                else:
                    seen_slo_names[dedup_key] = rel

            raw_runbook = slo.get("runbook")
            has_slo_runbook = isinstance(raw_runbook, str) and bool(raw_runbook.strip())
            if not has_slo_runbook:
                findings.append(
                    Finding(
                        rel,
                        "W-NO-RUNBOOK",
                        f"{label} has no runbook — SLO alerts will carry no triage instructions",
                        is_error=False,
                    )
                )

            burn_rules = self._check_slo_alerts(
                slo, slo_name, label, app, env_val, profile, rel, seen_alert_names, findings
            )

            if min_bad_events is not None and target_val is not None and burn_rules:
                error_budget_fraction = (100.0 - target_val) / 100.0
                if method == "occurrences" and exp_vol is not None:
                    scored = [
                        (
                            exp_vol * hours * threshold * error_budget_fraction,
                            hours,
                            threshold,
                            prio,
                            alabel,
                        )
                        for hours, threshold, prio, alabel in burn_rules
                    ]
                    min_bad, hours, threshold, prio, alabel = min(
                        scored, key=lambda item: (item[0], item[1], item[2])
                    )
                    if min_bad < min_bad_events:
                        findings.append(
                            Finding(
                                rel,
                                "W-SLO-LOW-TRAFFIC",
                                f"{label} {alabel} ({prio}, {threshold}x over {hours}h) would fire on "
                                f"~{min_bad:.2f} bad event(s) at expectedHourlyVolume={exp_vol:g} "
                                f"and target={target_val:g}% (below threshold {min_bad_events:g}); "
                                "consider a longer lookbackWindow or higher burn threshold",
                                is_error=False,
                            )
                        )
                elif method == "timeslices":
                    ind_dict = slo.get("indicator") if isinstance(slo.get("indicator"), dict) else {}
                    win_str = str(ind_dict.get("window") or "")
                    slices_per_hr = _SLO_TIMESLICE_PER_HOUR.get(win_str)
                    if slices_per_hr is not None:
                        scored = [
                            (
                                slices_per_hr * hours * threshold * error_budget_fraction,
                                hours,
                                threshold,
                                prio,
                                alabel,
                            )
                            for hours, threshold, prio, alabel in burn_rules
                        ]
                        min_bad, hours, threshold, prio, alabel = min(
                            scored, key=lambda item: (item[0], item[1], item[2])
                        )
                        if min_bad < min_bad_events:
                            md = str(ind_dict.get("missingData") or "uncounted")
                            md_note = (
                                " (or fewer if windows have missing data)"
                                if md == "uncounted"
                                else ""
                            )
                            findings.append(
                                Finding(
                                    rel,
                                    "W-SLO-LOW-TRAFFIC",
                                    f"{label} {alabel} ({prio}, {threshold}x over {hours}h) would fire on "
                                    f"~{min_bad:.2f} bad {win_str} window(s){md_note} at "
                                    f"{slices_per_hr} window(s)/h and target={target_val:g}% "
                                    f"(below threshold {min_bad_events:g}); consider a longer "
                                    "lookbackWindow or higher burn threshold",
                                    is_error=False,
                                )
                            )

        return findings

    def _check_slo_objectives(
        self, slo: dict, label: str, rel: str, findings: list[Finding]
    ) -> float | None:
        objectives = slo.get("objectives")
        if objectives is None:
            findings.append(Finding(rel, "E-SCHEMA", f"{label} requires objectives"))
            return None
        if not isinstance(objectives, dict):
            findings.append(
                Finding(
                    rel,
                    "E-SCHEMA",
                    f"{label} objectives must be a mapping, got {type(objectives).__name__}",
                )
            )
            return None
        if self.config.strict_keys:
            extra = sorted(set(objectives) - {"target"})
            if extra:
                findings.append(
                    Finding(rel, "E-SCHEMA", f"{label} unknown key(s) in objectives: {extra}")
                )
        target = objectives.get("target")
        if target is None:
            findings.append(Finding(rel, "E-SCHEMA", f"{label} requires objectives.target"))
            return None
        if (
            not isinstance(target, (int, float))
            or isinstance(target, bool)
            or not math.isfinite(target)
            or not (0 < target < 100)
        ):
            findings.append(
                Finding(
                    rel,
                    "E-VALUE",
                    f"{label} objectives.target ({target!r}) must be a finite number strictly between 0 and 100",
                )
            )
            return None
        return float(target)

    def _check_slo_indicator(
        self, slo: dict, method: object, label: str, rel: str, findings: list[Finding]
    ) -> None:
        ind = slo.get("indicator")
        if ind is None:
            findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator"))
            return
        if not isinstance(ind, dict):
            findings.append(
                Finding(
                    rel,
                    "E-SCHEMA",
                    f"{label} indicator must be a mapping, got {type(ind).__name__}",
                )
            )
            return

        if method == "occurrences":
            if self.config.strict_keys:
                extra = sorted(set(ind) - SLO_OCCURRENCES_INDICATOR_KEYS)
                if extra:
                    findings.append(
                        Finding(rel, "E-SCHEMA", f"{label} unknown key(s) in indicator: {extra}")
                    )
            for req_key in ("good", "total"):
                val = ind.get(req_key)
                if val is None:
                    findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator.{req_key}"))
                elif not isinstance(val, str) or not val.strip():
                    findings.append(
                        Finding(
                            rel,
                            "E-VALUE",
                            f"{label} indicator.{req_key} must be a non-empty string, got {val!r}",
                        )
                    )
        elif method == "timeslices":
            if self.config.strict_keys:
                extra = sorted(set(ind) - SLO_TIMESLICES_INDICATOR_KEYS)
                if extra:
                    findings.append(
                        Finding(rel, "E-SCHEMA", f"{label} unknown key(s) in indicator: {extra}")
                    )
            query = ind.get("query")
            if query is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator.query"))
            elif not isinstance(query, str) or not query.strip():
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.query must be a non-empty string, got {query!r}",
                    )
                )
            win = ind.get("window")
            if win is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator.window"))
            elif str(win) not in SLO_TIMESLICE_WINDOWS:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.window {win!r} is not one of {list(SLO_TIMESLICE_WINDOWS)}",
                    )
                )
            op = ind.get("operator")
            if op is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator.operator"))
            elif str(op) not in SLO_TIMESLICE_OPERATORS:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.operator {op!r} is not one of {list(SLO_TIMESLICE_OPERATORS)}",
                    )
                )
            thr = ind.get("threshold")
            if thr is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires indicator.threshold"))
            elif (
                not isinstance(thr, (int, float))
                or isinstance(thr, bool)
                or not math.isfinite(thr)
            ):
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.threshold must be a finite number, got {thr!r}",
                    )
                )
            missing_data = ind.get("missingData")
            if missing_data is not None and str(missing_data) not in SLO_MISSING_DATA_STRATEGIES:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.missingData {missing_data!r} is not one of "
                        f"{list(SLO_MISSING_DATA_STRATEGIES)}",
                    )
                )

        if "metricLabels" in ind and ind["metricLabels"] is not None:
            raw_labels = ind["metricLabels"]
            if not isinstance(raw_labels, list):
                findings.append(
                    Finding(rel, "E-VALUE", f"{label} indicator.metricLabels must be a list")
                )
            elif len(raw_labels) > 10:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} indicator.metricLabels may declare at most 10 labels, got {len(raw_labels)}",
                    )
                )
            else:
                for lidx, entry in enumerate(raw_labels):
                    if not isinstance(entry, dict):
                        findings.append(
                            Finding(
                                rel,
                                "E-SCHEMA",
                                f"{label} indicator.metricLabels[{lidx}] must be a mapping",
                            )
                        )
                        continue
                    if self.config.strict_keys:
                        extra_l = sorted(set(entry) - SLO_METRIC_LABEL_KEYS)
                        if extra_l:
                            findings.append(
                                Finding(
                                    rel,
                                    "E-SCHEMA",
                                    f"{label} unknown key(s) in indicator.metricLabels[{lidx}]: {extra_l}",
                                )
                            )
                    for req_k in ("source", "target"):
                        lv = entry.get(req_k)
                        if not isinstance(lv, str) or not lv.strip():
                            findings.append(
                                Finding(
                                    rel,
                                    "E-SCHEMA",
                                    f"{label} indicator.metricLabels[{lidx}] requires non-empty {req_k}",
                                )
                            )
                            continue
                        cleaned_lv = lv.strip().removeprefix("$d.") if req_k == "source" else lv.strip()
                        if not cleaned_lv:
                            findings.append(
                                Finding(
                                    rel,
                                    "E-VALUE",
                                    f"{label} indicator.metricLabels[{lidx}].{req_k} must not be empty after stripping '$d.'",
                                )
                            )
                        elif len(cleaned_lv) > _E2M_LABEL_MAX_LEN:
                            findings.append(
                                Finding(
                                    rel,
                                    "E-VALUE",
                                    f"{label} indicator.metricLabels[{lidx}].{req_k} length "
                                    f"({len(cleaned_lv)}) exceeds max {_E2M_LABEL_MAX_LEN}",
                                )
                            )
                        elif req_k == "target" and not _E2M_TARGET_LABEL_RE.match(cleaned_lv):
                            findings.append(
                                Finding(
                                    rel,
                                    "E-VALUE",
                                    f"{label} indicator.metricLabels[{lidx}].target {cleaned_lv!r} "
                                    "must match ^[A-Za-z0-9_/-]+$",
                                )
                            )

    def _check_slo_alerts(
        self,
        slo: dict,
        slo_name: str,
        slo_label: str,
        app: dict,
        env_val: str,
        profile: Profile,
        rel: str,
        seen_alert_names: dict[str, str],
        findings: list[Finding],
    ) -> list[tuple[int, float, str, str]]:
        """Validate SLO alerts and return burn-rate rule tuples (hours, threshold, priority, label)."""
        raw_alerts = slo.get("alerts")
        if raw_alerts is None or raw_alerts == []:
            findings.append(
                Finding(
                    rel,
                    "W-SLO-NO-ALERT",
                    f"{slo_label} has no alerts — add at least one burn_rate or error_budget alert",
                    is_error=False,
                )
            )
            return []
        if not isinstance(raw_alerts, list):
            findings.append(Finding(rel, "E-SCHEMA", f"{slo_label} alerts must be a list"))
            return []

        burn_rules: list[tuple[int, float, str, str]] = []
        for aidx, alert in enumerate(raw_alerts):
            alabel = f"{slo_label}.alerts[{aidx}]"
            if not isinstance(alert, dict):
                findings.append(Finding(rel, "E-SCHEMA", f"{alabel} must be a mapping"))
                continue
            kind = alert.get("kind")
            if kind is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{alabel} requires kind"))
                continue
            if str(kind) not in SLO_ALERT_KINDS:
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{alabel} kind {kind!r} is not one of {list(SLO_ALERT_KINDS)}",
                    )
                )
                continue

            if self.config.strict_keys:
                allowed = (
                    SLO_ALERT_COMMON_KEYS | SLO_BURN_RATE_EXTRA_KEYS
                    if kind == "burn_rate"
                    else SLO_ALERT_COMMON_KEYS
                )
                extra = sorted(set(alert) - allowed)
                if extra:
                    findings.append(Finding(rel, "E-SCHEMA", f"{alabel} ({kind}) unknown key(s): {extra}"))

            suffix = kind
            if "name" in alert and alert["name"] is not None:
                if not isinstance(alert["name"], str) or not alert["name"].strip():
                    findings.append(
                        Finding(rel, "E-VALUE", f"{alabel} ({kind}) name must be a non-empty string")
                    )
                else:
                    suffix = alert["name"].strip()

            hours: int | None = None
            if kind == "burn_rate":
                mode = alert.get("mode")
                if mode is None:
                    findings.append(Finding(rel, "E-SCHEMA", f"{alabel} (burn_rate) requires mode"))
                elif str(mode) not in SLO_BURN_RATE_MODES:
                    findings.append(
                        Finding(
                            rel,
                            "E-VALUE",
                            f"{alabel} (burn_rate) mode {mode!r} is not one of {list(SLO_BURN_RATE_MODES)}",
                        )
                    )
                lw = alert.get("lookbackWindow")
                if lw is None:
                    findings.append(
                        Finding(rel, "E-SCHEMA", f"{alabel} (burn_rate) requires lookbackWindow")
                    )
                else:
                    m = _WHOLE_HOURS_RE.match(lw) if isinstance(lw, str) else None
                    if not m:
                        findings.append(
                            Finding(
                                rel,
                                "E-VALUE",
                                f"{alabel} (burn_rate) lookbackWindow {lw!r} must be whole hours "
                                "(e.g. '1h', '6h', '24h')",
                            )
                        )
                    else:
                        hours = int(m.group(1))

            # Validate optional common alert fields
            if "enabled" in alert and alert["enabled"] is not None:
                if not isinstance(alert["enabled"], bool):
                    findings.append(
                        Finding(rel, "E-VALUE", f"{alabel} ({kind}) enabled must be a boolean")
                    )
                elif alert["enabled"] is False:
                    reason = alert.get("disabled_reason")
                    if not isinstance(reason, str) or not reason.strip():
                        findings.append(
                            Finding(
                                rel,
                                "E-SCHEMA",
                                f"{alabel} ({kind}) requires disabled_reason when enabled is False",
                            )
                        )
            for bool_field in ("notify_on_resolved",):
                if bool_field in alert and alert[bool_field] is not None:
                    if not isinstance(alert[bool_field], bool):
                        findings.append(
                            Finding(rel, "E-VALUE", f"{alabel} ({kind}) {bool_field} must be a boolean")
                        )
            for int_field in ("incident_minutes", "renotify_minutes"):
                if int_field in alert and alert[int_field] is not None:
                    iv = alert[int_field]
                    if not isinstance(iv, int) or isinstance(iv, bool) or iv < 1:
                        findings.append(
                            Finding(
                                rel,
                                "E-VALUE",
                                f"{alabel} ({kind}) {int_field} must be a positive integer (>= 1), got {iv!r}",
                            )
                        )
            if "active_hours" in alert and alert["active_hours"] is not None:
                self._check_slo_active_hours(alert["active_hours"], f"{alabel} ({kind})", rel, findings)

            rules = alert.get("rules")
            if rules is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{alabel} ({kind}) requires rules"))
            elif not isinstance(rules, list) or not (1 <= len(rules) <= 5):
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{alabel} ({kind}) rules must be a list of 1 to 5 rules",
                    )
                )
            else:
                seen_prios: set[str] = set()
                for ridx, rule in enumerate(rules):
                    rlabel = f"{alabel} ({kind}).rules[{ridx}]"
                    if not isinstance(rule, dict):
                        findings.append(Finding(rel, "E-SCHEMA", f"{rlabel} must be a mapping"))
                        continue
                    if self.config.strict_keys:
                        extra_r = sorted(set(rule) - SLO_ALERT_RULE_KEYS)
                        if extra_r:
                            findings.append(
                                Finding(rel, "E-SCHEMA", f"{rlabel} unknown key(s): {extra_r}")
                            )
                    prio = rule.get("priority")
                    valid_prio = False
                    if prio is None:
                        findings.append(Finding(rel, "E-SCHEMA", f"{rlabel} requires priority"))
                    elif str(prio) not in SLO_PRIORITIES:
                        findings.append(
                            Finding(
                                rel,
                                "E-VALUE",
                                f"{rlabel} priority {prio!r} is not one of {list(SLO_PRIORITIES)}",
                            )
                        )
                    elif str(prio) in seen_prios:
                        findings.append(
                            Finding(
                                rel,
                                "E-VALUE",
                                f"{rlabel} duplicate priority {prio!r} within {alabel}",
                            )
                        )
                    else:
                        seen_prios.add(str(prio))
                        valid_prio = True

                    thr = rule.get("threshold")
                    if thr is None:
                        findings.append(Finding(rel, "E-SCHEMA", f"{rlabel} requires threshold"))
                    elif (
                        not isinstance(thr, (int, float))
                        or isinstance(thr, bool)
                        or not math.isfinite(thr)
                    ):
                        findings.append(
                            Finding(
                                rel,
                                "E-VALUE",
                                f"{rlabel} threshold must be a finite number, got {thr!r}",
                            )
                        )
                    elif kind == "burn_rate":
                        if thr <= 0:
                            findings.append(
                                Finding(
                                    rel,
                                    "E-VALUE",
                                    f"{rlabel} burn_rate threshold ({thr}) must be > 0",
                                )
                            )
                        elif hours is not None and valid_prio:
                            burn_rules.append((hours, float(thr), str(prio), f"alerts[{aidx}] ({suffix})"))
                    elif kind == "error_budget":
                        if not (0 <= thr <= 100):
                            findings.append(
                                Finding(
                                    rel,
                                    "E-VALUE",
                                    f"{rlabel} error_budget threshold ({thr}) must be between 0 and 100",
                                )
                            )

            if slo_name:
                rendered_alert = format_slo_alert_name(
                    self.config, profile, app, slo_name, str(suffix), env_val
                )
                if rendered_alert is not None:
                    prev = seen_alert_names.get(rendered_alert)
                    if prev is not None:
                        findings.append(
                            Finding(
                                rel,
                                "E-DUPLICATE",
                                f"{alabel} ({kind}) duplicate alert name {rendered_alert!r} "
                                f"(already declared in {prev})",
                            )
                        )
                    else:
                        seen_alert_names[rendered_alert] = rel

        return burn_rules

    def _check_slo_active_hours(
        self, raw: object, label: str, rel: str, findings: list[Finding]
    ) -> None:
        if not isinstance(raw, dict):
            findings.append(
                Finding(rel, "E-SCHEMA", f"{label} active_hours must be a mapping, got {type(raw).__name__}")
            )
            return
        if self.config.strict_keys:
            extra = sorted(set(raw) - SLO_ACTIVE_HOURS_KEYS)
            if extra:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} unknown key(s) in active_hours: {extra}"))
        days = raw.get("days")
        if days is None:
            findings.append(Finding(rel, "E-SCHEMA", f"{label} requires active_hours.days"))
        elif not isinstance(days, list) or not days:
            findings.append(Finding(rel, "E-VALUE", f"{label} active_hours.days must be a non-empty list"))
        else:
            for d in days:
                if str(d).lower() not in SLO_DAYS_OF_WEEK:
                    findings.append(
                        Finding(
                            rel,
                            "E-VALUE",
                            f"{label} active_hours.days {d!r} is not one of {list(SLO_DAYS_OF_WEEK)}",
                        )
                    )
        for slot in ("start", "end"):
            sv = raw.get(slot)
            if sv is None:
                findings.append(Finding(rel, "E-SCHEMA", f"{label} requires active_hours.{slot}"))
            elif not isinstance(sv, str) or not _HHMM_RE.match(sv):
                findings.append(
                    Finding(
                        rel,
                        "E-VALUE",
                        f"{label} active_hours.{slot} must be HH:MM (00:00..23:59), got {sv!r}",
                    )
                )

    def _check_paths(self, app: dict, abs_path: str, rel: str, profile: Profile) -> list[Finding]:
        """Spec fields that must agree with where the spec sits in the tree."""
        findings = []
        spec_dir = os.path.dirname(abs_path)
        for rule in profile.path_rules:
            value = app.get(rule.spec_field)
            if not value:
                continue
            directory = spec_dir
            for _ in range(rule.ancestor):
                directory = os.path.dirname(directory)
            actual = os.path.basename(directory)
            if actual != f"{rule.prefix}{value}":
                findings.append(
                    Finding(
                        rel,
                        "E-PATH",
                        f"app.{rule.spec_field} {value!r} disagrees with the directory "
                        f"{rule.ancestor} level(s) up ({actual!r}, expected "
                        f"{rule.prefix + str(value)!r})",
                    )
                )
        return findings

    def _check_inventory_and_fields(
        self, app: dict, abs_path: str, rel: str, profile: Profile
    ) -> list[Finding]:
        """Owner listed in the inventory, and fields derived from its id + variant."""
        if profile.inventory is None:
            return []
        findings: list[Finding] = []
        owner_id = app.get(self.config.id_field)
        inventory_path = self._inventory_for(abs_path, profile)
        entries = read_inventory(
            inventory_path, profile.inventory.entry_pattern, profile.inventory.default_variant
        )
        variant = entries.get(owner_id or "")
        if owner_id and variant is None:
            findings.append(
                Finding(
                    rel,
                    "E-INVENTORY",
                    f"{owner_id!r} has no entry in "
                    f"{os.path.relpath(inventory_path, self.config.root)}",
                )
            )
            return findings

        for spec_field, template in profile.field_rules.items():
            expected = template.format(
                id=owner_id, variant=profile.variant_values.get(variant or "", variant or "")
            )
            if app.get(spec_field) != expected:
                findings.append(
                    Finding(
                        rel,
                        "E-FIELD",
                        f"app.{spec_field} {app.get(spec_field)!r} != {expected!r} "
                        f"(inventory variant is {variant!r})",
                    )
                )
        return findings

    def _check_unit(self, app: dict, rel: str, profile: Profile) -> list[Finding]:
        unit = app.get(self.config.unit_field)
        if not unit or not self.config.unit_sources_glob:
            return []
        units = self._units
        if units is None:
            units = self._units = extract_units(
                self.config.root, self.config.unit_sources_glob, self.config.unit_pattern
            )
        if unit not in {name + profile.unit_suffix for name in units}:
            return [
                Finding(
                    rel,
                    "E-UNIT",
                    f"{unit!r} matches no name extracted from "
                    f"{self.config.unit_sources_glob} — renamed or removed",
                )
            ]
        return []

    def _check_identifiers(self, spec: dict, rel: str, profile: Profile) -> list[Finding]:
        """Every identifier an alert's query references must exist in tracked sources."""
        findings: list[Finding] = []
        raw_alerts = spec.get("alerts")
        for alert in raw_alerts if isinstance(raw_alerts, list) else ():
            if not isinstance(alert, dict):
                continue
            kind = alert.get("kind")
            if kind == "custom":
                query = alert.get(self.config.custom_query_field) or ""
                if not isinstance(query, str):
                    continue
                identifiers: tuple[str, ...] = ()
                for pattern in self.config.query_identifier_patterns:
                    identifiers += tuple(re.findall(pattern, query))
            elif kind in profile.kinds:
                identifiers = profile.kinds[kind].tokens
            else:
                continue
            for identifier in identifiers:
                if not identifier_exists(self.config.root, identifier, self.config.source_globs):
                    findings.append(
                        Finding(
                            rel,
                            "E-TOKEN",
                            f"alert kind {kind!r} references '{identifier}' but no tracked "
                            "source defines it — renamed? Update the emitting code or the "
                            "spec (and re-apply)",
                        )
                    )
        raw_slos = spec.get("slos")
        for slo in raw_slos if isinstance(raw_slos, list) else ():
            if not isinstance(slo, dict):
                continue
            ind = slo.get("indicator")
            if not isinstance(ind, dict):
                continue
            slo_name = str(slo.get("name") or "?")
            for field_key in ("good", "total", "query"):
                query = ind.get(field_key)
                if not isinstance(query, str) or not query.strip():
                    continue
                for pattern in self.config.query_identifier_patterns:
                    for identifier in re.findall(pattern, query):
                        if not identifier_exists(
                            self.config.root, identifier, self.config.source_globs
                        ):
                            findings.append(
                                Finding(
                                    rel,
                                    "E-TOKEN",
                                    f"slo {slo_name!r} indicator.{field_key} references "
                                    f"'{identifier}' but no tracked source defines it — "
                                    "renamed? Update the emitting code or the spec (and re-apply)",
                                )
                            )
        return findings

    def _check_file_refs(
        self, spec: dict, abs_path: str, rel: str, profile: Profile
    ) -> list[Finding]:
        """Spec fields naming a sibling file (e.g. a dashboard model) must resolve."""
        findings = []
        spec_dir = os.path.dirname(abs_path)
        for field_name in profile.file_ref_fields:
            referenced = spec.get(field_name)
            if referenced and not os.path.isfile(os.path.join(spec_dir, referenced)):
                findings.append(
                    Finding(
                        rel,
                        "E-FILEREF",
                        f"{field_name}: {referenced!r} does not exist next to the spec",
                    )
                )
        return findings

    def _uncovered(self, profile: Profile, spec_rels: list[str]) -> list[Finding]:
        """Owners the inventory lists that no spec covers."""
        if profile.inventory is None:
            return []
        covered = {os.path.basename(os.path.dirname(rel)) for rel in spec_rels}
        findings = []
        for inventory_rel in discover(self.config.root, profile.inventory.glob):
            entries = read_inventory(
                os.path.join(self.config.root, inventory_rel),
                profile.inventory.entry_pattern,
                profile.inventory.default_variant,
            )
            for owner_id in entries:
                if owner_id not in covered:
                    findings.append(
                        Finding(
                            inventory_rel,
                            "W-UNMONITORED",
                            f"{owner_id!r} is in the inventory but has no spec",
                            is_error=False,
                        )
                    )
        return findings

    def _inventory_for(self, spec_abs_path: str, profile: Profile) -> str:
        """The inventory file governing this spec: the nearest match walking upward."""
        assert profile.inventory is not None
        candidates = {
            os.path.join(self.config.root, rel)
            for rel in discover(self.config.root, profile.inventory.glob)
        }
        directory = os.path.dirname(spec_abs_path)
        while True:
            for candidate in candidates:
                if os.path.dirname(candidate) == directory:
                    return candidate
            parent = os.path.dirname(directory)
            if parent == directory:
                return next(iter(sorted(candidates)), "")
            directory = parent


def _validate_type_rule(
    container: dict, field_path: str, value: object, rule: FieldTypeRule
) -> str | None:
    if rule.kind == "bool":
        if not isinstance(value, bool):
            return f"{field_path} must be a boolean, got {value!r}"
        return None
    if rule.kind == "str":
        if not isinstance(value, str) or not value.strip():
            return f"{field_path} must be a non-empty string, got {value!r}"
        return None
    if rule.kind == "str_or_empty":
        if not isinstance(value, str):
            return f"{field_path} must be a string, got {value!r}"
        return None
    if rule.kind == "str_list":
        if (
            not isinstance(value, list)
            or not value
            or not all(isinstance(item, str) and item.strip() for item in value)
        ):
            return f"{field_path} must be a non-empty list of non-empty strings, got {value!r}"
        return None
    if rule.kind == "hhmm":
        if not isinstance(value, str) or not _HHMM_RE.match(value):
            return f"{field_path} must be HH:MM (00:00..23:59), got {value!r}"
        return None

    if rule.kind in ("pos_int", "nonneg_int", "int"):
        if not isinstance(value, int) or isinstance(value, bool):
            return f"{field_path} must be an integer, got {value!r}"
        if rule.kind == "pos_int" and value < 1:
            return f"{field_path} must be a positive integer (>= 1), got {value!r}"
        if rule.kind == "nonneg_int" and value < 0:
            return f"{field_path} must be a non-negative integer (>= 0), got {value!r}"
        num_val: int | float = value
    else:
        if not isinstance(value, (int, float)) or isinstance(value, bool) or not math.isfinite(value):
            return f"{field_path} must be a finite number, got {value!r}"
        num_val = value

    if rule.gt is not None and not (num_val > rule.gt):
        return f"{field_path} ({num_val}) must be > {rule.gt}"
    if rule.gte is not None and not (num_val >= rule.gte):
        return f"{field_path} ({num_val}) must be >= {rule.gte}"
    if rule.lt is not None and not (num_val < rule.lt):
        return f"{field_path} ({num_val}) must be < {rule.lt}"
    if rule.lte is not None and not (num_val <= rule.lte):
        return f"{field_path} ({num_val}) must be <= {rule.lte}"
    if rule.lte_field is not None:
        other_val, _ = _resolve_field(container, rule.lte_field)
        if (
            isinstance(other_val, (int, float))
            and not isinstance(other_val, bool)
            and math.isfinite(other_val)
            and num_val > other_val
        ):
            return f"{field_path} ({num_val}) must not exceed {rule.lte_field} ({other_val})"
    return None


def _resolve_field(mapping: dict, field_path: str) -> tuple[object, str | None]:
    """Walk a dotted field path across nested mappings.

    Returns (value, type_error). When an intermediate segment is set to a scalar or
    list instead of a mapping, `type_error` names that segment so a prose string where
    a structured block was declared fails with E-SCHEMA instead of reading as absent.
    """
    current: object = mapping
    parts = field_path.split(".")
    for idx, part in enumerate(parts):
        if not isinstance(current, dict):
            prefix = ".".join(parts[:idx])
            return None, f"{prefix} must be a mapping, got {type(current).__name__}"
        if part not in current:
            return None, None
        current = current[part]
        if current is None:
            return None, None
    return current, None


def format_slo_name(
    config: Config, profile: Profile, app: dict, slo_name: str, env_val: str
) -> str | None:
    """Render deterministic SLO name from `slo_name_template` (or `name_template`)."""
    tmpl = profile.slo_name_template or profile.name_template
    if not tmpl:
        return None
    try:
        rendered = tmpl.format(**app, slo=slo_name, alert=slo_name, env=env_val)
    except KeyError:
        return None
    if "{env}" not in tmpl and env_val and env_val != config.env:
        rendered = f"{rendered} · {env_val}"
    return rendered


def format_slo_alert_name(
    config: Config,
    profile: Profile,
    app: dict,
    slo_name: str,
    alert_suffix: str,
    env_val: str,
) -> str | None:
    """Render deterministic SLO alert name from `name_template`."""
    if not profile.name_template:
        return None
    combined = f"{slo_name} · {alert_suffix}"
    try:
        rendered = profile.name_template.format(**app, alert=combined, slo=slo_name, env=env_val)
    except KeyError:
        return None
    if "{env}" not in profile.name_template and env_val and env_val != config.env:
        rendered = f"{rendered} · {env_val}"
    return rendered


def _ancestor_reported(field_path: str, reported: set[str]) -> bool:
    """True when an ancestor of `field_path` has already produced a schema finding."""
    parts = field_path.split(".")
    return any(".".join(parts[:i]) in reported for i in range(1, len(parts)))
