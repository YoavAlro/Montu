"""The monitoring estate view — generated live from the tree, never a checked-in index."""

from __future__ import annotations

import os

import yaml

from montu.config import Config, Profile
from montu.repo import discover, discover_all, read_inventory


def print_estate(config: Config) -> int:
    for profile in config.profiles.values():
        print(f"profile: {profile.name}")
        spec_rels = discover_all(config.root, profile.spec_globs)
        specs_by_owner = {os.path.basename(os.path.dirname(rel)): rel for rel in spec_rels}
        for owner in _owners(config, profile, specs_by_owner):
            rel = specs_by_owner.get(owner)
            if rel is None:
                print(f"  {owner}: UNMONITORED — no spec")
                continue
            _print_spec_line(config, owner, rel)
    return 0


def _owners(config: Config, profile: Profile, specs_by_owner: dict[str, str]) -> list[str]:
    """Everything this profile should cover: inventory entries when one exists (so gaps
    show), otherwise just the specs that exist."""
    owners = set(specs_by_owner)
    if profile.inventory is not None:
        for inventory_rel in discover(config.root, profile.inventory.glob):
            owners.update(
                read_inventory(
                    os.path.join(config.root, inventory_rel),
                    profile.inventory.entry_pattern,
                    profile.inventory.default_variant,
                )
            )
    return sorted(owners)


def _print_spec_line(config: Config, owner: str, rel: str) -> None:
    try:
        with open(os.path.join(config.root, rel), encoding="utf-8") as handle:
            spec = yaml.safe_load(handle) or {}
    except yaml.YAMLError:
        print(f"  {owner}: {rel} (UNPARSEABLE)")
        return
    raw_alerts = spec.get("alerts")
    alerts = raw_alerts if isinstance(raw_alerts, list) else []
    kinds = []
    with_runbook = 0
    for alert in alerts:
        kind = (alert if isinstance(alert, dict) else {}).get("kind", "?")
        kinds.append(alert.get("name") if isinstance(alert, dict) and kind == "custom" else kind)
        raw_rb = (alert if isinstance(alert, dict) else {}).get("runbook")
        if isinstance(raw_rb, str) and raw_rb.strip():
            with_runbook += 1
    dashboard = "dashboard" if spec.get("dashboard") else "no dashboard"
    print(f"  {owner}: {rel}")
    print(
        f"    alerts: {', '.join(str(k) for k in kinds) or 'none'} — "
        f"{with_runbook}/{len(alerts)} runbooks, {dashboard}"
    )
    raw_slos = spec.get("slos")
    slos = raw_slos if isinstance(raw_slos, list) else []
    if slos:
        slo_names = [str((s if isinstance(s, dict) else {}).get("name", "?")) for s in slos]
        slo_rb = sum(
            1
            for s in slos
            if isinstance(s, dict) and isinstance(s.get("runbook"), str) and s.get("runbook", "").strip()
        )
        slo_alerts = sum(
            len(s.get("alerts")) if isinstance(s, dict) and isinstance(s.get("alerts"), list) else 0
            for s in slos
        )
        print(
            f"    slos: {', '.join(slo_names)} — "
            f"{slo_rb}/{len(slos)} runbooks, {slo_alerts} slo alert(s)"
        )
