"""Stdlib HTTP clients for Coralogix OpenAPI v5 (AlertDefs v3, Events2Metrics v2, SLOs v1)."""

from __future__ import annotations

import http.client
import json
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

_PAGE_SIZE = 1000
_IDEMPOTENT_RETRIES = 3

TransportFn = Callable[[str, str, dict[str, str], bytes | None], tuple[int, bytes]]

# Documented Coralogix RBAC permissions per OpenAPI v5 service and operation type.
SERVICE_PERMISSIONS: dict[str, dict[str, tuple[str, ...]]] = {
    "alerts": {
        "read": ("alerts:ReadConfig",),
        "write": ("alerts:UpdateConfig",),
    },
    "events2metrics": {
        "read": ("LOGS.EVENTS2METRICS:READCONFIG",),
        "write": ("LOGS.EVENTS2METRICS:UPDATECONFIG",),
    },
    "slos": {
        "read": ("SLO:READCONFIG",),
        "write": ("SLO:UPDATECONFIG",),
    },
}

_NO_METRIC_DATA_PHRASES = (
    "no data found",
    "no data points",
    "no data available",
    "no metric data",
    "metric has no data",
    "metric does not exist",
    "metrics do not exist",
    "metric not found",
    "metrics not found",
    "no time series",
    "no timeseries",
    "no series found",
    "not reporting data",
    "query returned no data",
)

_PERMANENT_VALIDATION_PHRASES = (
    "query specified",
    "missing required",
    "required field",
    "syntax error",
    "parse error",
    "invalid syntax",
    "malformed",
    "unsupported",
    "must be",
)


class CoralogixHttpError(RuntimeError):
    """HTTP status failure returned by a Coralogix OpenAPI v5 service."""

    def __init__(self, method: str, url: str, status_code: int, body_text: str):
        super().__init__(f"Coralogix {method} {url} failed with HTTP {status_code}: {body_text}")
        self.method = method
        self.url = url
        self.status_code = status_code
        self.body_text = body_text


class CoralogixPermissionError(CoralogixHttpError):
    """Raised on 401/403 with actionable Coralogix permission guidance."""

    def __init__(
        self,
        method: str,
        url: str,
        status_code: int,
        body_text: str,
        *,
        service: str,
        required_permissions: tuple[str, ...],
        api_key_env: str = "",
    ):
        perms_str = ", ".join(required_permissions)
        key_hint = f" (key from ${api_key_env})" if api_key_env else ""
        extra = (
            " (for SLO threshold alerts, custom roles may also need ALERTS:SLOMGMTREADCONFIG / "
            "ALERTS:SLOMGMTUPDATECONFIG)"
            if service == "alerts"
            else ""
        )
        msg = (
            f"Coralogix {service} {method} {url} denied with HTTP {status_code}{key_hint}: "
            f"grant permission(s) [{perms_str}] to the Coralogix API key{extra}. "
            f"Response: {body_text}"
        )
        RuntimeError.__init__(self, msg)
        self.method = method
        self.url = url
        self.status_code = status_code
        self.body_text = body_text
        self.service = service
        self.required_permissions = required_permissions
        self.api_key_env = api_key_env


def _extract_error_messages(body_text: str) -> list[str]:
    """Extract structured message/reason strings from a JSON error body, or fall back to raw text."""
    try:
        parsed = json.loads(body_text)
    except ValueError:
        return [body_text]
    if not isinstance(parsed, dict):
        return [body_text]
    texts: list[str] = []
    for key in ("message", "error", "reason", "detail"):
        val = parsed.get(key)
        if isinstance(val, str) and val.strip():
            texts.append(val)
    details = parsed.get("details")
    if isinstance(details, list):
        for item in details:
            if isinstance(item, dict):
                for key in ("message", "reason", "detail"):
                    val = item.get(key)
                    if isinstance(val, str) and val.strip():
                        texts.append(val)
            elif isinstance(item, str) and item.strip():
                texts.append(item)
    return texts or [body_text]


def is_no_metric_data_error(exc: CoralogixHttpError) -> bool:
    """True when Coralogix rejected SLO creation because the backing metric has no data yet.

    Intentionally narrow: permanent schema/syntax validation errors (e.g. "no metric query
    specified") must fail apply rather than deferring indefinitely.
    """
    if isinstance(exc, CoralogixPermissionError):
        return False
    if exc.status_code not in (400, 422):
        return False
    messages = [msg.lower() for msg in _extract_error_messages(exc.body_text)]
    if any(
        bad in msg for msg in messages for bad in _PERMANENT_VALIDATION_PHRASES
    ):
        return False
    return any(
        phrase in msg for msg in messages for phrase in _NO_METRIC_DATA_PHRASES
    )


@dataclass
class CoralogixAlertDef:
    """Stored Coralogix alert definition and its user-authored properties."""

    id: str
    properties: dict[str, Any]
    status: str = ""
    updated_time: str = ""


@dataclass
class CoralogixE2M:
    """Stored Coralogix Events2Metrics v2 rule."""

    id: str
    name: str
    raw: dict[str, Any]


@dataclass
class CoralogixSLO:
    """Stored Coralogix SLO (SLOs service v1 / SLO v2)."""

    id: str
    name: str
    raw: dict[str, Any]


def _urllib_transport(
    method: str, url: str, headers: dict[str, str], body: bytes | None
) -> tuple[int, bytes]:
    req = urllib.request.Request(url, data=body, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        with exc:
            return exc.code, exc.read()


class _CoralogixHttpBase:
    """Shared stdlib HTTP transport, retry, and permission-error handling."""

    _service_name: str = ""

    def __init__(
        self,
        api_key: str,
        domain: str,
        base_path: str,
        *,
        transport: TransportFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        api_key_env: str = "",
    ):
        self._base_url = f"https://api.{domain}/mgmt/openapi/5{base_path}"
        self._transport = transport or _urllib_transport
        self._sleep = sleep_fn
        self._api_key_env = api_key_env
        self._headers = {
            "Authorization": f"Bearer {api_key}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "montu-coralogix/0.8",
        }

    def _request(
        self, method: str, path: str, payload: dict[str, Any] | None = None
    ) -> Any:
        max_attempts = 1 if method == "POST" else _IDEMPOTENT_RETRIES
        url = f"{self._base_url}{path}"
        encoded = json.dumps(payload).encode() if payload is not None else None
        for attempt in range(max_attempts):
            try:
                status, raw = self._transport(method, url, self._headers, encoded)
            except (urllib.error.URLError, TimeoutError, OSError, http.client.HTTPException):
                if attempt < max_attempts - 1:
                    self._sleep(2**attempt)
                    continue
                raise
            if 200 <= status < 300:
                return json.loads(raw.decode()) if raw else None
            if (status >= 500 or status == 429) and attempt < max_attempts - 1:
                self._sleep(2**attempt)
                continue
            body_text = raw.decode(errors="replace")
            if status in (401, 403):
                op = "read" if method == "GET" else "write"
                perms = SERVICE_PERMISSIONS.get(self._service_name, {}).get(op, ())
                raise CoralogixPermissionError(
                    method,
                    url,
                    status,
                    body_text,
                    service=self._service_name,
                    required_permissions=perms,
                    api_key_env=self._api_key_env,
                )
            raise CoralogixHttpError(method, url, status, body_text)


class CoralogixAlertsClient(_CoralogixHttpBase):
    """List, create, and replace Coralogix v3 alert definitions."""

    _service_name = "alerts"

    def __init__(
        self,
        api_key: str,
        domain: str,
        *,
        transport: TransportFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        api_key_env: str = "",
    ):
        super().__init__(
            api_key,
            domain,
            "/alerts/alerts/v3",
            transport=transport,
            sleep_fn=sleep_fn,
            api_key_env=api_key_env,
        )

    def list_alerts(self, page_size: int = _PAGE_SIZE) -> list[CoralogixAlertDef]:
        """Return every accessible alert definition in the team, failing on pagination cycles."""
        results: list[CoralogixAlertDef] = []
        seen_tokens: set[str] = set()
        page_token = ""
        while True:
            params: dict[str, Any] = {"pagination.page_size": page_size}
            if page_token:
                params["pagination.page_token"] = page_token
            query_string = urllib.parse.urlencode(params)
            body = self._request("GET", f"?{query_string}") or {}
            for entry in body.get("alertDefs") or []:
                results.append(self._parse(entry))
            next_token = str((body.get("pagination") or {}).get("nextPageToken") or "")
            if not next_token:
                break
            if next_token in seen_tokens:
                raise RuntimeError(
                    f"Coralogix list_alerts pagination cycle detected on token {next_token!r}"
                )
            seen_tokens.add(next_token)
            page_token = next_token
        return results

    def create_alert(self, properties: dict[str, Any]) -> CoralogixAlertDef:
        """Create a new alert definition (never retried on 5xx to prevent duplicate alerts)."""
        body = self._request("POST", "", {"alertDefProperties": properties}) or {}
        return self._parse(body.get("alertDef") or body)

    def replace_alert(self, alert_id: str, properties: dict[str, Any]) -> CoralogixAlertDef:
        """Replace an existing alert definition in full by persistent ID."""
        body = self._request("PUT", "", {"id": alert_id, "alertDefProperties": properties}) or {}
        return self._parse(body.get("alertDef") or body)

    @staticmethod
    def _parse(entry: dict[str, Any]) -> CoralogixAlertDef:
        return CoralogixAlertDef(
            id=entry.get("id", ""),
            properties=entry.get("alertDefProperties") or {},
            status=entry.get("status", ""),
            updated_time=entry.get("updatedTime", ""),
        )


class CoralogixE2MClient(_CoralogixHttpBase):
    """List, create, replace, and delete Coralogix Events2Metrics v2 rules."""

    _service_name = "events2metrics"

    def __init__(
        self,
        api_key: str,
        domain: str,
        *,
        transport: TransportFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        api_key_env: str = "",
    ):
        super().__init__(
            api_key,
            domain,
            "/events2metrics/events2metrics/v2",
            transport=transport,
            sleep_fn=sleep_fn,
            api_key_env=api_key_env,
        )

    def list_e2ms(self) -> list[CoralogixE2M]:
        body = self._request("GET", "") or {}
        return [self._parse(entry) for entry in body.get("e2m") or []]

    def create_e2m(self, params: dict[str, Any]) -> CoralogixE2M:
        """Create a new E2M rule (never retried on 5xx to prevent duplicates)."""
        body = self._request("POST", "", params) or {}
        return self._parse(body.get("e2m") or body)

    def replace_e2m(self, e2m_id: str, e2m: dict[str, Any]) -> CoralogixE2M:
        payload = dict(e2m)
        payload["id"] = e2m_id
        body = self._request("PUT", "", payload) or {}
        return self._parse(body.get("e2m") or body)

    def delete_e2m(self, e2m_id: str) -> None:
        self._request("DELETE", f"/{urllib.parse.quote(e2m_id, safe='')}")

    @staticmethod
    def _parse(entry: dict[str, Any]) -> CoralogixE2M:
        return CoralogixE2M(
            id=str(entry.get("id") or ""),
            name=str(entry.get("name") or ""),
            raw=dict(entry),
        )


class CoralogixSLOsClient(_CoralogixHttpBase):
    """List, create, replace, and delete Coralogix SLOs (SLOs service v1 / SLO v2)."""

    _service_name = "slos"

    def __init__(
        self,
        api_key: str,
        domain: str,
        *,
        transport: TransportFn | None = None,
        sleep_fn: Callable[[float], None] = time.sleep,
        api_key_env: str = "",
    ):
        super().__init__(
            api_key,
            domain,
            "/slo/slos/v1",
            transport=transport,
            sleep_fn=sleep_fn,
            api_key_env=api_key_env,
        )

    def list_slos(self) -> list[CoralogixSLO]:
        body = self._request("GET", "") or {}
        return [self._parse(entry) for entry in body.get("slos") or []]

    def create_slo(self, slo: dict[str, Any]) -> CoralogixSLO:
        """Create a new SLO (never retried on 5xx to prevent duplicates)."""
        body = self._request("POST", "", slo) or {}
        return self._parse(body.get("slo") or body)

    def replace_slo(self, slo_id: str, slo: dict[str, Any]) -> CoralogixSLO:
        payload = dict(slo)
        payload["id"] = slo_id
        body = self._request("PUT", "", payload) or {}
        return self._parse(body.get("slo") or body)

    def delete_slo(self, slo_id: str) -> None:
        self._request("DELETE", f"/{urllib.parse.quote(slo_id, safe='')}")

    @staticmethod
    def _parse(entry: dict[str, Any]) -> CoralogixSLO:
        return CoralogixSLO(
            id=str(entry.get("id") or ""),
            name=str(entry.get("name") or ""),
            raw=dict(entry),
        )
