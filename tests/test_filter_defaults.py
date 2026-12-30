"""Coralogix can return empty service and environment filters on reads."""

import pytest

from montu.providers.coralogix.reconciler import canonicalize_e2m, canonicalize_props


@pytest.mark.parametrize("field", ["env", "serviceName"])
def test_alert_filter_defaults(field):
    labels = {field: []}
    live = {"logsThreshold": {"logsFilter": {"simpleFilter": {"labelFilters": labels}}}}
    desired = {"logsThreshold": {"logsFilter": {"simpleFilter": {}}}}

    assert canonicalize_props(live) == canonicalize_props(desired)
    labels[field] = [{"value": "example"}]
    assert canonicalize_props(live) != canonicalize_props(desired)


@pytest.mark.parametrize("field", ["envFilters", "servicenameFilters"])
def test_metric_filter_defaults(field):
    live = {"logsQuery": {field: []}}
    desired = {"logsQuery": {}}

    assert canonicalize_e2m(live) == canonicalize_e2m(desired)
    live["logsQuery"][field] = ["example"]
    assert canonicalize_e2m(live) != canonicalize_e2m(desired)
