"""Reviewed workload principal and scope policy (pure data, IMP-029).

Grants live here, in code review, so reverting a pull request is the rollback.
Identities come from environment variables named below and are never stored in
the repository. The proxy validates this data on every workload request; an
invalid policy denies workloads only.

Route fields: ``service`` (``reference`` or ``billing``, equal to the scope
prefix), ``method`` (``GET`` or ``POST``), ``path`` (the string after the service
prefix, with ``{job_id}`` matching one segment ``^[1-9][0-9]{0,18}$``), ``query``
(``empty`` or ``any``), and ``body`` (``empty``, ``empty_or_empty_object``, or ``any``).
"""

from __future__ import annotations

ENABLED_SCOPES = frozenset({"reference.sync", "billing.report"})


def _route(
    method: str, path: str, *, body: str = "empty", service: str = "reference"
) -> dict[str, str]:
    """Build one catalog route; constraints default to the strictest value."""
    return {
        "service": service,
        "method": method,
        "path": path,
        "query": "empty",
        "body": body,
    }


WORKLOAD_POLICY = {
    "version": 2,
    "scopes": {
        "reference.sync": [_route("POST", "/sync", body="empty_or_empty_object")],
        "reference.export": [
            _route("POST", "/exports/financial-data", body="any"),
            _route("GET", "/exports/jobs"),
            _route("GET", "/exports/jobs/{job_id}"),
            _route("POST", "/exports/jobs/stop"),
            _route("POST", "/exports/jobs/{job_id}/stop"),
        ],
        "reference.write": [
            _route("POST", "/exchange-rates/refresh"),
            _route("POST", "/economic-indices/refresh"),
            _route("POST", "/income-tax-brackets/refresh"),
        ],
        # IMP-056: the daily cost report, granted to the scheduler runner only.
        "billing.report": [
            _route(
                "POST",
                "/reports/daily",
                body="empty_or_empty_object",
                service="billing",
            )
        ],
    },
    "principals": {
        "scheduler-runner": {
            "email_env": "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_EMAIL",
            "subject_env": "WORKLOAD_PRINCIPAL_SCHEDULER_RUNNER_SUBJECT",
            "scopes": ["reference.sync", "billing.report"],
        },
    },
}
