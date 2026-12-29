"""PART D — audit reliability: security audit events must not be silently discarded.

A failed audit write must never become a successful authorization/execution.
Critical audit events raise AuditEventError; non-critical ones are logged loudly.
"""

from __future__ import annotations

import pytest

from apps.api import main as api_main
from apps.api.auth import AuthService, EnterpriseRole
from apps.api.auth.models import SessionPrincipal
from apps.api.tests.test_restart_recovery import isolated_mantle_db_fixture


def _principal() -> SessionPrincipal:
    return SessionPrincipal(
        user_id="u-audit",
        username="u-audit",
        display_name="u-audit",
        role=EnterpriseRole.OWNER,
        session_id="s-audit",
    )


def _raise_record_action(self, **_kwargs):
    raise RuntimeError("audit persistence down (simulated)")


def test_critical_audit_failure_raises(tmp_path, monkeypatch) -> None:
    """A critical audit write that fails must raise so the action cannot succeed."""
    isolated_mantle_db_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(AuthService, "record_action", _raise_record_action)

    with pytest.raises(api_main.AuditEventError):
        api_main._audit_actor_event(
            _principal(),
            action="TRUEFORGE_APPROVAL_GRANTED",
            object_type="trueforge_investigation",
            object_id="tfinv-x",
            critical=True,
        )


def test_noncritical_audit_failure_logs_but_returns(tmp_path, monkeypatch) -> None:
    """A non-critical audit write that fails must not raise (event logged, not swallowed silently)."""
    isolated_mantle_db_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(AuthService, "record_action", _raise_record_action)

    # Must NOT raise — the caller's action is allowed to complete.
    api_main._audit_actor_event(
        _principal(),
        action="EVIDENCE_DOWNLOADED",
        object_type="evidence",
        object_id="ev-1",
        critical=False,
    )
