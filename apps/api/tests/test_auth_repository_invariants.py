"""Focused regression: auth repository write-path invariants raise, not assert.

Replaces the old `assert ... is not None` post-write guards with explicit raises.
Guards (a) the write methods still return records (happy path unchanged) and
(b) the missing-org-settings invariant now raises RuntimeError, not AssertionError.
"""

from __future__ import annotations

import pytest

from apps.api.auth import AuthRepository, EnterpriseRole
from apps.api.tests.test_restart_recovery import isolated_mantle_db_fixture

_HASH = "sha256:$2b$12$placeholder"


def _make_user(repo: AuthRepository, username: str = "audit-user") -> str:
    rec = repo.create_user(
        username=username,
        display_name=username,
        role=EnterpriseRole.SECURITY_ANALYST,
        password_hash=_HASH,
    )
    assert rec.user_id  # happy path: write returned a real record
    return rec.user_id


def test_write_paths_return_records(tmp_path, monkeypatch) -> None:
    """create/update/reset/deactivate still return records after the assert->raise change."""
    isolated_mantle_db_fixture(tmp_path, monkeypatch)
    repo = AuthRepository()
    uid = _make_user(repo)

    assert repo.update_user(uid) is not None
    assert repo.reset_password(uid, password_hash=_HASH) is not None
    assert repo.deactivate_user(uid) is not None
    assert repo.get_organization_settings().org_id == "default_org"


def test_missing_org_settings_row_raises_not_asserts(tmp_path, monkeypatch) -> None:
    """A corrupt DB missing the seeded row must raise RuntimeError (clean), not AssertionError."""
    isolated_mantle_db_fixture(tmp_path, monkeypatch)
    repo = AuthRepository()

    # Neutralize ensure_tables so it cannot re-seed the default_org row.
    monkeypatch.setattr(AuthRepository, "ensure_tables", lambda self: None)
    from apps.api import db
    with db.db_session() as conn:
        conn.execute("DELETE FROM organization_settings WHERE org_id = 'default_org'")
        conn.commit()

    with pytest.raises(RuntimeError):
        repo.get_organization_settings()
