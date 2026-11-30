import json

import pytest

from backend.app.security import passwords
from backend.app.security.passwords import hash_password, password_issues, verify_password
from backend.app.security.rbac import ROLE_PERMISSIONS, ROLES, Permission, has_permission, permissions_for
from backend.app.security.redaction import MAX_DEPTH, MAX_STRING_LENGTH, REDACTED, redact
from backend.app.security.tokens import hash_token, new_token


def test_password_round_trip_and_wrong_password():
    stored = hash_password("correct-horse-battery")
    assert verify_password("correct-horse-battery", stored)
    assert not verify_password("correct-horse-batterx", stored)
    assert not verify_password("", stored)


def test_password_hash_is_salted_and_never_plaintext():
    first, second = hash_password("same-password-1"), hash_password("same-password-1")
    assert first != second
    assert "same-password-1" not in first
    assert first.startswith("scrypt$")


def test_unicode_passwords_supported():
    stored = hash_password("pässwörd-🔐-long")
    assert verify_password("pässwörd-🔐-long", stored)
    assert not verify_password("passwörd-🔐-long", stored)


@pytest.mark.parametrize("stored", ["", "garbage", "scrypt$1$2", "bcrypt$1$1$1$AA==$AA==", "scrypt$x$8$1$AA==$AA=="])
def test_malformed_stored_hash_never_verifies(stored):
    assert verify_password("anything-at-all", stored) is False


def test_old_hashes_stay_valid_after_cost_change(monkeypatch):
    stored = hash_password("long-enough-password")
    monkeypatch.setattr(passwords, "SCRYPT_N", 2**11)
    assert verify_password("long-enough-password", stored)


def test_password_policy():
    assert password_issues("a-long-enough-pass", "alice") == []
    assert password_issues("short", "alice") == ["too_short"]
    assert password_issues("x" * 129, "alice") == ["too_long"]
    assert password_issues("AliceAlice", "aliceALICE") == ["same_as_username"]
    assert password_issues("alice-and-bob-1", "alice") == []


def test_tokens_are_unique_and_hash_is_stable_sha256():
    tokens = {new_token() for _ in range(50)}
    assert len(tokens) == 50
    token = new_token()
    assert hash_token(token) == hash_token(token)
    assert len(hash_token(token)) == 64 and hash_token(token) != token


def test_redact_hides_sensitive_keys_at_any_depth():
    cleaned = redact({"user": "alice", "password": "p", "nested": {"api_key": "k", "Session_ID": "s", "ok": 1}})
    assert cleaned == {
        "user": "alice",
        "password": REDACTED,
        "nested": {"api_key": REDACTED, "Session_ID": REDACTED, "ok": 1},
    }


def test_redact_keeps_harmless_keys_that_only_resemble_sensitive_ones():
    assert redact({"sessions_revoked": 2, "tokenizer": "x"}) == {"sessions_revoked": 2, "tokenizer": REDACTED}


def test_redact_bounds_and_cleans_strings():
    cleaned = redact({"note": "a\x00b\r\nc" + "x" * 500})
    assert "\x00" not in cleaned["note"] and "\n" not in cleaned["note"]
    assert len(cleaned["note"]) == MAX_STRING_LENGTH


def test_redact_limits_depth_and_list_size_and_handles_odd_types():
    deep = current = {}
    for _ in range(MAX_DEPTH + 3):
        current["n"] = {}
        current = current["n"]
    assert "[TRUNCATED]" in json.dumps(redact(deep))
    assert len(redact({"items": list(range(500))})["items"]) == 50
    assert redact({"obj": object()})["obj"].startswith("<object")
    assert redact(None) is None and redact(True) is True


def test_redact_output_is_json_serializable():
    json.dumps(redact({"a": {1, 2}, "b": b"bytes", "c": (1, 2)}))


def test_admin_has_every_permission():
    assert ROLE_PERMISSIONS["admin"] == frozenset(Permission)


def test_analyst_cannot_administer():
    for permission in (
        Permission.RULES_WRITE,
        Permission.AUDIT_READ,
        Permission.USERS_MANAGE,
        Permission.CASE_READ_ALL,
    ):
        assert not has_permission("analyst", permission)
    assert has_permission("analyst", Permission.CASE_UPLOAD) and has_permission("analyst", Permission.CASE_READ_OWN)


def test_viewer_is_read_only():
    assert permissions_for("viewer") == {Permission.CASE_READ_ALL}


def test_unknown_role_has_no_permissions():
    assert permissions_for("root") == frozenset()
    assert not has_permission("", Permission.CASE_READ_ALL)


def test_every_role_is_in_the_matrix():
    assert set(ROLES) == set(ROLE_PERMISSIONS)
