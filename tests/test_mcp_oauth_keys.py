"""MCP signing keys: env/file precedence, guards, rotation, JWKS lifecycle."""

from __future__ import annotations

import json
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import pytest
from joserfc import jwk

from nx_auth.mcp_oauth import (
    JWKS_CACHE_CONTROL,
    MAX_OVERLAP_DAYS,
    InMemoryEpochStore,
    InMemoryRevocationStore,
    McpSigningKeyError,
    McpSigningKeys,
    McpTokenError,
    mint_mcp_access_token,
    validate_public_jwk,
    verify_mcp_access_token,
)

NOW = datetime(2026, 12, 18, 12, 0, tzinfo=UTC)
ISSUER = "https://app.example.com"


def _private_dict(curve: Literal["P-256", "P-384"] = "P-256") -> dict[str, str]:
    key = jwk.generate_key("EC", curve)
    return {str(k): str(v) for k, v in key.as_dict(private=True).items()}


def _import_ec(private: dict[str, str]) -> Any:
    data: dict[str, str | list[str]] = dict(private)
    return jwk.import_key(data, "EC")


def _public_dict(private: dict[str, str]) -> dict[str, str]:
    return {k: private[k] for k in ("kty", "crv", "x", "y")}


def _token(keys: McpSigningKeys, *, now: datetime = NOW) -> str:
    token, _ = mint_mcp_access_token(
        keys,
        issuer=ISSUER,
        subject="user-1",
        binding_id="binding-1",
        client_id="native-1",
        scope="study.read",
        allowed_scopes=("study.read",),
        now=now,
    )
    return token


def test_generate_sign_verify_and_public_jwks_only() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    assert keys.active_kid == "k1"
    token = _token(keys)
    verified = verify_mcp_access_token(
        keys, token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
    )
    assert verified.subject == "user-1"
    jwks = keys.public_jwks(now=NOW)
    assert len(jwks["keys"]) == 1
    entry = jwks["keys"][0]
    assert set(entry) == {"kty", "crv", "x", "y", "kid", "alg", "use"}
    assert entry["alg"] == "ES256"
    assert entry["use"] == "sig"
    assert "d" not in entry
    assert keys.jwks_headers["Cache-Control"] == JWKS_CACHE_CONTROL
    assert JWKS_CACHE_CONTROL == "public, max-age=300"


def test_server_mode_requires_configured_material(tmp_path: Path) -> None:
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.load("APP", tmp_path, server_mode=True, env={}, now=NOW)
    assert info.value.code == "missing_key"
    assert not (tmp_path / "mcp_signing_keys.json").exists()


def test_desktop_generates_0600_file_and_reloads(tmp_path: Path) -> None:
    generated = McpSigningKeys.load("APP", tmp_path, server_mode=False, env={}, now=NOW)
    path = tmp_path / "mcp_signing_keys.json"
    assert path.is_file()
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    loaded = McpSigningKeys.load("APP", tmp_path, server_mode=False, env={}, now=NOW)
    assert loaded.active_kid == generated.active_kid
    assert loaded.public_jwks(now=NOW) == generated.public_jwks(now=NOW)


def test_loose_file_permissions_rejected(tmp_path: Path) -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    path = tmp_path / "mcp_signing_keys.json"
    keys.save_to_file(path, now=NOW)
    path.chmod(0o644)
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_file(path, now=NOW)
    assert info.value.code == "insecure_permissions"


@pytest.mark.parametrize(
    "payload",
    [
        "{not-json",
        json.dumps({"version": 2, "active": {}}),
        json.dumps({"version": 1, "active": {"kid": "k", "key": "not-a-key"}}),
    ],
)
def test_malformed_file_rejected(tmp_path: Path, payload: str) -> None:
    path = tmp_path / "mcp_signing_keys.json"
    path.write_text(payload, encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(McpSigningKeyError):
        McpSigningKeys.from_file(path, now=NOW)


def test_weak_curves_and_symmetric_material_rejected(tmp_path: Path) -> None:
    p384 = _private_dict("P-384")
    env = {
        "APP_MCP_SIGNING_KEY": json.dumps(p384),
        "APP_MCP_SIGNING_KID": "k1",
    }
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env("APP", env=env, now=NOW)
    assert info.value.code == "weak_key"

    oct_key = jwk.generate_key("oct", 256)
    oct_raw = json.dumps({"kty": "oct", "k": str(oct_key.as_dict(private=True)["k"])})
    with pytest.raises(McpSigningKeyError):
        McpSigningKeys.from_env(
            "APP", env={"APP_MCP_SIGNING_KEY": oct_raw, "APP_MCP_SIGNING_KID": "k1"}, now=NOW
        )

    public_only = json.dumps(_public_dict(_private_dict()))
    with pytest.raises(McpSigningKeyError):
        McpSigningKeys.from_env(
            "APP",
            env={"APP_MCP_SIGNING_KEY": public_only, "APP_MCP_SIGNING_KID": "k1"},
            now=NOW,
        )


def _until(days: int) -> str:
    return (NOW + timedelta(days=days)).isoformat()


def test_duplicate_kid_and_duplicate_material_rejected() -> None:
    private = _private_dict()
    env_same_kid = {
        "APP_MCP_SIGNING_KEY": json.dumps(private),
        "APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(_private_dict()),
        "APP_MCP_SIGNING_KID": "same",
        "APP_MCP_SIGNING_KID_PREVIOUS": "same",
        "APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(30),
    }
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env("APP", env=env_same_kid, now=NOW)
    assert info.value.code == "duplicate_key"

    env_same_material = {
        "APP_MCP_SIGNING_KEY": json.dumps(private),
        "APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(private),
        "APP_MCP_SIGNING_KID": "k2",
        "APP_MCP_SIGNING_KID_PREVIOUS": "k1",
        "APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(30),
    }
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env("APP", env=env_same_material, now=NOW)
    assert info.value.code == "duplicate_key"

    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env(
            "APP",
            env={"APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(private)},
            now=NOW,
        )
    assert info.value.code == "missing_key"


def test_private_material_in_public_jwks_rejected(tmp_path: Path) -> None:
    private = _private_dict()
    with pytest.raises(McpSigningKeyError) as info:
        validate_public_jwk(private)
    assert info.value.code == "private_in_public"
    with pytest.raises(McpSigningKeyError):
        validate_public_jwk(_public_dict(private) | {"d": private["d"]})

    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    with pytest.raises(McpSigningKeyError) as info:
        keys.save_to_file(tmp_path / "x.json", private_key_in_public=True)
    assert info.value.code == "private_in_public"

    payload = keys.export_file_payload(now=NOW)
    payload["public"] = {"kty": "EC", "crv": "P-256", "x": "a", "y": "b", "kid": "k", "d": "secret"}
    path = tmp_path / "mcp_signing_keys.json"
    path.write_text(json.dumps(payload), encoding="utf-8")
    path.chmod(0o600)
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_file(path, now=NOW)
    assert info.value.code == "private_in_public"


def test_env_precedence_over_file_and_previous_verifies() -> None:
    old_private = _private_dict()
    new_private = _private_dict()
    env = {
        "APP_MCP_SIGNING_KEY": json.dumps(new_private),
        "APP_MCP_SIGNING_KID": "new",
        "APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(old_private),
        "APP_MCP_SIGNING_KID_PREVIOUS": "old",
        "APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(30),
    }
    keys = McpSigningKeys.from_env("APP", env=env, now=NOW)
    assert keys is not None
    assert keys.active_kid == "new"
    assert [entry["kid"] for entry in keys.public_jwks(now=NOW)["keys"]] == ["new", "old"]

    old_keys = McpSigningKeys(active_kid="old", active_key=_import_ec(old_private))
    old_token = _token(old_keys)
    verified = verify_mcp_access_token(
        keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
    )
    assert verified.subject == "user-1"


def test_unknown_kid_is_401_and_previous_expires() -> None:
    old_private = _private_dict()
    new_private = _private_dict()
    env = {
        "APP_MCP_SIGNING_KEY": json.dumps(new_private),
        "APP_MCP_SIGNING_KID": "new",
        "APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(old_private),
        "APP_MCP_SIGNING_KID_PREVIOUS": "old",
        "APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(1),
    }
    keys = McpSigningKeys.from_env("APP", env=env, now=NOW)
    assert keys is not None
    old_keys = McpSigningKeys(active_kid="old", active_key=_import_ec(old_private))
    old_token = _token(old_keys)
    assert (
        verify_mcp_access_token(
            keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
        ).subject
        == "user-1"
    )
    later = NOW + timedelta(days=2)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=later
        )
    assert info.value.code == "unknown_kid"
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=later
        )
    assert info.value.status == 401


def test_rotation_adds_previous_drops_after_overlap_and_removes_epochs() -> None:
    keys = McpSigningKeys.generate(kid="k1", now=NOW, overlap_days=30)
    old_token = _token(keys)
    with pytest.raises(McpSigningKeyError):
        keys.rotate(jwk.generate_key("EC", "P-256"), "k2", now=NOW, overlap_days=31)
    replacement = jwk.generate_key("EC", "P-256")
    dropped = keys.rotate(replacement, "k2", now=NOW)
    assert dropped == ()
    assert keys.active_kid == "k2"
    new_token = _token(keys)
    assert (
        verify_mcp_access_token(
            keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
        ).subject
        == "user-1"
    )
    assert (
        verify_mcp_access_token(
            keys, new_token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
        ).subject
        == "user-1"
    )
    later = NOW + timedelta(days=MAX_OVERLAP_DAYS + 1)
    with pytest.raises(McpTokenError) as info:
        verify_mcp_access_token(
            keys, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=later
        )
    assert info.value.code == "unknown_kid"

    epochs = InMemoryEpochStore()
    epochs.initialize(now=NOW)
    revocations = InMemoryRevocationStore()
    assert keys.remove("k1", epoch_store=epochs, revocation_store=revocations, now=NOW) is True
    assert epochs.current_epoch() == 2
    assert revocations.is_epoch_revoked(1) is True
    assert revocations.is_epoch_revoked(2) is False


def test_env_previous_requires_fixed_expiry_and_expires_across_reloads() -> None:
    old_private = _private_dict()
    new_private = _private_dict()
    base_env = {
        "APP_MCP_SIGNING_KEY": json.dumps(new_private),
        "APP_MCP_SIGNING_KID": "new",
        "APP_MCP_SIGNING_KEY_PREVIOUS": json.dumps(old_private),
        "APP_MCP_SIGNING_KID_PREVIOUS": "old",
    }
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env("APP", env=base_env, now=NOW)
    assert info.value.code == "missing_overlap_expiry"

    too_far = base_env | {"APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(31)}
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys.from_env("APP", env=too_far, now=NOW)
    assert info.value.code == "weak_overlap"

    bad_until = base_env | {"APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": "not-a-timestamp"}
    with pytest.raises(McpSigningKeyError):
        McpSigningKeys.from_env("APP", env=bad_until, now=NOW)

    fixed_env = base_env | {"APP_MCP_SIGNING_KEY_PREVIOUS_UNTIL": _until(1)}
    loaded = McpSigningKeys.from_env("APP", env=fixed_env, now=NOW)
    assert loaded is not None
    old_keys = McpSigningKeys(active_kid="old", active_key=_import_ec(old_private))
    old_token = _token(old_keys)
    assert (
        verify_mcp_access_token(
            loaded, old_token, issuer=ISSUER, allowed_scopes=("study.read",), now=NOW
        ).subject
        == "user-1"
    )
    # A restart after the fixed overlap expiry must not extend trust again.
    reloaded = McpSigningKeys.from_env("APP", env=fixed_env, now=NOW + timedelta(days=2))
    assert reloaded is not None
    reloaded_jwks = reloaded.public_jwks(now=NOW + timedelta(days=2))
    assert [entry["kid"] for entry in reloaded_jwks["keys"]] == ["new"]
    with pytest.raises(McpTokenError) as expired_info:
        verify_mcp_access_token(
            reloaded,
            old_token,
            issuer=ISSUER,
            allowed_scopes=("study.read",),
            now=NOW + timedelta(days=2),
        )
    assert expired_info.value.code == "unknown_kid"


def test_rotation_rejects_bad_curve_and_duplicate_without_mutating() -> None:
    p384 = jwk.generate_key("EC", "P-384")
    with pytest.raises(McpSigningKeyError) as info:
        McpSigningKeys(active_kid="bad", active_key=p384)
    assert info.value.code == "weak_key"

    keys = McpSigningKeys.generate(kid="k1", now=NOW)
    with pytest.raises(McpSigningKeyError) as info:
        keys.rotate(p384, "k2", now=NOW)
    assert info.value.code == "weak_key"
    assert keys.active_kid == "k1"
    assert [entry["kid"] for entry in keys.public_jwks(now=NOW)["keys"]] == ["k1"]

    with pytest.raises(McpSigningKeyError) as info:
        keys.rotate(keys.active_key, "k2", now=NOW)
    assert info.value.code == "duplicate_key"
    assert keys.active_kid == "k1"
    assert [entry["kid"] for entry in keys.public_jwks(now=NOW)["keys"]] == ["k1"]
