"""Route-class contract loader, normalization and classifier (plan 258 T2.1)."""

from __future__ import annotations

import importlib.resources
import json
import shutil
import subprocess
import zipfile
from pathlib import Path
from typing import Any

import pytest

from nx_auth import route_classes
from nx_auth.route_classes import (
    CLASSES,
    CONTRACT,
    PRECEDENCE,
    RouteClassError,
    build_classifier,
    exported_contract,
    load_contract,
    normalize_path,
)

pytestmark = pytest.mark.contract


def test_contract_loaded_from_vendored_file_matches_package_data() -> None:
    path = Path(route_classes.__file__).with_name("contracts") / "api-route-classes.json"
    assert path.is_file()
    loaded = json.loads(path.read_text(encoding="utf-8"))
    assert loaded == CONTRACT
    assert exported_contract()["classes"] == list(CLASSES)
    assert exported_contract()["precedence"] == list(PRECEDENCE)
    resource = importlib.resources.files("nx_auth.contracts").joinpath(
        "api-route-classes.json"
    )
    assert resource.is_file()
    assert json.loads(resource.read_text(encoding="utf-8")) == CONTRACT
    assert CONTRACT["schema"] == 2
    assert CONTRACT["contract"] == "api-route-classes"


def test_missing_or_malformed_contract_fails(tmp_path: Path) -> None:
    with pytest.raises(RouteClassError):
        load_contract(tmp_path / "missing.json")
    bad = tmp_path / "bad.json"
    bad.write_text("{not-json", encoding="utf-8")
    with pytest.raises(RouteClassError):
        load_contract(bad)
    wrong_schema = tmp_path / "schema.json"
    wrong_schema.write_text(json.dumps({**CONTRACT, "schema": 1}), encoding="utf-8")
    with pytest.raises(RouteClassError):
        load_contract(wrong_schema)
    missing_class = tmp_path / "classes.json"
    missing_class.write_text(
        json.dumps({**CONTRACT, "classes": ["session"]}), encoding="utf-8"
    )
    with pytest.raises(RouteClassError):
        load_contract(missing_class)
    altered_class_names = tmp_path / "altered-classes.json"
    altered_class_names.write_text(
        json.dumps(
            {**CONTRACT, "classes": ["a", "b", "c", "d", "e"]}
        ),
        encoding="utf-8",
    )
    with pytest.raises(RouteClassError):
        load_contract(altered_class_names)
    reordered_classes = tmp_path / "reordered-classes.json"
    reordered_classes.write_text(
        json.dumps({**CONTRACT, "classes": list(reversed(CONTRACT["classes"]))}),
        encoding="utf-8",
    )
    with pytest.raises(RouteClassError):
        load_contract(reordered_classes)
    altered_precedence = tmp_path / "altered-precedence.json"
    altered_precedence.write_text(
        json.dumps({**CONTRACT, "precedence": ["exact", "mount", "prefix"]}),
        encoding="utf-8",
    )
    with pytest.raises(RouteClassError):
        load_contract(altered_precedence)
    altered_kinds = tmp_path / "altered-kinds.json"
    altered_kinds.write_text(
        json.dumps({**CONTRACT, "bootstrap_kinds": ["refresh", "exchange"]}),
        encoding="utf-8",
    )
    with pytest.raises(RouteClassError):
        load_contract(altered_kinds)


NORMALIZATION_CASES = [
    ("/api/v1/blobs/a%2fb", "reject"),
    ("/api/v1/blobs/a%2Fb", "reject"),
    ("/api/v1/blobs/a%5cb", "reject"),
    ("/api/v1/blobs/a%252fb", "reject"),
    ("/api/v1/blobs/a%252Fb", "reject"),
    ("/api/v1/blobs/a%255cb", "reject"),
    ("/api/v1/%252e%252e/admin", "reject"),
    ("/api/v1/%2e%2e/admin", "reject"),
    ("/api/v1/../admin", "reject"),
    ("/api/v1/./me", "reject"),
    ("/api/v1//me", "reject"),
    ("/api/v1/me\x00x", "reject"),
    ("/api/v1/me\x1fx", "reject"),
    ("/api/v1/blobs/a\\b", "reject"),
    ("/api/v1/b\\admin", "reject"),
    ("/api/v1/me/", "/api/v1/me"),
    ("/", "/"),
    ("/api/v1/me", "/api/v1/me"),
]


@pytest.mark.parametrize(("path", "expected"), NORMALIZATION_CASES)
def test_normalization_cases(path: str, expected: str) -> None:
    if expected == "reject":
        with pytest.raises(RouteClassError) as info:
            normalize_path(path)
        assert info.value.code == "normalization"
        assert info.value.status == 400
    else:
        assert normalize_path(path) == expected


CLASSIFICATION_CASES: list[dict[str, Any]] = [
    {
        "rules": [
            {"match": "mount", "path": "/api/v1/mcp-server", "route_class": "machine"},
            {"match": "exact", "path": "/api/v1/mcp-server/descriptor", "route_class": "session"},
        ],
        "method": "GET",
        "path": "/api/v1/mcp-server/descriptor",
        "expect": {"route_class": "session", "source": "router"},
    },
    {
        "rules": [
            {"match": "mount", "path": "/api/v1/mcp-server", "route_class": "machine"},
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
        ],
        "method": "POST",
        "path": "/api/v1/mcp-server/tools",
        "expect": {"route_class": "machine", "source": "mount"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api/v1/me/mcp-clients", "route_class": "management"},
            {
                "match": "exact",
                "path": "/api/v1/me/mcp-clients/exchange",
                "route_class": "bootstrap",
                "bootstrap_kind": "exchange",
            },
        ],
        "method": "POST",
        "path": "/api/v1/me/mcp-clients/exchange",
        "expect": {"route_class": "bootstrap", "bootstrap_kind": "exchange", "source": "router"},
    },
    {
        "rules": [
            {
                "match": "mount",
                "path": "/mcp",
                "route_class": "machine",
                "static": False,
                "product_local": True,
                "opaque": True,
            }
        ],
        "method": "POST",
        "path": "/mcp",
        "expect": {
            "route_class": "machine",
            "source": "mount",
            "product_local": True,
        },
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api/v1/me/mcp-clients", "route_class": "management"},
            {"match": "prefix", "path": "/api/v1/me/mcp-clients/exchange", "route_class": "public"},
        ],
        "method": "POST",
        "path": "/api/v1/me/mcp-clients/exchange",
        "expect": {"route_class": "public", "source": "router"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/auth/refresh",
                "route_class": "bootstrap",
                "bootstrap_kind": "refresh",
            }
        ],
        "method": "POST",
        "path": "/api/v1/auth/refresh",
        "expect": {"route_class": "bootstrap", "bootstrap_kind": "refresh", "source": "router"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/auth/refresh",
                "route_class": "bootstrap",
                "bootstrap_kind": "refresh",
            }
        ],
        "method": "GET",
        "path": "/api/v1/auth/refresh",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/auth/refresh/other",
                "route_class": "bootstrap",
                "bootstrap_kind": "refresh",
            }
        ],
        "method": "POST",
        "path": "/api/v1/auth/refresh/other",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/shell/exchange2",
                "route_class": "bootstrap",
                "bootstrap_kind": "exchange",
            }
        ],
        "method": "POST",
        "path": "/api/v1/shell/exchange2",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [{"match": "exact", "path": "/api/v1/shell/exchange", "route_class": "bootstrap"}],
        "method": "POST",
        "path": "/api/v1/shell/exchange",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/shell/exchange",
                "route_class": "bootstrap",
                "bootstrap_kind": "loopback",
            }
        ],
        "method": "POST",
        "path": "/api/v1/shell/exchange",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [
            {
                "match": "exact",
                "path": "/api/v1/oauth/token",
                "route_class": "public",
                "bootstrap_kind": "refresh",
            }
        ],
        "method": "POST",
        "path": "/api/v1/oauth/token",
        "expect": {"error": "invalid_bootstrap_kind"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api/v1/me/feed-tokens", "route_class": "management"},
            {"match": "prefix", "path": "/api/v1/me/feed-tokens", "route_class": "public"},
        ],
        "method": "GET",
        "path": "/api/v1/me/feed-tokens",
        "expect": {"error": "mixed"},
    },
    {
        "rules": [
            {"match": "exact", "path": "/api/v1/instance/update-check", "route_class": "session"},
            {"match": "exact", "path": "/api/v1/instance/update-check", "route_class": "public"},
        ],
        "method": "GET",
        "path": "/api/v1/instance/update-check",
        "expect": {"error": "mixed"},
    },
    {
        "rules": [{"match": "exact", "path": "/api/v1/instance/config", "route_class": "public"}],
        "method": "GET",
        "path": "/api/v1/instance/update-check",
        "expect": {"error": "unclassified"},
    },
    {
        "rules": [{"match": "prefix", "path": "/api/v1/me", "route_class": "session"}],
        "method": "GET",
        "path": "/api/v1/me//settings",
        "expect": {"error": "normalization"},
    },
    {
        "rules": [{"match": "prefix", "path": "/api", "route_class": "public", "catch_all": True}],
        "method": "GET",
        "path": "/api/v1/anything",
        "expect": {"error": "invalid_catch_all"},
    },
    {
        "rules": [
            {"match": "exact", "path": "/api", "route_class": "session", "catch_all": True}
        ],
        "method": "GET",
        "path": "/api",
        "expect": {"error": "invalid_catch_all"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api/v1/oauth", "route_class": "public"},
            {"match": "exact", "path": "/api/v1/oauth/consent", "route_class": "session"},
        ],
        "method": "GET",
        "path": "/api/v1/oauth/consent",
        "expect": {"route_class": "session", "source": "router"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
            {"match": "exact", "path": "/api/v1/oauth/token", "route_class": "public"},
        ],
        "method": "POST",
        "path": "/api/v1/oauth/token",
        "expect": {"route_class": "public", "source": "router"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
            {"match": "exact", "path": "/api/v1/oauth/authorize", "route_class": "public"},
        ],
        "method": "GET",
        "path": "/api/v1/oauth/authorize",
        "expect": {"route_class": "public", "source": "router"},
    },
    {
        "rules": [
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
            {"match": "prefix", "path": "/.well-known", "route_class": "public"},
        ],
        "method": "GET",
        "path": "/.well-known/oauth-authorization-server",
        "expect": {"route_class": "public", "source": "router"},
    },
]


@pytest.mark.parametrize(
    "case", CLASSIFICATION_CASES, ids=[f"case-{i}" for i in range(len(CLASSIFICATION_CASES))]
)
def test_classification_cases(case: dict[str, Any]) -> None:
    error_code: str | None = None
    result: dict[str, Any] | None = None
    try:
        classifier = build_classifier(case["rules"])
        classification = classifier.classify(case["method"], case["path"])
        result = classification.as_dict()
    except RouteClassError as error:
        error_code = error.code
    expected = case["expect"]
    if "error" in expected:
        assert error_code == expected["error"]
        return
    assert error_code is None
    assert result is not None
    for key, value in expected.items():
        assert result.get(key) == value, (key, result)


def test_root_spa_mount_requires_catch_all_and_never_absorbs_api() -> None:
    root_mount = {"match": "mount", "path": "/", "route_class": "public", "static": True}
    with pytest.raises(RouteClassError) as info:
        build_classifier([root_mount])
    assert info.value.code == "invalid_root_mount"
    with pytest.raises(RouteClassError):
        build_classifier(
            [
                root_mount,
                {"match": "prefix", "path": "/api/v1/me", "route_class": "session"},
            ]
        )
    classifier = build_classifier(
        [
            root_mount,
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
        ]
    )
    assert classifier.classify("GET", "/").route_class == "public"
    assert classifier.classify("GET", "/assets/app.js").route_class == "public"
    assert classifier.classify("GET", "/api/v1/unlisted").route_class == "session"
    assert classifier.classify("GET", "/api").route_class == "session"


def test_root_spa_mount_does_not_swallow_api_catch_all() -> None:
    rules = [
        {"match": "mount", "path": "/", "route_class": "public", "static": True},
        {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
    ]
    classifier = build_classifier(rules)
    assert classifier.classify("GET", "/").route_class == "public"
    assert classifier.classify("GET", "/api/v1/study/courses").route_class == "session"
    assert classifier.classify("POST", "/api/v1/mcp-server/tools").route_class == "session"


def test_shell_exempt_metadata_must_be_session_and_carries_through() -> None:
    with pytest.raises(RouteClassError) as info:
        build_classifier(
            [
                {
                    "match": "exact",
                    "path": "/api/v1/health",
                    "route_class": "public",
                    "shell_exempt": True,
                }
            ]
        )
    assert info.value.code == "invalid_shell_exempt"
    classifier = build_classifier(
        [
            {
                "match": "prefix",
                "path": "/api/v1/blobs",
                "route_class": "session",
                "shell_exempt": True,
            }
        ]
    )
    classification = classifier.classify("GET", "/api/v1/blobs/1")
    assert classification.route_class == "session"
    assert classification.shell_exempt is True


def test_catch_all_fails_closed_and_unclassified_raises() -> None:
    classifier = build_classifier(
        [
            {
                "match": "prefix",
                "path": "/.well-known",
                "route_class": "public",
            }
        ]
    )
    assert classifier.classify("GET", "/.well-known/oauth-authorization-server").route_class == (
        "public"
    )
    with pytest.raises(RouteClassError) as info:
        classifier.classify("GET", "/api/v1/anything")
    assert info.value.code == "unclassified"


def test_rule_paths_must_be_normalized_catch_all_exact_shape_and_methods() -> None:
    with pytest.raises(RouteClassError) as info:
        build_classifier(
            [{"match": "prefix", "path": "/api/v1/me/", "route_class": "session"}]
        )
    assert info.value.code == "normalization"
    with pytest.raises(RouteClassError) as info:
        build_classifier(
            [{"match": "prefix", "path": "/api/v1//me", "route_class": "session"}]
        )
    assert info.value.code == "normalization"
    with pytest.raises(RouteClassError) as info:
        build_classifier(
            [{"match": "prefix", "path": "/", "route_class": "session", "catch_all": True}]
        )
    assert info.value.code == "invalid_catch_all"
    with pytest.raises(RouteClassError) as info:
        build_classifier(
            [
                {
                    "match": "prefix",
                    "path": "/api/v1",
                    "route_class": "session",
                    "catch_all": True,
                }
            ]
        )
    assert info.value.code == "invalid_catch_all"
    classifier = build_classifier(
        [
            {"match": "exact", "path": "/api/v1/me", "route_class": "session"},
            {"match": "prefix", "path": "/api", "route_class": "session", "catch_all": True},
        ]
    )
    # extraction wildcard method is accepted; CONNECT is not a known method
    assert classifier.classify("*", "/api/v1/me").route_class == "session"
    with pytest.raises(RouteClassError) as info:
        classifier.classify("CONNECT", "/api/v1/me")
    assert info.value.code == "unknown_method"
    assert info.value.status == 405


def test_import_fails_in_subprocess_when_vendored_contract_missing_or_malformed(
    tmp_path: Path,
) -> None:
    import os
    import shutil
    import subprocess
    import sys

    src_pkg = Path(__file__).resolve().parents[1] / "src" / "nx_auth"
    for idx, mode in enumerate(("missing", "malformed")):
        root = tmp_path / f"import-failure-{idx}"
        shutil.copytree(src_pkg, root / "nx_auth")
        contract = root / "nx_auth" / "contracts" / "api-route-classes.json"
        if mode == "missing":
            contract.unlink()
        else:
            contract.write_text("{broken", encoding="utf-8")
        env = os.environ.copy()
        env["PYTHONPATH"] = str(root)
        result = subprocess.run(
            [sys.executable, "-c", "import nx_auth.route_classes"],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode != 0, mode
        assert "RouteClassError" in result.stderr or "invalid_contract" in result.stderr


def test_refresh_only_legal_on_exact_auth_refresh() -> None:
    with pytest.raises(RouteClassError):
        build_classifier(
            [
                {
                    "match": "exact",
                    "path": "/api/v1/oauth/token",
                    "route_class": "bootstrap",
                    "bootstrap_kind": "refresh",
                }
            ]
        )
    with pytest.raises(RouteClassError):
        build_classifier(
            [
                {
                    "match": "prefix",
                    "path": "/api/v1/auth/refresh",
                    "route_class": "bootstrap",
                    "bootstrap_kind": "refresh",
                }
            ]
        )


def test_built_wheel_contains_vendored_contract_json(tmp_path: Path) -> None:
    """The built wheel is package data — the contract JSON travels with it."""
    uv = shutil.which("uv")
    if uv is None:
        pytest.skip("uv unavailable; editable package-data test above covers resources")
    repo_root = Path(__file__).resolve().parents[1]
    result = subprocess.run(
        [uv, "build", "--wheel", "--offline", "--out-dir", str(tmp_path)],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, (
        f"uv build --wheel --offline failed ({result.returncode}): {result.stderr}"
    )
    wheels = list(tmp_path.glob("*.whl"))
    assert len(wheels) == 1
    with zipfile.ZipFile(wheels[0]) as archive:
        assert "nx_auth/contracts/api-route-classes.json" in archive.namelist()
        packed = json.loads(
            archive.read("nx_auth/contracts/api-route-classes.json").decode("utf-8")
        )
    assert packed == CONTRACT
