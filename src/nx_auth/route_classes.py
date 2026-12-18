"""Closed, mount-aware API route classes (plan 258 T2.1 / ADR-0088).

The canonical vocabulary, precedence, path normalization and bootstrap
carve-outs live in the vendored ``contracts/api-route-classes.json``
(byte-identical to ``dev/contracts/api-route-classes.json``).  This module
loads and validates that file at import time — a missing or malformed
contract fails boot/import — and exposes the one classifier used by auth-kit
middleware, products and extractors.  No Python copy of the class list,
precedence order or normalization flags is kept here.
"""

from __future__ import annotations

import json
import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

CONTRACTS_DIR = Path(__file__).with_name("contracts")
CONTRACT_FILENAME = "api-route-classes.json"

_HTTP_METHODS = frozenset(
    {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"}
)
_EXTRACTION_WILDCARD_METHOD = "*"
_TRUTHY_NORMALIZATION_FLAGS = (
    "reject_dot_segments",
    "reject_duplicate_slashes",
    "reject_control_characters",
    "reject_nul",
)
# Canonical schema guards used ONLY to reject an altered/malformed vendored
# contract at import.  The runtime vocabulary/order is always read from the
# loaded JSON (`CLASSES`, `PRECEDENCE`, ... below); these tuples are the
# schema's closed values, not a parallel classifier configuration.
_SCHEMA_CLASSES = ("session", "machine", "management", "public", "bootstrap")
_SCHEMA_BOOTSTRAP_KINDS = ("exchange", "refresh")
_SCHEMA_PRECEDENCE = ("exact", "prefix", "mount")
_SCHEMA_ENCODED_SEPARATORS = ("%2f", "%5c")
_SCHEMA_EXCHANGE_PATHS = (
    "/api/v1/auth/desktop/exchange",
    "/api/v1/shell/exchange",
    "/api/v1/me/mcp-clients/exchange",
)
_SCHEMA_REFRESH_PATHS = ("/api/v1/auth/refresh",)


class RouteClassError(ValueError):
    """A route declaration/classification failure with a closed code."""

    def __init__(self, code: str, status: int = 400, detail: str | None = None) -> None:
        self.code = code
        self.status = status
        self.detail = detail or code.replace("_", " ")
        super().__init__(detail or code)


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise RouteClassError("invalid_contract", detail=message)


def validate_contract(data: object) -> dict[str, Any]:
    """Validate the canonical route-class document shape (schema 2)."""
    _require(isinstance(data, dict), "contract must be a JSON object")
    assert isinstance(data, dict)
    _require(data.get("schema") == 2, "contract schema must be 2")
    _require(data.get("contract") == "api-route-classes", "contract name mismatch")
    for key in (
        "classes",
        "bootstrap_kinds",
        "precedence",
        "normalization",
        "bootstrap_rules",
        "shell_exempt_metadata",
    ):
        _require(key in data, f"contract missing {key!r}")

    classes = data["classes"]
    _require(
        isinstance(classes, list) and classes == list(_SCHEMA_CLASSES),
        "classes must match the closed canonical list/order",
    )
    kinds = data["bootstrap_kinds"]
    _require(
        isinstance(kinds, list) and kinds == list(_SCHEMA_BOOTSTRAP_KINDS),
        "bootstrap_kinds must match the closed canonical list/order",
    )
    precedence = data["precedence"]
    _require(
        isinstance(precedence, list) and precedence == list(_SCHEMA_PRECEDENCE),
        "precedence must match the canonical exact/prefix/mount order",
    )
    norm = data["normalization"]
    _require(isinstance(norm, dict), "normalization must be an object")
    for key in (
        "reject_status",
        "encoded_separators",
        "reject_dot_segments",
        "reject_duplicate_slashes",
        "reject_control_characters",
        "reject_nul",
        "trailing_slash",
        "method_varies_class",
        "unknown_method_status",
        "catch_all",
    ):
        _require(key in norm, f"normalization missing {key!r}")
    _require(norm["reject_status"] == 400, "reject_status must be 400")
    separators = norm["encoded_separators"]
    _require(
        isinstance(separators, list)
        and separators == list(_SCHEMA_ENCODED_SEPARATORS),
        "encoded_separators must match the canonical list",
    )
    for flag in _TRUTHY_NORMALIZATION_FLAGS:
        _require(norm[flag] is True, f"normalization {flag} must be true")
    _require(norm["trailing_slash"] == "strip-one-non-root", "unknown trailing_slash")
    _require(norm["method_varies_class"] is False, "method_varies_class must be false")
    _require(
        norm["unknown_method_status"] == 405,
        "unknown_method_status must be 405",
    )
    catch_all = norm["catch_all"]
    _require(isinstance(catch_all, dict), "catch_all must be an object")
    _require(
        catch_all.get("class") == "session"
        and catch_all.get("fail_closed_status") == 401,
        "catch_all must be the fail-closed session/401 shape",
    )
    bootstrap_class = "bootstrap"
    _require(bootstrap_class in classes, "contract must declare bootstrap")
    rules = data["bootstrap_rules"]
    _require(isinstance(rules, dict), "bootstrap_rules must be an object")
    _require(set(rules) == set(kinds), "bootstrap_rules must match bootstrap_kinds")
    for kind, rule in rules.items():
        _require(isinstance(rule, dict), f"bootstrap_rules.{kind} must be an object")
        _require(
            rule.get("methods") == ["POST"],
            f"bootstrap_rules.{kind}.methods must be ['POST']",
        )
        expected_paths = (
            list(_SCHEMA_EXCHANGE_PATHS)
            if kind == "exchange"
            else list(_SCHEMA_REFRESH_PATHS)
        )
        _require(
            rule.get("exact_paths") == expected_paths,
            f"bootstrap_rules.{kind}.exact_paths must match the canonical paths",
        )
        _require(rule.get("session_authority") is False, "bootstrap session_authority")
    meta = data["shell_exempt_metadata"]
    _require(isinstance(meta, dict), "shell_exempt_metadata must be an object")
    allowed = meta.get("allowed_classes")
    _require(
        isinstance(allowed, list) and allowed == ["session"],
        "shell_exempt_metadata.allowed_classes must be ['session']",
    )
    return data


def load_contract(path: str | Path | None = None) -> dict[str, Any]:
    """Read and validate the canonical route-class contract file."""
    contract_path = Path(path) if path is not None else CONTRACTS_DIR / CONTRACT_FILENAME
    try:
        raw = contract_path.read_text(encoding="utf-8")
    except OSError as error:
        raise RouteClassError(
            "invalid_contract", detail=f"route-class contract missing: {contract_path}"
        ) from error
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as error:
        raise RouteClassError(
            "invalid_contract", detail=f"route-class contract malformed: {error}"
        ) from error
    return validate_contract(data)


#: Loaded at import: a missing/malformed vendored file fails import/boot.
CONTRACT: dict[str, Any] = load_contract()

#: The closed vocabularies/order, derived from the vendored contract.
CLASSES: tuple[str, ...] = tuple(CONTRACT["classes"])
BOOTSTRAP_KINDS: tuple[str, ...] = tuple(CONTRACT["bootstrap_kinds"])
PRECEDENCE: tuple[str, ...] = tuple(CONTRACT["precedence"])
NORMALIZATION: dict[str, Any] = CONTRACT["normalization"]
BOOTSTRAP_RULES: dict[str, Any] = CONTRACT["bootstrap_rules"]
SHELL_EXEMPT_CLASSES: tuple[str, ...] = tuple(
    CONTRACT["shell_exempt_metadata"]["allowed_classes"]
)


def exported_contract() -> dict[str, Any]:
    """Seam for products/extractors: classes, precedence, normalization and
    bootstrap kinds straight from the vendored canonical file."""
    return {
        "schema": CONTRACT["schema"],
        "classes": list(CLASSES),
        "bootstrap_kinds": list(BOOTSTRAP_KINDS),
        "precedence": list(PRECEDENCE),
        "normalization": dict(NORMALIZATION),
        "bootstrap_rules": dict(BOOTSTRAP_RULES),
        "shell_exempt_metadata": dict(CONTRACT["shell_exempt_metadata"]),
    }


def _separator_patterns(separators: Sequence[str]) -> tuple[re.Pattern[str], ...]:
    patterns: list[re.Pattern[str]] = []
    for separator in separators:
        encoded = separator.lower().lstrip("%")
        # Reject the encoded separator and any double/repeated percent-encoded
        # form (%252f/%25252f) before the path reaches routing.
        patterns.append(re.compile(rf"%(?:25)*{re.escape(encoded)}", re.IGNORECASE))
    return tuple(patterns)


_ENCODED_SEPARATOR_PATTERNS = _separator_patterns(NORMALIZATION["encoded_separators"])
_ENCODED_DOT_RE = re.compile(r"%(?:25)*2e", re.IGNORECASE)


def normalize_path(path: str) -> str:
    """Validate and normalize a request/rule path per the canonical contract.

    Rejects encoded separators (including double-encoded), encoded dot
    segments, literal dot segments, duplicate slashes, control characters and
    NUL with ``RouteClassError('normalization', reject_status)``.  Strips
    exactly one trailing slash on non-root paths.
    """
    if not isinstance(path, str) or not path.startswith("/"):
        raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    lowered = path.lower()
    if NORMALIZATION["reject_nul"] and "\x00" in path:
        raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    if NORMALIZATION["reject_control_characters"] and any(
        ord(char) < 0x20 or ord(char) == 0x7F for char in path
    ):
        raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    for pattern in _ENCODED_SEPARATOR_PATTERNS:
        if pattern.search(lowered):
            raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    if "\\" in path:
        raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    if NORMALIZATION["reject_dot_segments"]:
        if _ENCODED_DOT_RE.search(lowered):
            raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
        if any(segment in (".", "..") for segment in path.split("/")):
            raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    if NORMALIZATION["reject_duplicate_slashes"] and "//" in path:
        raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    if path != "/" and path.endswith("/") and NORMALIZATION["trailing_slash"] == (
        "strip-one-non-root"
    ):
        path = path[:-1]
    if not path:
        path = "/"
    return path


def validate_request_path(path: str, raw_path: bytes | str | None = None) -> str:
    """Normalize a live request path, also checking raw_path for encoded forms."""
    if raw_path is not None:
        raw_text = (
            raw_path.decode("latin-1") if isinstance(raw_path, bytes) else str(raw_path)
        )
        query_at = raw_text.find("?")
        if query_at != -1:
            raw_text = raw_text[:query_at]
        lowered = raw_text.lower()
        for pattern in _ENCODED_SEPARATOR_PATTERNS:
            if pattern.search(lowered):
                raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
        if "\\" in raw_text:
            raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
        if NORMALIZATION["reject_dot_segments"] and _ENCODED_DOT_RE.search(lowered):
            raise RouteClassError("normalization", int(NORMALIZATION["reject_status"]))
    return normalize_path(path)


def _segment_match(path: str, base: str) -> bool:
    if base == "/":
        return True
    return path == base or path.startswith(base + "/")


def _validate_bootstrap(rule: Mapping[str, Any], match: str, path: str) -> str | None:
    if match != "exact":
        raise RouteClassError("invalid_bootstrap_kind", detail="bootstrap must be exact")
    kind = rule.get("bootstrap_kind")
    if kind not in BOOTSTRAP_KINDS:
        raise RouteClassError("invalid_bootstrap_kind", detail="bootstrap_kind missing/invalid")
    assert isinstance(kind, str)
    config = BOOTSTRAP_RULES.get(kind)
    if not isinstance(config, dict):
        raise RouteClassError("invalid_bootstrap_kind", detail="bootstrap kind unconfigured")
    if path not in config["exact_paths"]:
        raise RouteClassError(
            "invalid_bootstrap_kind", detail=f"{kind} is not legal on {path}"
        )
    return kind


@dataclass(frozen=True)
class RouteRule:
    match: str
    path: str
    route_class: str
    bootstrap_kind: str | None = None
    catch_all: bool = False
    shell_exempt: bool = False
    static: bool = False
    product_local: bool = False
    opaque: bool = False
    raw: Mapping[str, Any] | None = None


def _rule_from_mapping(rule: Mapping[str, Any]) -> RouteRule:
    if not isinstance(rule, Mapping):
        raise RouteClassError("invalid_rule", detail="route rule must be an object")
    match = rule.get("match")
    if match not in PRECEDENCE:
        raise RouteClassError("invalid_rule", detail=f"invalid match {match!r}")
    route_class = rule.get("route_class")
    if route_class not in CLASSES:
        raise RouteClassError("invalid_rule", detail=f"invalid route_class {route_class!r}")
    raw_path = rule.get("path")
    if not isinstance(raw_path, str):
        raise RouteClassError("invalid_rule", detail="rule path must be a string")
    try:
        path = normalize_path(raw_path)
    except RouteClassError as error:
        raise RouteClassError(
            "normalization", error.status, f"invalid rule path {raw_path!r}"
        ) from error
    if path != raw_path:
        raise RouteClassError(
            "normalization",
            int(NORMALIZATION["reject_status"]),
            f"rule path must be normalized (got {raw_path!r})",
        )
    assert isinstance(route_class, str)
    assert isinstance(match, str)
    bootstrap_kind = rule.get("bootstrap_kind")
    if bootstrap_kind is not None and route_class != "bootstrap":
        raise RouteClassError("invalid_bootstrap_kind", detail="bootstrap_kind on non-bootstrap")
    if route_class == "bootstrap":
        bootstrap_kind = _validate_bootstrap(rule, match, path)
    raw_catch_all = rule.get("catch_all")
    if raw_catch_all is not None and not isinstance(raw_catch_all, bool):
        raise RouteClassError("invalid_catch_all", detail="catch_all must be boolean")
    catch_all = raw_catch_all is True
    if catch_all:
        if (
            match != "prefix"
            or path != "/api"
            or route_class != NORMALIZATION["catch_all"]["class"]
        ):
            raise RouteClassError(
                "invalid_catch_all",
                detail="catch-all must be prefix /api with the fail-closed class",
            )
        if bootstrap_kind is not None or rule.get("shell_exempt"):
            raise RouteClassError("invalid_catch_all", detail="catch-all carries markers")
    shell_exempt = bool(rule.get("shell_exempt", False))
    if shell_exempt and route_class not in SHELL_EXEMPT_CLASSES:
        raise RouteClassError(
            "invalid_shell_exempt", detail="shell_exempt is only allowed on session routes"
        )
    return RouteRule(
        match=match,
        path=path,
        route_class=route_class,
        bootstrap_kind=bootstrap_kind if isinstance(bootstrap_kind, str) else None,
        catch_all=catch_all,
        shell_exempt=shell_exempt,
        static=bool(rule.get("static", False)),
        product_local=bool(rule.get("product_local", False)),
        opaque=bool(rule.get("opaque", False)),
        raw=dict(rule),
    )


@dataclass(frozen=True)
class Classification:
    route_class: str
    bootstrap_kind: str | None
    source: str
    shell_exempt: bool = False
    catch_all: bool = False
    static: bool = False
    product_local: bool = False
    opaque: bool = False
    rule: RouteRule | None = None

    def as_dict(self) -> dict[str, Any]:
        result: dict[str, Any] = {
            "route_class": self.route_class,
            "source": self.source,
        }
        if self.bootstrap_kind is not None:
            result["bootstrap_kind"] = self.bootstrap_kind
        if self.shell_exempt:
            result["shell_exempt"] = True
        if self.catch_all:
            result["catch_all"] = True
        if self.source == "mount":
            result["static"] = self.static
            result["product_local"] = self.product_local
            result["opaque"] = self.opaque
        return result


class RouteClassifier:
    """Immutable classifier built from a product's rule declarations."""

    def __init__(self, rules: Sequence[Mapping[str, Any]]) -> None:
        if not isinstance(rules, Sequence) or isinstance(rules, (str, bytes)):
            raise RouteClassError("invalid_rule", detail="route rules must be a sequence")
        parsed: list[RouteRule] = []
        seen: dict[tuple[str, str], RouteRule] = {}
        for raw_rule in rules:
            rule = raw_rule if isinstance(raw_rule, RouteRule) else _rule_from_mapping(raw_rule)
            key = (rule.match, rule.path)
            existing = seen.get(key)
            if existing is not None:
                if (
                    existing.route_class != rule.route_class
                    or existing.bootstrap_kind != rule.bootstrap_kind
                ):
                    raise RouteClassError("mixed", detail=f"mixed route class for {rule.path}")
                if existing.shell_exempt != rule.shell_exempt:
                    raise RouteClassError("mixed", detail=f"mixed shell_exempt for {rule.path}")
                continue
            seen[key] = rule
            parsed.append(rule)
        self._rules: tuple[RouteRule, ...] = tuple(parsed)
        root_mounts = [r for r in parsed if r.match == "mount" and r.path == "/"]
        if root_mounts:
            covers_api = any(
                r.catch_all and r.match == "prefix" and _segment_match("/api", r.path)
                for r in parsed
            )
            if not covers_api:
                raise RouteClassError(
                    "invalid_root_mount",
                    detail=(
                        "root mount '/' requires a fail-closed /api catch-all rule"
                    ),
                )
        self._exact: dict[str, RouteRule] = {
            r.path: r for r in parsed if r.match == "exact"
        }
        self._prefixes: tuple[RouteRule, ...] = tuple(
            r for r in parsed if r.match == "prefix" and not r.catch_all
        )
        self._mounts: tuple[RouteRule, ...] = tuple(r for r in parsed if r.match == "mount")
        self._catch_all: tuple[RouteRule, ...] = tuple(
            r for r in parsed if r.match == "prefix" and r.catch_all
        )

    @property
    def rules(self) -> tuple[RouteRule, ...]:
        return self._rules

    def classify(self, method: str, raw_path: str) -> Classification:
        path = normalize_path(raw_path)
        classification = self._classify_path(path)
        uppercase = str(method).upper()
        if classification.route_class == "bootstrap":
            config = BOOTSTRAP_RULES.get(classification.bootstrap_kind or "")
            methods = config["methods"] if isinstance(config, dict) else []
            if uppercase not in methods:
                raise RouteClassError(
                    "invalid_bootstrap_kind",
                    status=int(NORMALIZATION["unknown_method_status"]),
                    detail="bootstrap method not allowed",
                )
        elif uppercase not in _HTTP_METHODS and uppercase != _EXTRACTION_WILDCARD_METHOD:
            raise RouteClassError(
                "unknown_method",
                status=int(NORMALIZATION["unknown_method_status"]),
                detail="unknown method",
            )
        return classification

    def _classify_path(self, path: str) -> Classification:
        exact = self._exact.get(path)
        if exact is not None:
            return self._classification_from(exact, source="router")
        prefix_matches = [r for r in self._prefixes if _segment_match(path, r.path)]
        if prefix_matches:
            prefix_matches.sort(key=lambda r: len(r.path), reverse=True)
            best = prefix_matches[0]
            tied = [r for r in prefix_matches if len(r.path) == len(best.path)]
            if any(r.route_class != best.route_class for r in tied):
                raise RouteClassError("mixed", detail=f"mixed route class for {path}")
            return self._classification_from(best, source="router")
        mount_matches = [
            r for r in self._mounts if r.path != "/" and _segment_match(path, r.path)
        ]
        if mount_matches:
            mount_matches.sort(key=lambda r: len(r.path), reverse=True)
            best = mount_matches[0]
            tied = [r for r in mount_matches if len(r.path) == len(best.path)]
            if any(r.route_class != best.route_class for r in tied):
                raise RouteClassError("mixed", detail=f"mixed route class for {path}")
            return self._classification_from(best, source="mount")
        catch_matches = [r for r in self._catch_all if _segment_match(path, r.path)]
        if catch_matches:
            catch_matches.sort(key=lambda r: len(r.path), reverse=True)
            best = catch_matches[0]
            return self._classification_from(best, source="catch_all")
        root_mounts = [r for r in self._mounts if r.path == "/"]
        if root_mounts:
            # The SPA root mount is public static/documents — it must never
            # absorb API space.  /api catch-all rules were tried above; an
            # unmatched /api path stays unclassified ⇒ fail closed (401).
            if path == "/api" or path.startswith("/api/"):
                raise RouteClassError("unclassified", detail=f"unclassified route {path}")
            return self._classification_from(root_mounts[0], source="mount")
        raise RouteClassError("unclassified", detail=f"unclassified route {path}")

    @staticmethod
    def _classification_from(rule: RouteRule, *, source: str) -> Classification:
        return Classification(
            route_class=rule.route_class,
            bootstrap_kind=rule.bootstrap_kind,
            source=source,
            shell_exempt=rule.shell_exempt,
            catch_all=rule.catch_all,
            static=rule.static,
            product_local=rule.product_local,
            opaque=rule.opaque,
            rule=rule,
        )


def build_classifier(rules: Sequence[Mapping[str, Any]]) -> RouteClassifier:
    return RouteClassifier(rules)


__all__ = [
    "BOOTSTRAP_KINDS",
    "BOOTSTRAP_RULES",
    "CLASSES",
    "CONTRACT",
    "NORMALIZATION",
    "PRECEDENCE",
    "SHELL_EXEMPT_CLASSES",
    "Classification",
    "RouteClassError",
    "RouteClassifier",
    "RouteRule",
    "build_classifier",
    "exported_contract",
    "load_contract",
    "normalize_path",
    "validate_contract",
    "validate_request_path",
]
