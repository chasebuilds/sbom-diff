"""Defensive accessors: SBOMs in the wild are often half-valid, so never trust a shape."""

from __future__ import annotations

import re
from typing import Any

from ..purl import try_canonicalize
from ..spdx_expr import ExpressionError, normalize

NO_VALUE = {"", "NOASSERTION", "NONE"}


def as_dict(x: Any) -> dict:
    return x if isinstance(x, dict) else {}


def as_list(x: Any) -> list:
    return x if isinstance(x, list) else []


def as_str(x: Any) -> str | None:
    if isinstance(x, str):
        x = x.strip()
        return x or None
    if isinstance(x, (int, float)) and not isinstance(x, bool):
        return str(x)
    return None


def value_or_none(x: Any) -> str | None:
    s = as_str(x)
    return None if s is None or s.upper() in NO_VALUE else s


_PARTY_RE = re.compile(r"^\s*(?:Organization|Person|Tool)\s*:\s*(.*?)\s*(?:\([^()]*\))?\s*$", re.IGNORECASE)


def party_name(x: Any) -> str | None:
    """'Organization: Acme (ops@example.com)' -> 'Acme'."""
    s = value_or_none(x)
    if s is None:
        return None
    m = _PARTY_RE.match(s)
    return (m.group(1) if m else s).strip() or None


def license_ref_from_name(name: str) -> str:
    safe = re.sub(r"[^A-Za-z0-9.\-]+", "-", name).strip("-") or "unknown"
    return f"LicenseRef-{safe}"


def clean_expression(expr: str | None) -> str | None:
    """Normalize an expression; keep the raw text if it does not parse."""
    expr = value_or_none(expr)
    if expr is None:
        return None
    try:
        return normalize(expr)
    except ExpressionError:
        return expr


def join_licenses(parts: list[str]) -> str | None:
    parts = [p for p in parts if p]
    if not parts:
        return None
    if len(parts) == 1:
        return clean_expression(parts[0])
    return clean_expression(" AND ".join(f"({p})" for p in parts))


def clean_purl(x: Any) -> str | None:
    s = as_str(x)
    return try_canonicalize(s) or s if s else None
