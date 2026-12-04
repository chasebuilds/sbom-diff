"""License policy from TOML, evaluated over SPDX expressions.

Example::

    [licenses]
    allow = ["MIT", "Apache-2.0"]
    deny = ["AGPL-3.0-only"]
    allow_categories = ["permissive", "public-domain"]
    deny_categories = ["strong-copyleft", "network-copyleft"]
    allow_exceptions = ["Classpath-exception-2.0"]
    unknown = "warn"   # allow | warn | fail
    missing = "warn"   # allow | warn | fail

    [[exceptions]]
    component = "pkg:npm/example-lib"      # purl (version optional) or plain name
    licenses = ["GPL-3.0-only"]            # optional, default: every license of the component
    reason = "Used only in a build script"
    expires = "2027-06-30"                 # optional, ISO date

Semantics:

- A single license is denied if its id is in ``deny`` or its category is in
  ``deny_categories``; otherwise allowed if in ``allow``, in ``allow_categories``, or
  OSI-approved with ``allow_osi = true``; otherwise unknown. Deny wins over allow.
- ``X WITH E`` follows X, except: the full "X WITH E" string in allow/deny decides, and an
  exception listed in ``allow_exceptions`` allows it unless X itself is named in ``deny``.
- ``A OR B`` is satisfiable if any branch is allowed (best branch wins).
- ``A AND B`` needs every part allowed (worst part wins).
"""

from __future__ import annotations

import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

from .licenses import LicenseDB, load_db
from .model import Component, Sbom
from .purl import PurlError, parse_purl
from .spdx_expr import (
    ALLOW,
    DENY,
    UNKNOWN,
    ExpressionError,
    License,
    With,
    choices,
    evaluate,
    leaves,
    parse,
    unknown_ids,
)

MODES = ("allow", "warn", "fail")


class PolicyError(ValueError):
    pass


@dataclass
class Waiver:
    component: str
    licenses: list[str] = field(default_factory=list)
    reason: str = ""
    expires: date | None = None

    def matches(self, comp: Component) -> bool:
        target = self.component
        if target.startswith("pkg:"):
            if not comp.purl:
                return False
            try:
                want, have = parse_purl(target), parse_purl(comp.purl)
            except PurlError:
                return False
            return want.base() == have.base() and (want.version is None or want.version == have.version)
        return target.lower() == comp.name.lower()

    def active(self, today: date) -> bool:
        return self.expires is None or today <= self.expires


@dataclass
class Policy:
    allow: set[str] = field(default_factory=set)
    deny: set[str] = field(default_factory=set)
    allow_categories: set[str] = field(default_factory=set)
    deny_categories: set[str] = field(default_factory=set)
    allow_exceptions: set[str] = field(default_factory=set)
    allow_osi: bool = False
    unknown: str = "warn"
    missing: str = "warn"
    waivers: list[Waiver] = field(default_factory=list)

    @staticmethod
    def from_dict(data: dict) -> Policy:
        lic = data.get("licenses", {})
        if not isinstance(lic, dict):
            raise PolicyError("[licenses] must be a table")
        db = load_db()

        def strset(name: str) -> set[str]:
            val = lic.get(name, [])
            if not isinstance(val, list) or not all(isinstance(v, str) for v in val):
                raise PolicyError(f"licenses.{name} must be a list of strings")
            return {v.strip().lower() for v in val}

        p = Policy(
            allow=strset("allow"),
            deny=strset("deny"),
            allow_categories=strset("allow_categories"),
            deny_categories=strset("deny_categories"),
            allow_exceptions=strset("allow_exceptions"),
            allow_osi=bool(lic.get("allow_osi", False)),
            unknown=str(lic.get("unknown", "warn")),
            missing=str(lic.get("missing", "warn")),
        )
        for mode_name in ("unknown", "missing"):
            if getattr(p, mode_name) not in MODES:
                raise PolicyError(f"licenses.{mode_name} must be one of {', '.join(MODES)}")
        bad = (p.allow_categories | p.deny_categories) - set(db.categories)
        if bad:
            raise PolicyError(
                f"unknown license categories: {', '.join(sorted(bad))} (known: {', '.join(db.categories)})"
            )
        for w in data.get("exceptions", []):
            if not isinstance(w, dict) or not isinstance(w.get("component"), str):
                raise PolicyError("each [[exceptions]] entry needs a 'component' string")
            exp = w.get("expires")
            if isinstance(exp, str):
                try:
                    exp = date.fromisoformat(exp)
                except ValueError:
                    raise PolicyError(f"bad expires date {exp!r}") from None
            p.waivers.append(Waiver(w["component"], [str(x) for x in w.get("licenses", [])],
                                    str(w.get("reason", "")), exp))  # fmt: skip
        return p

    @staticmethod
    def load(path: str | Path) -> Policy:
        try:
            data = tomllib.loads(Path(path).read_text(encoding="utf-8"))
        except tomllib.TOMLDecodeError as exc:
            raise PolicyError(f"invalid TOML in policy: {exc}") from None
        except OSError as exc:
            raise PolicyError(f"cannot read policy {path}: {exc.strerror or exc}") from None
        return Policy.from_dict(data)

    def leaf(self, leaf: License | With, db: LicenseDB, waived: set[str] | None = None) -> str:
        waived = waived or set()
        if isinstance(leaf, With):
            full = f"{leaf.license} with {leaf.exception}".lower()
            if full in waived or str(leaf.license).lower() in waived:
                return ALLOW
            if full in self.deny:
                return DENY
            if full in self.allow:
                return ALLOW
            if leaf.exception.lower() in self.allow_exceptions and not self._named_deny(leaf.license, db):
                return ALLOW
            return self.leaf(leaf.license, db, waived)
        names = {str(leaf).lower(), leaf.id.lower()}
        info = None if leaf.is_ref else db.lookup(leaf.id, leaf.or_later)
        if info:
            names.add(info.id.lower())
        if names & waived:
            return ALLOW
        if self._named_deny(leaf, db) or (info and info.category in self.deny_categories):
            return DENY
        if names & self.allow:
            return ALLOW
        if info and (info.category in self.allow_categories or (self.allow_osi and info.osi)):
            return ALLOW
        return UNKNOWN

    def _named_deny(self, lic: License, db: LicenseDB) -> bool:
        names = {str(lic).lower(), lic.id.lower()}
        info = None if lic.is_ref else db.lookup(lic.id, lic.or_later)
        if info:
            names.add(info.id.lower())
        return bool(names & self.deny)


@dataclass
class Verdict:
    ref: str
    name: str
    version: str | None
    purl: str | None
    license: str | None
    status: str  # pass | warn | fail
    reason: str
    choice: str | None = None
    waiver: str | None = None
    unknown_ids: list[str] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if v not in (None, [], "")}


@dataclass
class PolicyResult:
    verdicts: list[Verdict]

    @property
    def passed(self) -> bool:
        return all(v.status != "fail" for v in self.verdicts)

    def counts(self) -> dict[str, int]:
        out = {"pass": 0, "warn": 0, "fail": 0}
        for v in self.verdicts:
            out[v.status] += 1
        return out

    def to_dict(self) -> dict:
        return {"passed": self.passed, "counts": self.counts(), "verdicts": [v.to_dict() for v in self.verdicts]}


_MODE_STATUS = {"allow": "pass", "warn": "warn", "fail": "fail"}


def evaluate_component(policy: Policy, comp: Component, today: date | None = None) -> Verdict:
    db = load_db()
    today = today or date.today()
    base = dict(ref=comp.ref, name=comp.name, version=comp.version, purl=comp.purl, license=comp.license)
    waivers = [w for w in policy.waivers if w.active(today) and w.matches(comp)]
    blanket = next((w for w in waivers if not w.licenses), None)
    if blanket:
        return Verdict(**base, status="pass", reason="waived", waiver=blanket.reason or blanket.component)
    if not comp.license:
        return Verdict(**base, status=_MODE_STATUS[policy.missing], reason="no license information")
    try:
        node = parse(comp.license)
    except ExpressionError as exc:
        return Verdict(**base, status=_MODE_STATUS[policy.unknown], reason=f"unparseable expression: {exc.message}")
    waived = {lic.lower() for w in waivers for lic in w.licenses}
    result = evaluate(node, lambda leaf: policy.leaf(leaf, db, waived))
    unknown = unknown_ids(node, db)
    used_waiver = next((w.reason or w.component for w in waivers), None) if waived else None
    if result == ALLOW:
        pick = next(
            (c for c in choices(node) if all(policy.leaf(leaf, db, waived) == ALLOW for leaf in c)),
            None,
        )
        choice = " AND ".join(str(x) for x in pick) if pick else None
        reason = f"allowed via {choice}" if choice and choice != str(node) else "allowed"
        return Verdict(**base, status="pass", reason=reason, choice=choice, waiver=used_waiver, unknown_ids=unknown)
    if result == DENY:
        denied = [str(leaf) for leaf in leaves(node) if policy.leaf(leaf, db, waived) == DENY]
        return Verdict(**base, status="fail", reason=f"denied: {', '.join(denied)}", unknown_ids=unknown)
    unk = [str(leaf) for leaf in leaves(node) if policy.leaf(leaf, db, waived) == UNKNOWN]
    return Verdict(**base, status=_MODE_STATUS[policy.unknown], reason=f"not covered by policy: {', '.join(unk)}",
                   unknown_ids=unknown)  # fmt: skip


def check(policy: Policy, sbom: Sbom, today: date | None = None) -> PolicyResult:
    verdicts = [
        evaluate_component(policy, c, today)
        for ref, c in sbom.components.items()
        if not (sbom.root and ref == sbom.root)
    ]
    order = {"fail": 0, "warn": 1, "pass": 2}
    verdicts.sort(key=lambda v: (order[v.status], v.name.lower()))
    return PolicyResult(verdicts)
