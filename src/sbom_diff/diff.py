"""Compare two SBOMs (two releases of the same product)."""

from __future__ import annotations

import re
from collections import defaultdict
from dataclasses import asdict, dataclass, field

from .model import Component, Sbom
from .purl import PurlError, parse_purl
from .spdx_expr import ExpressionError, normalize
from .versions import classify, parse_version

SEVERITY = {
    "hash_changed": "high",
    "downgraded": "medium",
    "license_changed": "medium",
    "upgraded:major": "medium",
    "added:transitive": "low",
    "removed": "info",
    "added": "info",
    "upgraded": "info",
    "version_changed": "low",
    "depth_changed": "info",
}


@dataclass
class Change:
    # added | removed | upgraded | downgraded | version_changed | license_changed | hash_changed | depth_changed
    kind: str
    key: str
    name: str
    old_version: str | None = None
    new_version: str | None = None
    level: str | None = None  # major | minor | patch for upgrades
    old_license: str | None = None
    new_license: str | None = None
    detail: str = ""
    path: list[str] = field(default_factory=list)
    transitive: bool = False
    old_depth: int | None = None
    new_depth: int | None = None
    purl: str | None = None
    ecosystem: str | None = None

    @property
    def severity(self) -> str:
        if self.kind == "upgraded" and self.level == "major":
            return SEVERITY["upgraded:major"]
        if self.kind == "added" and self.transitive:
            return SEVERITY["added:transitive"]
        return SEVERITY.get(self.kind, "info")

    def to_dict(self) -> dict:
        d = asdict(self)
        d["severity"] = self.severity
        return {k: v for k, v in d.items() if v not in (None, [], "")}


@dataclass
class DiffResult:
    old: Sbom
    new: Sbom
    changes: list[Change]

    def by_kind(self, kind: str) -> list[Change]:
        return [c for c in self.changes if c.kind == kind]

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = defaultdict(int)
        for c in self.changes:
            out[c.kind] += 1
            if c.kind == "upgraded" and c.level:
                out[f"upgraded:{c.level}"] += 1
            if c.kind == "added" and c.transitive:
                out["added:transitive"] += 1
        return dict(sorted(out.items()))

    def to_dict(self) -> dict:
        return {
            "old": _summary(self.old),
            "new": _summary(self.new),
            "counts": self.counts(),
            "changes": [c.to_dict() for c in self.changes],
        }


def _summary(s: Sbom) -> dict:
    root = s.components.get(s.root) if s.root else None
    return {
        "source": s.source,
        "format": s.format,
        "spec_version": s.spec_version,
        "name": s.name,
        "root": s.label(s.root) if root else None,
        "components": len(s.components),
        "timestamp": s.timestamp,
    }


def _norm_license(expr: str | None) -> str | None:
    if not expr:
        return None
    try:
        return normalize(expr)
    except ExpressionError:
        return expr.strip()


def _version_sort_key(c: Component):
    v = parse_version(c.version, c.ecosystem)
    return (0, v.scheme, v.key) if v else (1, c.version or "", ())


def _group(s: Sbom) -> dict[str, list[Component]]:
    out: dict[str, list[Component]] = defaultdict(list)
    roots = set(s.roots()) if s.root else set()
    for ref, c in s.components.items():
        if ref in roots:
            continue
        out[c.key].append(c)
    return out


def _pair(olds: list[Component], news: list[Component]):
    """Match equal versions first, then the rest in version order."""
    olds, news = list(olds), list(news)
    pairs = []
    for o in list(olds):
        match = next((n for n in news if n.version == o.version), None)
        if match is not None:
            pairs.append((o, match))
            olds.remove(o)
            news.remove(match)
    olds.sort(key=_version_sort_key)
    news.sort(key=_version_sort_key)
    while olds and news:
        pairs.append((olds.pop(0), news.pop(0)))
    return pairs, olds, news


def _loose_name(c: Component) -> str:
    group = f"{c.group.lower()}/" if c.group else ""
    return group + re.sub(r"[-_.]+", "-", c.name.lower())


def _namespace(c: Component) -> str | None:
    try:
        ns = parse_purl(c.purl).namespace if c.purl else None
    except PurlError:
        ns = None
    return (ns or c.group or "").lower() or None


def _loose_match(removed: list[tuple[str, Component]], added: list[tuple[str, Component]]):
    """Second pass for leftovers: pair a removed and an added component that share a
    normalized name (PEP 503 style) when one side has no purl or the ecosystems agree.
    Only unambiguous one-to-one matches are paired. Mutates both lists."""
    by_old: dict[str, list[int]] = defaultdict(list)
    by_new: dict[str, list[int]] = defaultdict(list)
    for i, (_, c) in enumerate(removed):
        by_old[_loose_name(c)].append(i)
    for i, (_, c) in enumerate(added):
        by_new[_loose_name(c)].append(i)
    pairs, drop_old, drop_new = [], set(), set()
    for name, olds in by_old.items():
        news = by_new.get(name, [])
        if len(olds) != 1 or len(news) != 1:
            continue
        (old_key, o), (new_key, n) = removed[olds[0]], added[news[0]]
        if o.ecosystem and n.ecosystem and o.ecosystem != n.ecosystem:
            continue
        ns_old, ns_new = _namespace(o), _namespace(n)
        if ns_old and ns_new and ns_old != ns_new:
            continue
        pairs.append((new_key if n.purl or not o.purl else old_key, o, n))
        drop_old.add(olds[0])
        drop_new.add(news[0])
    removed[:] = [x for i, x in enumerate(removed) if i not in drop_old]
    added[:] = [x for i, x in enumerate(added) if i not in drop_new]
    return pairs


def _key_depths(s: Sbom) -> dict[str, int]:
    out: dict[str, int] = {}
    for ref, d in s.depths().items():
        comp = s.components.get(ref)
        if comp is None:
            continue
        out[comp.key] = min(d, out.get(comp.key, d))
    return out


def diff(old: Sbom, new: Sbom) -> DiffResult:
    changes: list[Change] = []
    old_groups, new_groups = _group(old), _group(new)
    new_paths = new.shortest_paths()
    has_graph_new = any(new.dependencies.values())

    def path_labels(ref: str) -> list[str]:
        return [new.label(r) for r in new_paths.get(ref, [])]

    all_pairs: list[tuple[str, Component, Component]] = []
    all_removed: list[tuple[str, Component]] = []
    all_added: list[tuple[str, Component]] = []
    for key in sorted(set(old_groups) | set(new_groups)):
        pairs, removed, added = _pair(old_groups.get(key, []), new_groups.get(key, []))
        all_pairs += [(key, o, n) for o, n in pairs]
        all_removed += [(key, o) for o in removed]
        all_added += [(key, n) for n in added]
    all_pairs += _loose_match(all_removed, all_added)

    for key, o in all_removed:
        changes.append(Change("removed", key, o.name, old_version=o.version, old_license=o.license,
                              purl=o.purl, ecosystem=o.ecosystem))  # fmt: skip
    for key, n in all_added:
        path = path_labels(n.ref)
        transitive = has_graph_new and len(path) > 2
        detail = " > ".join(path) if path else ""
        changes.append(
            Change("added", key, n.name, new_version=n.version, new_license=n.license, path=path,
                   transitive=transitive, detail=detail, purl=n.purl, ecosystem=n.ecosystem)
        )  # fmt: skip
    for key, o, n in all_pairs:
        eco = n.ecosystem or o.ecosystem
        if o.version != n.version:
            level = classify(o.version, n.version, eco)
            if level == "downgrade":
                kind, level = "downgraded", None
            elif level in ("major", "minor", "patch"):
                kind = "upgraded"
            elif level == "same":
                kind, level = None, None  # '1.0' vs '1.0.0': same version, different spelling
            else:
                kind, level = "version_changed", None
            if kind:
                changes.append(Change(kind, key, n.name, o.version, n.version, level=level,
                                      purl=n.purl, ecosystem=eco))  # fmt: skip
        ol, nl = _norm_license(o.license), _norm_license(n.license)
        if ol != nl and (ol or nl):
            changes.append(Change("license_changed", key, n.name, o.version, n.version, old_license=ol,
                                  new_license=nl, detail=f"{ol or 'none'} -> {nl or 'none'}",
                                  purl=n.purl, ecosystem=eco))  # fmt: skip
        if o.version == n.version:
            differing = sorted(a for a in set(o.hashes) & set(n.hashes) if o.hashes[a] != n.hashes[a])
            if differing:
                changes.append(Change("hash_changed", key, n.name, o.version, n.version,
                                      detail=f"{', '.join(differing)} differs for the same version",
                                      purl=n.purl, ecosystem=eco))  # fmt: skip

    old_depths, new_depths = _key_depths(old), _key_depths(new)
    if any(old.dependencies.values()) and has_graph_new:
        for key in sorted(set(old_depths) & set(new_depths)):
            if key not in old_groups or key not in new_groups:
                continue
            od, nd = old_depths[key], new_depths[key]
            if od != nd:
                name = new_groups[key][0].name
                changes.append(Change("depth_changed", key, name, old_depth=od, new_depth=nd,
                                      detail=f"depth {od} -> {nd}"))  # fmt: skip

    order = {"hash_changed": 0, "downgraded": 1, "license_changed": 2, "upgraded": 3, "version_changed": 4,
             "added": 5, "removed": 6, "depth_changed": 7}  # fmt: skip
    sev = {"high": 0, "medium": 1, "low": 2, "info": 3}
    changes.sort(key=lambda c: (order.get(c.kind, 9), sev.get(c.severity, 4), c.key))
    return DiffResult(old, new, changes)
