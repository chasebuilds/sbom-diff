"""Self-contained frosted-glass HTML report (no external scripts, styles or fonts).

The page lives in report_template.html; this module only fills in the data.
"""

from __future__ import annotations

import html
import json
from collections import Counter
from importlib import resources

from . import __version__
from .diff import DiffResult
from .licenses import load_db
from .ntia import QualityReport
from .policy import PolicyResult
from .report import change_message
from .spdx_expr import ExpressionError, License, Or, With, license_ids, parse

_RESTRICTIVE = ["public-domain", "permissive", "unknown", "weak-copyleft", "source-available", "strong-copyleft",
                "network-copyleft"]  # fmt: skip


def _category(node, db) -> str:
    """OR: the least restrictive branch (you may pick it). AND: the most restrictive part."""
    if isinstance(node, With):
        node = node.license
    if isinstance(node, License):
        info = None if node.is_ref else db.lookup(node.id, node.or_later)
        return info.category if info else "unknown"
    cats = [_category(a, db) for a in node.args]
    pick = min if isinstance(node, Or) else max
    return pick(cats, key=_RESTRICTIVE.index)


def _license_breakdown(result: DiffResult) -> dict:
    db = load_db()
    by_id: Counter[str] = Counter()
    by_cat: Counter[str] = Counter()
    exprs: Counter[str] = Counter()
    sbom = result.new
    for ref, c in sbom.components.items():
        if sbom.root and ref == sbom.root:
            continue
        if not c.license:
            by_cat["none"] += 1
            exprs["(none)"] += 1
            continue
        exprs[c.license] += 1
        try:
            node = parse(c.license)
        except ExpressionError:
            by_cat["unparseable"] += 1
            continue
        for lid in license_ids(node):
            by_id[lid] += 1
        by_cat[_category(node, db)] += 1
    ids = []
    for lid, n in by_id.most_common():
        info = None if "LicenseRef-" in lid else db.lookup(lid)
        ids.append({"id": lid, "n": n, "cat": info.category if info else "unknown", "osi": bool(info and info.osi),
                    "name": info.name if info else "Not in the bundled list"})  # fmt: skip
    return {
        "categories": dict(by_cat.most_common()),
        "ids": ids,
        "expressions": [{"expr": e, "n": n} for e, n in exprs.most_common()],
        "listVersion": db.version,
        "catHelp": db.categories,
    }


def _tree(result: DiffResult) -> dict:
    sbom = result.new
    status_by_key: dict[str, str] = {}
    priority = {"hash_changed": 0, "downgraded": 1, "license_changed": 2, "added": 3, "upgraded": 4,
                "version_changed": 5, "depth_changed": 6}  # fmt: skip
    for c in result.changes:
        if c.kind == "removed":
            continue
        cur = status_by_key.get(c.key)
        if cur is None or priority.get(c.kind, 9) < priority.get(cur, 9):
            status_by_key[c.key] = c.kind
    paths = sbom.shortest_paths()
    on_path: set[str] = set()
    for ref, comp in sbom.components.items():
        if status_by_key.get(comp.key) == "added":
            on_path.update(paths.get(ref, [])[:-1])
    nodes = {}
    for ref in set(sbom.components) | set(sbom.dependencies):
        comp = sbom.components.get(ref)
        nodes[ref] = {
            "l": sbom.label(ref),
            "s": status_by_key.get(comp.key, "") if comp else "",
            "p": ref in on_path,
        }
    return {"roots": sbom.roots(), "edges": sbom.dependencies, "nodes": nodes}


def _json_for_script(obj: object) -> str:
    return json.dumps(obj, ensure_ascii=False).replace("</", "<\\/").replace("<!--", "<\\!--")


def render(
    result: DiffResult,
    policy_result: PolicyResult | None = None,
    quality_old: QualityReport | None = None,
    quality_new: QualityReport | None = None,
    title: str | None = None,
) -> str:
    d = result.to_dict()
    changes = []
    for c in result.changes:
        row = c.to_dict()
        row["msg"] = change_message(c)
        changes.append(row)
    data = {
        "version": __version__,
        "old": d["old"],
        "new": d["new"],
        "counts": d["counts"],
        "changes": changes,
        "tree": _tree(result),
        "licenses": _license_breakdown(result),
        "policy": policy_result.to_dict() if policy_result else None,
        "qOld": quality_old.to_dict() if quality_old else None,
        "qNew": quality_new.to_dict() if quality_new else None,
    }
    page_title = title or "SBOM Release Diff"
    template = resources.files("sbom_diff").joinpath("report_template.html").read_text(encoding="utf-8")
    return template.replace("__TITLE__", html.escape(page_title)).replace("__DATA__", _json_for_script(data))
