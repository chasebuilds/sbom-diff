"""Text, JSON, SARIF 2.1.0 and Markdown output."""

from __future__ import annotations

import hashlib
import json
from pathlib import PurePosixPath, PureWindowsPath

from . import __version__
from .diff import Change, DiffResult
from .ntia import QualityReport
from .policy import PolicyResult

SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
INFO_URI = "https://github.com/chasebuilds/sbom-diff"

RULES = [
    ("SBOM001", "hash-changed-same-version", "error",
     "A component kept its version but its hash changed. The artifact behind that version is not the one "
     "shipped before: a possible supply-chain substitution or a rebuilt package."),
    ("SBOM002", "version-downgraded", "warning", "A component moved to a lower version."),
    ("SBOM003", "major-upgrade", "warning", "A component moved to a new major version (likely breaking)."),
    ("SBOM004", "license-changed", "warning", "The license expression of a component changed."),
    ("SBOM005", "new-transitive-dependency", "note",
     "A new indirect dependency appeared; the path shows what pulled it in."),
    ("SBOM006", "component-added", "note", "A new direct dependency appeared."),
    ("SBOM007", "component-removed", "note", "A component is gone from the new SBOM."),
    ("SBOM008", "minor-or-patch-upgrade", "note", "A component moved to a new minor or patch version."),
    ("SBOM009", "depth-changed", "note", "A component sits at a different depth in the dependency graph."),
    ("SBOM010", "version-changed", "note", "A version changed but the versions could not be ordered."),
    ("LIC001", "license-denied", "error", "The license expression is denied by the policy."),
    ("LIC002", "license-not-covered", "warning",
     "The policy neither allows nor denies this license, or it is missing."),
    ("NTIA001", "ntia-minimum-element-missing", "warning", "An NTIA minimum element is missing for some components."),
]  # fmt: skip
_RULE_INDEX = {r[0]: i for i, r in enumerate(RULES)}


def _rule_for(c: Change) -> str:
    if c.kind == "hash_changed":
        return "SBOM001"
    if c.kind == "downgraded":
        return "SBOM002"
    if c.kind == "upgraded":
        return "SBOM003" if c.level == "major" else "SBOM008"
    if c.kind == "license_changed":
        return "SBOM004"
    if c.kind == "added":
        return "SBOM005" if c.transitive else "SBOM006"
    if c.kind == "removed":
        return "SBOM007"
    if c.kind == "depth_changed":
        return "SBOM009"
    return "SBOM010"


def change_message(c: Change) -> str:
    ver = f"{c.old_version} -> {c.new_version}"
    if c.kind == "hash_changed":
        return f"{c.name} {c.new_version}: {c.detail}"
    if c.kind == "upgraded":
        return f"{c.name} {ver} ({c.level})"
    if c.kind in ("downgraded", "version_changed"):
        return f"{c.name} {ver} ({c.kind.replace('_', ' ')})"
    if c.kind == "license_changed":
        return f"{c.name}: license {c.detail}"
    if c.kind == "added":
        via = f" via {' > '.join(c.path[1:-1])}" if c.transitive and len(c.path) > 2 else ""
        return f"{c.name} {c.new_version or ''} added{' (transitive)' if c.transitive else ''}{via}".replace("  ", " ")
    if c.kind == "removed":
        return f"{c.name} {c.old_version or ''} removed".replace("  ", " ")
    if c.kind == "depth_changed":
        return f"{c.name}: {c.detail}"
    return f"{c.name}: {c.kind}"


# ---------- text ----------


def text_diff(result: DiffResult) -> str:
    d = result.to_dict()
    lines = [
        f"sbom-diff {__version__}",
        f"old: {d['old']['root'] or d['old']['name'] or d['old']['source']} ({d['old']['format']}, "
        f"{d['old']['components']} components)",
        f"new: {d['new']['root'] or d['new']['name'] or d['new']['source']} ({d['new']['format']}, "
        f"{d['new']['components']} components)",
        "",
    ]
    if not result.changes:
        lines.append("No component changes.")
        return "\n".join(lines) + "\n"
    counts = d["counts"]
    lines.append("summary: " + ", ".join(f"{k}={v}" for k, v in counts.items()))
    lines.append("")
    width = max(len(c.kind) for c in result.changes)
    for c in result.changes:
        lines.append(f"  [{c.severity:<6}] {c.kind:<{width}}  {change_message(c)}")
    return "\n".join(lines) + "\n"


def text_policy(result: PolicyResult) -> str:
    counts = result.counts()
    lines = [f"license policy: {'PASS' if result.passed else 'FAIL'} "
             f"({counts['pass']} pass, {counts['warn']} warn, {counts['fail']} fail)"]  # fmt: skip
    for v in result.verdicts:
        if v.status == "pass" and not v.waiver:
            continue
        label = f"{v.name}@{v.version}" if v.version else v.name
        extra = f" [waiver: {v.waiver}]" if v.waiver else ""
        lines.append(f"  {v.status.upper():<4}  {label:<40} {v.license or '-':<36} {v.reason}{extra}")
    return "\n".join(lines) + "\n"


def text_quality(q: QualityReport, title: str = "NTIA minimum elements") -> str:
    lines = [f"{title}: score {q.score:.1f}/100 ({q.components} components)"]
    for e in q.elements:
        mark = "ok " if e.ratio == 1 else "-- "
        lines.append(f"  {mark} {e.label:<26} {e.have}/{e.total}  ({100 * e.ratio:.0f}%)")
        if e.missing and e.total > 1:
            shown = ", ".join(e.missing[:5]) + (f" and {len(e.missing) - 5} more" if len(e.missing) > 5 else "")
            lines.append(f"        missing: {shown}")
    for n in q.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines) + "\n"


# ---------- JSON ----------


def json_dump(obj: dict) -> str:
    return json.dumps(obj, indent=2, ensure_ascii=False) + "\n"


# ---------- SARIF ----------


def _artifact_uri(source: str | None) -> str:
    if not source:
        return "sbom.json"
    # Judge absoluteness by both path flavors so a Windows path never leaks on Linux.
    win, posix = PureWindowsPath(source), PurePosixPath(source)
    if win.anchor or posix.is_absolute():
        return win.name
    return win.as_posix()


def _result(rule_id: str, message: str, uri: str, logical: str | None, fp_parts: list[str], level: str | None = None):
    rule = RULES[_RULE_INDEX[rule_id]]
    res = {
        "ruleId": rule_id,
        "ruleIndex": _RULE_INDEX[rule_id],
        "level": level or rule[2],
        "message": {"text": message},
        "locations": [{"physicalLocation": {"artifactLocation": {"uri": uri}, "region": {"startLine": 1}}}],
        "partialFingerprints": {
            "sbomDiff/v1": hashlib.sha256("|".join([rule_id, *fp_parts]).encode()).hexdigest()[:32]
        },
    }
    if logical:
        res["locations"][0]["logicalLocations"] = [{"name": logical, "kind": "module"}]
    return res


def sarif(
    diff_result: DiffResult | None = None,
    policy_result: PolicyResult | None = None,
    quality: QualityReport | None = None,
    sbom_source: str | None = None,
) -> dict:
    uri = _artifact_uri(sbom_source or (diff_result.new.source if diff_result else None))
    results = []
    if diff_result:
        for c in diff_result.changes:
            results.append(_result(_rule_for(c), change_message(c), uri, c.purl or c.key,
                                   [c.key, c.kind, str(c.old_version), str(c.new_version)]))  # fmt: skip
    if policy_result:
        for v in policy_result.verdicts:
            if v.status == "pass":
                continue
            rule = "LIC001" if v.status == "fail" else "LIC002"
            label = f"{v.name}@{v.version}" if v.version else v.name
            results.append(_result(rule, f"{label}: {v.license or 'no license'} ({v.reason})", uri, v.purl or v.name,
                                   [v.purl or v.name, str(v.version), str(v.license)],
                                   level="error" if v.status == "fail" else "warning"))  # fmt: skip
    if quality:
        for e in quality.elements:
            if e.ratio < 1:
                msg = f"NTIA '{e.label}' present for {e.have}/{e.total} ({100 * e.ratio:.0f}%)"
                results.append(_result("NTIA001", msg, uri, None, [e.id]))
    rules = [
        {
            "id": rid,
            "name": name,
            "shortDescription": {"text": name.replace("-", " ")},
            "fullDescription": {"text": desc},
            "defaultConfiguration": {"level": level},
            "helpUri": f"{INFO_URI}#rules",
        }
        for rid, name, level, desc in RULES
    ]
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {"name": "sbom-diff", "version": __version__, "informationUri": INFO_URI, "rules": rules}
                },  # fmt: skip
                "results": results,
            }
        ],
    }


# ---------- Markdown (PR comment) ----------

MD_ROW_LIMIT = 40


def _md_escape(s: object) -> str:
    return str(s if s is not None else "").replace("|", "\\|").replace("\n", " ")


def _md_table(headers: list[str], rows: list[list[object]]) -> list[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    for r in rows[:MD_ROW_LIMIT]:
        out.append("| " + " | ".join(_md_escape(x) for x in r) + " |")
    if len(rows) > MD_ROW_LIMIT:
        out.append(f"\n_{len(rows) - MD_ROW_LIMIT} more rows not shown; see the JSON or HTML report._")
    return out


def markdown(
    diff_result: DiffResult,
    policy_result: PolicyResult | None = None,
    quality_old: QualityReport | None = None,
    quality_new: QualityReport | None = None,
) -> str:
    d = diff_result.to_dict()
    counts = d["counts"]
    old_label = d["old"]["root"] or d["old"]["name"] or "old"
    new_label = d["new"]["root"] or d["new"]["name"] or "new"
    lines = [f"### SBOM diff: `{old_label}` -> `{new_label}`", ""]
    red = [c for c in diff_result.changes if c.kind in ("hash_changed", "downgraded")]
    if red:
        lines.append(
            f"> [!WARNING]\n> {len(red)} red flag(s): same-version hash changes or downgrades. Review before merging."
        )
        lines.append("")
    up = counts.get("upgraded", 0)
    lines += _md_table(
        ["Added", "Removed", "Upgraded (major / minor / patch)", "License changes", "Hash changes", "New transitive"],
        [[counts.get("added", 0), counts.get("removed", 0),
          f"{up} ({counts.get('upgraded:major', 0)} / {counts.get('upgraded:minor', 0)} / "
          f"{counts.get('upgraded:patch', 0)})",
          counts.get("license_changed", 0), counts.get("hash_changed", 0), counts.get("added:transitive", 0)]],
    )  # fmt: skip
    lines.append("")

    def section(title: str, kinds: tuple[str, ...], headers: list[str], row, open_: bool = False):
        items = [c for c in diff_result.changes if c.kind in kinds]
        if not items:
            return
        lines.append(f"<details{' open' if open_ else ''}><summary><b>{title}</b> ({len(items)})</summary>\n")
        lines.extend(_md_table(headers, [row(c) for c in items]))
        lines.append("\n</details>\n")

    section(
        "Red flags",
        ("hash_changed", "downgraded"),
        ["Component", "Version", "What"],
        lambda c: [c.name, f"{c.old_version} -> {c.new_version}", c.detail or c.kind],
        open_=True,
    )
    section(
        "License changes",
        ("license_changed",),
        ["Component", "Old", "New"],
        lambda c: [c.name, f"`{c.old_license or 'none'}`", f"`{c.new_license or 'none'}`"],
        open_=True,
    )
    section(
        "Upgrades",
        ("upgraded", "version_changed"),
        ["Component", "From", "To", "Level"],
        lambda c: [c.name, c.old_version, c.new_version, c.level or "?"],
    )
    section(
        "Added",
        ("added",),
        ["Component", "Version", "Introduced by"],
        lambda c: [c.name, c.new_version, " > ".join(c.path) if c.transitive else "direct"],
    )
    section("Removed", ("removed",), ["Component", "Version"], lambda c: [c.name, c.old_version])
    section("Depth changes", ("depth_changed",), ["Component", "Old depth", "New depth"],
            lambda c: [c.name, c.old_depth, c.new_depth])  # fmt: skip

    if policy_result is not None:
        counts_p = policy_result.counts()
        status = "passed" if policy_result.passed else "**failed**"
        lines.append(f"**License policy {status}**: {counts_p['pass']} pass, {counts_p['warn']} warn, "
                     f"{counts_p['fail']} fail")  # fmt: skip
        bad = [v for v in policy_result.verdicts if v.status != "pass"]
        if bad:
            lines.append("")
            lines += _md_table(["Status", "Component", "License", "Reason"],
                               [[v.status, f"{v.name} {v.version or ''}".strip(), f"`{v.license or 'none'}`", v.reason]
                                for v in bad])  # fmt: skip
        lines.append("")
    if quality_new is not None:
        prev = f" (was {quality_old.score:.0f})" if quality_old is not None else ""
        lines.append(f"**NTIA minimum elements**: {quality_new.score:.0f}/100{prev}")
        lines.append("")
    lines.append(f"<sub>sbom-diff {__version__}. License data is a bundled SPDX subset; not legal advice.</sub>")
    return "\n".join(lines) + "\n"
