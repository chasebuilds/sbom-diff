"""Command line: sbom-diff diff | check | quality | convert | show."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, html_report, report
from .diff import diff
from .model import Sbom, SbomParseError
from .ntia import score
from .parsers import parse_file
from .policy import Policy, PolicyError, check
from .writers import TARGETS, convert

EXIT_OK, EXIT_FINDINGS, EXIT_ERROR = 0, 1, 2
FAIL_ON = ("hash", "downgrade", "major", "license-change", "new-transitive", "policy", "any")


def _write(text: str, out: str | None) -> None:
    if out:
        Path(out).write_text(text, encoding="utf-8", newline="\n")
    else:
        sys.stdout.write(text)


def _load_policy(path: str | None) -> Policy | None:
    return Policy.load(path) if path else None


def cmd_diff(args: argparse.Namespace) -> int:
    old, new = parse_file(args.old), parse_file(args.new)
    result = diff(old, new)
    policy = _load_policy(args.policy)
    pres = check(policy, new) if policy else None
    q_old, q_new = score(old), score(new)
    fmt = args.format
    if fmt == "text":
        text = report.text_diff(result)
        if pres:
            text += "\n" + report.text_policy(pres)
        text += "\n" + report.text_quality(q_new, "NTIA (new)")
    elif fmt == "json":
        payload = result.to_dict()
        payload["quality"] = {"old": q_old.to_dict(), "new": q_new.to_dict()}
        if pres:
            payload["policy"] = pres.to_dict()
        text = report.json_dump(payload)
    elif fmt == "sarif":
        text = report.json_dump(report.sarif(result, pres, None, args.new))
    elif fmt == "markdown":
        text = report.markdown(result, pres, q_old, q_new)
    else:
        text = html_report.render(result, pres, q_old, q_new, title=args.title)
    _write(text, args.output)

    counts = result.counts()
    triggers = {
        "hash": counts.get("hash_changed", 0),
        "downgrade": counts.get("downgraded", 0),
        "major": counts.get("upgraded:major", 0),
        "license-change": counts.get("license_changed", 0),
        "new-transitive": counts.get("added:transitive", 0),
        "policy": int(pres is not None and not pres.passed),
        "any": len(result.changes),
    }
    hit = [name for name in args.fail_on if triggers.get(name)]
    if hit:
        print(f"sbom-diff: failing on {', '.join(hit)}", file=sys.stderr)
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_check(args: argparse.Namespace) -> int:
    sbom = parse_file(args.sbom)
    policy = Policy.load(args.policy)
    pres = check(policy, sbom)
    if args.format == "json":
        text = report.json_dump(pres.to_dict())
    elif args.format == "sarif":
        text = report.json_dump(report.sarif(None, pres, None, args.sbom))
    else:
        text = report.text_policy(pres)
    _write(text, args.output)
    if not pres.passed:
        return EXIT_FINDINGS
    if args.strict and pres.counts()["warn"]:
        return EXIT_FINDINGS
    return EXIT_OK


def cmd_quality(args: argparse.Namespace) -> int:
    sbom = parse_file(args.sbom)
    q = score(sbom)
    if args.format == "json":
        text = report.json_dump(q.to_dict())
    elif args.format == "sarif":
        text = report.json_dump(report.sarif(None, None, q, args.sbom))
    else:
        text = report.text_quality(q)
    _write(text, args.output)
    return EXIT_FINDINGS if args.min_score is not None and q.score < args.min_score else EXIT_OK


def cmd_convert(args: argparse.Namespace) -> int:
    sbom = parse_file(args.sbom)
    text, notes = convert(sbom, args.to)
    _write(text, args.output)
    for n in notes:
        print(f"note: {n}", file=sys.stderr)
    return EXIT_OK


def _print_tree(sbom: Sbom, max_depth: int) -> str:
    lines: list[str] = []
    seen: set[str] = set()

    def walk(ref: str, prefix: str, last: bool, depth: int, top: bool) -> None:
        connector = "" if top else ("`-- " if last else "|-- ")
        dup = ref in seen
        lines.append(f"{prefix}{connector}{sbom.label(ref)}{' (*)' if dup and sbom.dependencies.get(ref) else ''}")
        if dup or depth >= max_depth:
            return
        seen.add(ref)
        kids = sbom.dependencies.get(ref, [])
        child_prefix = prefix if top else prefix + ("    " if last else "|   ")
        for i, k in enumerate(kids):
            walk(k, child_prefix, i == len(kids) - 1, depth + 1, False)

    for r in sbom.roots():
        walk(r, "", True, 0, True)
    return "\n".join(lines) + "\n"


def cmd_show(args: argparse.Namespace) -> int:
    sbom = parse_file(args.sbom)
    if args.format == "json":
        _write(report.json_dump(sbom.to_dict()), args.output)
        return EXIT_OK
    head = [
        f"{sbom.name or Path(args.sbom).name}: {sbom.format} {sbom.spec_version}, {len(sbom.components)} components",
        f"timestamp: {sbom.timestamp or '-'}   authors: {', '.join(sbom.authors) or '-'}   "
        f"tools: {', '.join(sbom.tools) or '-'}",
        "",
    ]
    if args.tree:
        body = _print_tree(sbom, args.depth)
    else:
        rows = [(c.name, c.version or "-", c.license or "-", c.purl or "-") for c in sbom.components.values()]
        w = [max([len(r[i]) for r in rows] + [4]) for i in range(3)]
        body = "\n".join(f"{a:<{w[0]}}  {b:<{w[1]}}  {c:<{w[2]}}  {d}" for a, b, c, d in rows) + "\n"
    _write("\n".join(head) + body, args.output)
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="sbom-diff",
        description="Diff, license-check and quality-score CycloneDX and SPDX SBOMs. Offline, stdlib only.",
    )
    p.add_argument("--version", action="version", version=f"sbom-diff {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    d = sub.add_parser("diff", help="compare two SBOMs (old release, new release)")
    d.add_argument("old")
    d.add_argument("new")
    d.add_argument("-f", "--format", choices=["text", "json", "sarif", "markdown", "html"], default="text")
    d.add_argument("-o", "--output", help="write to this file instead of stdout")
    d.add_argument("--policy", help="license policy TOML, evaluated on the new SBOM")
    d.add_argument("--title", help="HTML report title")
    d.add_argument("--fail-on", default="", type=lambda s: [x.strip() for x in s.split(",") if x.strip()],
                   help=f"comma list that sets exit code 1: {', '.join(FAIL_ON)}")  # fmt: skip
    d.set_defaults(func=cmd_diff)

    c = sub.add_parser("check", help="evaluate a license policy against one SBOM")
    c.add_argument("sbom")
    c.add_argument("--policy", required=True)
    c.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    c.add_argument("-o", "--output")
    c.add_argument("--strict", action="store_true", help="exit 1 on warnings too")
    c.set_defaults(func=cmd_check)

    q = sub.add_parser("quality", help="score an SBOM against the NTIA minimum elements")
    q.add_argument("sbom")
    q.add_argument("-f", "--format", choices=["text", "json", "sarif"], default="text")
    q.add_argument("-o", "--output")
    q.add_argument("--min-score", type=float, help="exit 1 if the score is below this")
    q.set_defaults(func=cmd_quality)

    v = sub.add_parser("convert", help="convert between CycloneDX and SPDX (common subset)")
    v.add_argument("sbom")
    v.add_argument(
        "--to",
        choices=list(TARGETS),
        required=True,
        help="spdx (2.3 JSON), spdx-tv (tag-value), cyclonedx (1.6 JSON), cyclonedx-xml",
    )
    v.add_argument("-o", "--output")
    v.set_defaults(func=cmd_convert)

    s = sub.add_parser("show", help="list components or print the dependency tree")
    s.add_argument("sbom")
    s.add_argument("--tree", action="store_true")
    s.add_argument("--depth", type=int, default=12)
    s.add_argument("-f", "--format", choices=["text", "json"], default="text")
    s.add_argument("-o", "--output")
    s.set_defaults(func=cmd_show)
    return p


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command == "diff":
        bad = [x for x in args.fail_on if x not in FAIL_ON]
        if bad:
            parser.error(f"unknown --fail-on value(s): {', '.join(bad)}")
    try:
        return args.func(args)
    except (SbomParseError, PolicyError) as exc:
        print(f"sbom-diff: error: {exc}", file=sys.stderr)
        return EXIT_ERROR
    except BrokenPipeError:
        return EXIT_OK
