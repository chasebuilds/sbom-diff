"""Synthetic diff evaluation: precision and recall against known changes.

    python eval/run_eval.py            # writes eval/results.md
    python eval/run_eval.py --pairs 50 --seed 7 --no-write

Each pair is an "old" SBOM with a random dependency graph and a "new" SBOM made by
applying known mutations. Ground truth is recorded while mutating, using canonical
package keys built directly by this script (not by the purl module under test).

Noise that must NOT show up as a change is mixed in on purpose: purl spelling
(case, '_' vs '-', raw '@' scopes, qualifier order), version spelling ('1.2' vs
'1.2.0' for PyPI), hash letter case, renamed bom-refs and SPDX ids, shuffled
component order, and a different SBOM format for old and new.

A second "stress" run adds noise the purl spec does not cover: about 12% of the new
components lose their purl entirely, and some PyPI names are spelled with '.'
instead of '-' (equal under PEP 503, different under the purl spec). The tool's
fallback name matching has to recover these.

Changes are matched to ground truth by (kind, package name); package names are
unique within a pair. Depth changes are reported by the tool but not scored: the
only way to get their ground truth is the same breadth-first search the tool uses.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import random
import re
import sys
import time
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

import sbom_diff.diff as diff_module  # noqa: E402
from sbom_diff.diff import diff  # noqa: E402
from sbom_diff.model import Component, Sbom  # noqa: E402
from sbom_diff.parsers import parse_text  # noqa: E402
from sbom_diff.writers import to_cyclonedx, to_cyclonedx_xml, to_spdx, to_spdx_tag_value  # noqa: E402

FORMATS = ["cyclonedx-json", "cyclonedx-xml", "spdx-json", "spdx-tag-value"]
ECOS = ["pypi", "npm", "maven", "golang", "cargo"]
LICENSES = ["MIT", "Apache-2.0", "BSD-3-Clause", "ISC", "MPL-2.0", "LGPL-2.1-or-later", "MIT OR Apache-2.0",
            "GPL-3.0-only", "BUSL-1.1", "Zlib"]  # fmt: skip
LICENSE_NOISE = {"MIT": "mit", "Apache-2.0": "apache-2.0", "MIT OR Apache-2.0": "(MIT) OR (Apache-2.0)",
                 "BSD-3-Clause": "bsd-3-clause"}  # fmt: skip


@dataclass
class Pkg:
    eco: str
    ns: str | None
    name: str
    version: tuple[int, int, int]
    license: str
    sha: str
    deps: list[int] = field(default_factory=list)

    def canonical_key(self) -> str:
        ns = self.ns
        if self.eco == "npm" and ns:
            ns = ns.replace("@", "%40")
        return f"pkg:{self.eco}/{ns + '/' if ns else ''}{self.name}"

    def version_str(self, noisy: bool) -> str:
        M, m, p = self.version
        if self.eco == "golang":
            return f"v{M}.{m}.{p}"
        if self.eco == "pypi" and noisy and p == 0:
            return f"{M}.{m}"  # PEP 440 says 1.2 == 1.2.0
        return f"{M}.{m}.{p}"

    def purl(self, rng: random.Random, noisy: bool) -> str:
        ns, name = self.ns, self.name
        quals = ""
        if self.eco == "pypi" and noisy:
            name = rng.choice([name.upper(), name.replace("-", "_"), name.title().replace("-", "_")])
        if self.eco == "npm" and ns:
            ns = ns if noisy and rng.random() < 0.5 else ns.replace("@", "%40")
        if self.eco == "maven":
            pairs = ["type=jar", "classifier=all"]
            if noisy:
                rng.shuffle(pairs)
            quals = "?" + "&".join(pairs)
        eco = self.eco.upper() if noisy and rng.random() < 0.3 else self.eco
        return f"pkg:{eco}/{ns + '/' if ns else ''}{name}@{self.version_str(noisy)}{quals}"


def make_pkg(rng: random.Random, i: int) -> Pkg:
    eco = rng.choice(ECOS)
    ns = None
    name = f"lib-{rng.choice(['core', 'net', 'io', 'fmt', 'db', 'ui', 'auth', 'log'])}-{i}"
    if eco == "npm" and rng.random() < 0.4:
        ns = f"@scope{i % 7}"
    elif eco == "maven":
        ns = f"org.example{i % 5}"
    elif eco == "golang":
        ns = f"github.com/example{i % 9}"
    version = (rng.randint(0, 9), rng.randint(0, 20), rng.randint(0, 30))
    sha = hashlib.sha256(f"{eco}{name}{version}{i}".encode()).hexdigest()
    return Pkg(eco, ns, name, version, rng.choice(LICENSES), sha)


def random_graph(rng: random.Random, n: int) -> list[Pkg]:
    pkgs = [make_pkg(rng, i) for i in range(n)]
    for i in range(1, n):
        for _ in range(rng.randint(1, 2)):
            parent = rng.randrange(0, i)
            if i not in pkgs[parent].deps:
                pkgs[parent].deps.append(i)
    return pkgs


def loose(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name.lower())


def to_sbom(pkgs: dict[int, Pkg], root_deps: list[int], rng: random.Random, noisy: bool, tag: str,
            stress: bool = False) -> Sbom:  # fmt: skip
    s = Sbom("model", "1.6", name="synthetic-app", timestamp="2026-01-01T00:00:00Z", authors=["Example Org"])
    root_ref = f"root-{tag}"
    app = Component(root_ref, "synthetic-app", "1.0", purl="pkg:generic/synthetic-app@1.0", type="application")
    s.add_component(app)
    s.root = root_ref
    order = list(pkgs)
    rng.shuffle(order)
    refs = {}
    for idx in order:
        p = pkgs[idx]
        ref = f"{tag}-{idx}-{rng.randrange(10**6)}"  # refs differ between releases on purpose
        refs[idx] = ref
        lic = LICENSE_NOISE.get(p.license, p.license) if noisy and rng.random() < 0.5 else p.license
        sha = p.sha.upper() if noisy and rng.random() < 0.5 else p.sha
        name, purl = p.name, p.purl(rng, noisy)
        if stress and p.eco == "pypi" and rng.random() < 0.3:
            name, purl = name.replace("-", "."), purl.replace(p.name, p.name.replace("-", "."))
        if stress and rng.random() < 0.12:
            purl = None
        s.add_component(Component(ref, name, p.version_str(noisy), purl=purl, license=lic, hashes={"SHA-256": sha}))
    for idx in root_deps:
        s.add_edge(root_ref, refs[idx])
    for idx, p in pkgs.items():
        for d in p.deps:
            if d in refs:
                s.add_edge(refs[idx], refs[d])
    return s


def serialize(s: Sbom, fmt: str) -> str:
    if fmt == "cyclonedx-json":
        return json.dumps(to_cyclonedx(s))
    if fmt == "cyclonedx-xml":
        return to_cyclonedx_xml(s)
    if fmt == "spdx-json":
        return json.dumps(to_spdx(s))
    return to_spdx_tag_value(s)


def bump(rng: random.Random, v: tuple[int, int, int], level: str) -> tuple[int, int, int]:
    M, m, p = v
    if level == "major":
        return (M + 1, rng.randint(0, 3), rng.randint(0, 3))
    if level == "minor":
        return (M, m + 1, rng.randint(0, 3))
    return (M, m, p + rng.randint(1, 3))


def make_pair(rng: random.Random, idx: int):
    n = rng.randint(10, 60)
    base = random_graph(rng, n)
    old = {i: Pkg(**{**p.__dict__, "deps": list(p.deps)}) for i, p in enumerate(base)}
    new = {i: Pkg(**{**p.__dict__, "deps": list(p.deps)}) for i, p in enumerate(base)}
    root_deps = [0] + [i for i in range(1, n) if rng.random() < 0.15]
    new_root_deps = list(root_deps)
    truth: set[tuple] = set()
    levels: dict[str, str] = {}
    transitive_truth: dict[str, bool] = {}
    touched: set[int] = set()

    def pick():
        cands = [i for i in new if i not in touched and i != 0]
        if not cands:
            return None
        i = rng.choice(cands)
        touched.add(i)
        return i

    for _ in range(rng.randint(0, 4)):  # upgrades
        if (i := pick()) is None:
            break
        level = rng.choice(["major", "minor", "patch"])
        new[i].version = bump(rng, new[i].version, level)
        new[i].sha = hashlib.sha256(new[i].sha.encode()).hexdigest()
        truth.add(("upgraded", new[i].name))
        levels[new[i].name] = level
    for _ in range(rng.randint(0, 1)):  # downgrades
        if (i := pick()) is None:
            break
        M, m, p = new[i].version
        if (M, m, p) == (0, 0, 0):
            continue
        new[i].version = (M - 1, m, p) if M else (M, m - 1, p) if m else (M, m, p - 1)
        new[i].sha = hashlib.sha256(b"down" + new[i].sha.encode()).hexdigest()
        truth.add(("downgraded", new[i].name))
    for _ in range(rng.randint(0, 2)):  # license changes, same version
        if (i := pick()) is None:
            break
        new[i].license = rng.choice([x for x in LICENSES if x != new[i].license])
        truth.add(("license_changed", new[i].name))
    for _ in range(rng.randint(0, 1)):  # same version, different bytes
        if (i := pick()) is None:
            break
        new[i].sha = hashlib.sha256(b"rebuilt" + new[i].sha.encode()).hexdigest()
        truth.add(("hash_changed", new[i].name))
    for _ in range(rng.randint(0, 2)):  # removals: only leaves, so nothing else becomes unreachable
        leaves = [i for i in new if not new[i].deps and i not in touched and i != 0]
        if not leaves:
            break
        i = rng.choice(leaves)
        touched.add(i)
        truth.add(("removed", new[i].name))
        del new[i]
        for p in new.values():
            if i in p.deps:
                p.deps.remove(i)
        if i in new_root_deps:
            new_root_deps.remove(i)
    next_id = 10_000 + idx * 100
    for _ in range(rng.randint(0, 3)):  # additions, direct or under an existing package
        p = make_pkg(rng, next_id)
        next_id += 1
        new[next_id] = p
        if rng.random() < 0.4:
            new_root_deps.append(next_id)
            transitive_truth[p.name] = False
        else:
            parent = rng.choice([i for i in new if i != next_id])
            new[parent].deps.append(next_id)
            transitive_truth[p.name] = None  # depends on where parent sits; resolved below
        truth.add(("added", p.name))
    # Resolve "transitive" from the truth graph: added directly under root or not.
    for i, p in new.items():
        if transitive_truth.get(p.name, False) is None:
            transitive_truth[p.name] = i not in new_root_deps
    return old, new, root_deps, new_root_deps, truth, levels, transitive_truth


def run(pairs: int, seed: int, stress: bool = False):
    rng = random.Random(seed)
    tp, fp, fn = Counter(), Counter(), Counter()
    level_ok = level_total = trans_ok = trans_total = 0
    fp_examples: list[str] = []
    fn_examples: list[str] = []
    fmt_pairs = Counter()
    n_components = 0
    t0 = time.perf_counter()
    for idx in range(pairs):
        old, new, rd_old, rd_new, truth, levels, trans = make_pair(rng, idx)
        f_old, f_new = rng.choice(FORMATS), rng.choice(FORMATS)
        fmt_pairs[(f_old, f_new)] += 1
        s_old = parse_text(serialize(to_sbom(old, rd_old, rng, noisy=rng.random() < 0.5, tag="a"), f_old))
        s_new = parse_text(serialize(to_sbom(new, rd_new, rng, noisy=True, tag="b", stress=stress), f_new))
        n_components += len(s_old.components) + len(s_new.components)
        result = diff(s_old, s_new)
        pred = {(c.kind, loose(c.name)) for c in result.changes if c.kind != "depth_changed"}
        for kind, _name in pred & truth:
            tp[kind] += 1
        for kind, key in pred - truth:
            fp[kind] += 1
            if len(fp_examples) < 5:
                fp_examples.append(f"pair {idx}: {kind} {key}")
        for kind, key in truth - pred:
            fn[kind] += 1
            if len(fn_examples) < 5:
                fn_examples.append(f"pair {idx}: {kind} {key}")
        for c in result.changes:
            name = loose(c.name)
            if c.kind == "upgraded" and name in levels:
                level_total += 1
                level_ok += c.level == levels[name]
            if c.kind == "added" and name in trans:
                trans_total += 1
                trans_ok += c.transitive == trans[name]
    elapsed = time.perf_counter() - t0
    return {
        "pairs": pairs, "seed": seed, "components": n_components, "seconds": round(elapsed, 2),
        "tp": tp, "fp": fp, "fn": fn, "level": (level_ok, level_total), "transitive": (trans_ok, trans_total),
        "fp_examples": fp_examples, "fn_examples": fn_examples, "formats": fmt_pairs,
    }  # fmt: skip


def cross_check() -> list[str]:
    lines = []
    try:
        import cyclonedx  # noqa: F401
    except ImportError:
        lines.append("- `cyclonedx-python-lib`: not installed, cross-check **not run**.")
    else:  # pragma: no cover - depends on the environment
        lines.append("- `cyclonedx-python-lib`: installed, but no cross-check is wired up yet; **not run**.")
    try:
        import spdx_tools  # noqa: F401
    except ImportError:
        lines.append("- `spdx-tools`: not installed, cross-check **not run**.")
    else:  # pragma: no cover
        lines.append("- `spdx-tools`: installed, but no cross-check is wired up yet; **not run**.")
    return lines


def pct(a: int, b: int) -> str:
    return f"{100 * a / b:.1f}%" if b else "n/a"


def table(res) -> list[str]:
    kinds = ["added", "removed", "upgraded", "downgraded", "license_changed", "hash_changed"]
    rows = [
        "| Change kind | True pos. | False pos. | False neg. | Precision | Recall |",
        "|---|---:|---:|---:|---:|---:|",
    ]
    for k in kinds:
        t, f, n = res["tp"][k], res["fp"][k], res["fn"][k]
        rows.append(f"| {k} | {t} | {f} | {n} | {pct(t, t + f)} | {pct(t, t + n)} |")
    T, F, N = sum(res["tp"].values()), sum(res["fp"].values()), sum(res["fn"].values())
    rows.append(f"| **all** | **{T}** | **{F}** | **{N}** | **{pct(T, T + F)}** | **{pct(T, T + N)}** |")
    return rows


def render(res, stress) -> str:
    lo, lt = res["level"]
    to, tt = res["transitive"]
    so, st = stress["level"]
    out = [
        "# Evaluation results",
        "",
        "**The data is synthetic.** Every SBOM pair below is generated by `eval/run_eval.py` with a fixed seed.",
        "The numbers say the diff logic finds the changes this generator plants, through format conversion and",
        "the spelling noise listed below. They do not say how it does on real SBOMs from real generators.",
        "",
        f"- Pairs: {res['pairs']} (seed {res['seed']}), {res['components']} components parsed in total, "
        f"{res['seconds']} s end to end (generate, serialize, parse, diff).",
        "- Each side is written in a randomly chosen format (CycloneDX JSON/XML, SPDX JSON/tag-value), "
        "so most pairs cross formats.",
        "- Noise that must not count as a change: purl case and `_`/`-` spelling, raw `@` npm scopes, "
        "maven qualifier order, `1.2` vs `1.2.0` on PyPI, license id case and redundant parentheses, "
        "hash letter case, renamed refs, shuffled component order.",
        "",
        "## Change detection",
        "",
        *table(res),
        "",
        "## Classification",
        "",
        "| Check | Correct | Total | Accuracy |",
        "|---|---:|---:|---:|",
        f"| Upgrade level (major / minor / patch) | {lo} | {lt} | {pct(lo, lt)} |",
        f"| Added component marked direct vs transitive | {to} | {tt} | {pct(to, tt)} |",
        "",
        "Depth changes are reported by the tool but not scored here (see the script docstring).",
        "",
        "## Stress run: noise outside the purl spec",
        "",
        f"Same generator, {stress['pairs']} pairs (seed {stress['seed']}), but about 12% of new-side components "
        "lose their purl and some PyPI names use `.` where the old side used `-`. Matching then depends on the "
        "fallback that pairs leftover removed/added components by normalized name.",
        "",
        *table(stress),
        "",
        f"Upgrade level accuracy in the stress run: {so}/{st} ({pct(so, st)}).",
        "",
        "Ablation, same stress pairs with the name fallback switched off (shows the stress is real):",
        "",
        *table(stress["ablation"])[:2],
        *table(stress["ablation"])[-1:],
        "",
        "## Cross-check against reference libraries",
        "",
        *cross_check(),
        "",
    ]
    misses = [(label, r) for label, r in (("main", res), ("stress", stress)) if r["fp_examples"] or r["fn_examples"]]
    if misses:
        out += ["## Example misses", ""]
        for label, r in misses:
            out += [f"- {label}, false positive: {e}" for e in r["fp_examples"]]
            out += [f"- {label}, false negative: {e}" for e in r["fn_examples"]]
        out.append("")
    out.append("Reproduce: `python eval/run_eval.py` (rewrites this file).")
    return "\n".join(out) + "\n"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pairs", type=int, default=200)
    ap.add_argument("--seed", type=int, default=20260504)
    ap.add_argument("--no-write", action="store_true")
    args = ap.parse_args()
    res = run(args.pairs, args.seed)
    stress = run(args.pairs, args.seed + 1, stress=True)
    # Ablation: the same stress run with the name fallback switched off.
    original = diff_module._loose_match
    diff_module._loose_match = lambda removed, added: []
    try:
        stress["ablation"] = run(args.pairs, args.seed + 1, stress=True)
    finally:
        diff_module._loose_match = original
    text = render(res, stress)
    if args.no_write:
        print(text)
    else:
        (HERE / "results.md").write_text(text, encoding="utf-8", newline="\n")
        print(text)


if __name__ == "__main__":
    main()
