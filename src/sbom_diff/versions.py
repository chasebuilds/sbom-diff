"""Version parsing and upgrade classification across ecosystems.

Three schemes, picked by the purl type:

- PEP 440 for pypi (epochs, pre/post/dev releases, local versions, normalized spellings)
- SemVer 2.0 for npm, cargo, golang, nuget, composer, hex, gem, swift (leading 'v' and
  missing minor/patch accepted)
- a generic tokenizer for everything else (maven and friends), which knows the usual
  qualifier words (alpha < beta < milestone < rc < snapshot < release < sp)
"""

from __future__ import annotations

import re
from dataclasses import dataclass

_PEP440 = re.compile(
    r"""
    ^\s*v?
    (?:(?P<epoch>[0-9]+)!)?
    (?P<release>[0-9]+(?:\.[0-9]+)*)
    (?P<pre>[-_.]?(?P<pre_l>alpha|a|beta|b|preview|pre|c|rc)[-_.]?(?P<pre_n>[0-9]+)?)?
    (?P<post>(?:-(?P<post_n1>[0-9]+))|(?:[-_.]?(?P<post_l>post|rev|r)[-_.]?(?P<post_n2>[0-9]+)?))?
    (?P<dev>[-_.]?(?P<dev_l>dev)[-_.]?(?P<dev_n>[0-9]+)?)?
    (?:\+(?P<local>[a-z0-9]+(?:[-_.][a-z0-9]+)*))?
    \s*$
    """,
    re.VERBOSE | re.IGNORECASE,
)

_SEMVER = re.compile(
    r"^\s*[vV]?(?P<major>0|[1-9]\d*)(?:\.(?P<minor>0|[1-9]\d*))?(?:\.(?P<patch>0|[1-9]\d*))?"
    r"(?:-(?P<pre>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+(?P<build>[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?\s*$"
)

_PRE_RANK = {"a": 0, "alpha": 0, "b": 1, "beta": 1, "c": 2, "rc": 2, "pre": 2, "preview": 2}

_GENERIC_QUAL = {
    "alpha": 0, "a": 0,
    "beta": 1, "b": 1,
    "milestone": 2, "m": 2,
    "rc": 3, "cr": 3,
    "snapshot": 4,
    "": 5, "ga": 5, "final": 5, "release": 5,
    "sp": 6,
}  # fmt: skip

SEMVER_TYPES = {"npm", "cargo", "golang", "nuget", "composer", "hex", "gem", "swift", "pub", "cocoapods"}


@dataclass(frozen=True)
class Version:
    scheme: str
    text: str
    release: tuple[int, ...]
    key: tuple

    def __lt__(self, other: Version) -> bool:
        return self.key < other.key


def parse_pep440(text: str) -> Version | None:
    m = _PEP440.match(text or "")
    if not m:
        return None
    epoch = int(m["epoch"] or 0)
    release = tuple(int(p) for p in m["release"].split("."))
    trimmed = list(release)
    while len(trimmed) > 1 and trimmed[-1] == 0:
        trimmed.pop()

    has_pre, has_post, has_dev = m["pre"] is not None, m["post"] is not None, m["dev"] is not None
    if has_pre:
        pre = (1, _PRE_RANK[m["pre_l"].lower()], int(m["pre_n"] or 0))
    elif has_dev and not has_post:
        pre = (0,)  # 1.0.dev1 sorts before 1.0a1
    else:
        pre = (2,)
    post = (1, int(m["post_n1"] or m["post_n2"] or 0)) if has_post else (0,)
    dev = (0, int(m["dev_n"] or 0)) if has_dev else (1,)
    if m["local"]:
        parts = re.split(r"[-_.]", m["local"].lower())
        local = (1, tuple((1, int(p), "") if p.isdigit() else (0, 0, p) for p in parts))
    else:
        local = (0,)
    key = (epoch, tuple(trimmed), pre, post, dev, local)
    return Version("pep440", text, release, key)


def _semver_ident(part: str) -> tuple:
    return (0, int(part), "") if part.isdigit() else (1, 0, part)


def parse_semver(text: str) -> Version | None:
    m = _SEMVER.match(text or "")
    if not m:
        return None
    release = (int(m["major"]), int(m["minor"] or 0), int(m["patch"] or 0))
    pre = (0, tuple(_semver_ident(p) for p in m["pre"].split("."))) if m["pre"] else (1,)
    return Version("semver", text, release, (release, pre))


def parse_generic(text: str) -> Version | None:
    if not text or not text.strip():
        return None
    tokens = re.findall(r"\d+|[A-Za-z]+", text.lower())
    if not tokens:
        return None
    # Maven-style: a qualifier starts a new group; trailing zeros are trimmed per group,
    # so 1.0-SNAPSHOT < 1.0 = 1.0.0 = 1.0-GA < 1.0-sp1 < 1.0.1.
    groups: list[list[tuple]] = [[]]
    for tok in tokens:
        if tok.isdigit():
            groups[-1].append((2, int(tok), ""))
        else:
            rank = _GENERIC_QUAL.get(tok, -1)
            if rank == 5:
                continue  # release words equal "no qualifier"
            groups.append([(1, rank - 5, tok)])
    key: list[tuple] = []
    for g in groups:
        while g and g[-1] == (2, 0, "") and len(g) > (0 if g[0][0] == 2 else 1):
            g.pop()
        key.extend(g)
    key.append((1, 0, ""))  # end marker: pre-release words < end < 'sp' < more numbers
    release = []
    for tok in tokens:
        if not tok.isdigit():
            break
        release.append(int(tok))
    return Version("generic", text, tuple(release), tuple(key))


def scheme_for(ecosystem: str | None) -> str:
    if ecosystem == "pypi":
        return "pep440"
    if ecosystem in SEMVER_TYPES:
        return "semver"
    if ecosystem is None:
        return "auto"
    return "generic"


def parse_version(text: str | None, ecosystem: str | None = None) -> Version | None:
    if text is None:
        return None
    scheme = scheme_for(ecosystem)
    order = {
        "pep440": (parse_pep440, parse_generic),
        "semver": (parse_semver, parse_generic),
        "generic": (parse_generic,),
        "auto": (parse_semver, parse_pep440, parse_generic),
    }[scheme]
    for fn in order:
        v = fn(text)
        if v is not None:
            return v
    return None


def compare(a: str, b: str, ecosystem: str | None = None) -> int:
    """-1, 0 or 1. Falls back to string comparison when the schemes disagree."""
    va, vb = parse_version(a, ecosystem), parse_version(b, ecosystem)
    if va is None or vb is None or va.scheme != vb.scheme:
        return (a > b) - (a < b)
    return (va.key > vb.key) - (va.key < vb.key)


def classify(old: str | None, new: str | None, ecosystem: str | None = None) -> str:
    """'major', 'minor', 'patch', 'downgrade', 'same' or 'unknown'."""
    if old is None or new is None:
        return "unknown"
    va, vb = parse_version(old, ecosystem), parse_version(new, ecosystem)
    if va is None or vb is None or va.scheme != vb.scheme:
        return "unknown" if old != new else "same"
    if va.key == vb.key:
        return "same"
    if vb.key < va.key:
        return "downgrade"
    ra, rb = list(va.release), list(vb.release)
    width = max(3, len(ra), len(rb))
    ra += [0] * (width - len(ra))
    rb += [0] * (width - len(rb))
    if va.scheme == "pep440" and va.key[0] != vb.key[0]:
        return "major"  # epoch bump
    for i, (x, y) in enumerate(zip(ra, rb)):
        if x != y:
            return ("major", "minor")[i] if i < 2 else "patch"
    return "patch"  # same release, different pre/post/dev/qualifier
