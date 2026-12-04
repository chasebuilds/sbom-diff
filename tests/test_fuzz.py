"""Mutation fuzzing: the parsers must return an Sbom or raise SbomParseError, nothing else.

Seeded so failures reproduce. Three mutation families:
- byte level (flip, delete, duplicate, insert junk) on every example file,
- structure level (swap JSON values for wrong types, drop keys, deep nesting),
- expression and purl strings (random token soup).
"""

import json
import random

import pytest
from conftest import FORMATS, NEW_DIR

from sbom_diff.diff import diff
from sbom_diff.model import SbomParseError
from sbom_diff.ntia import score
from sbom_diff.parsers import parse_bytes
from sbom_diff.purl import PurlError, parse_purl
from sbom_diff.spdx_expr import ExpressionError, parse

JUNK = [b"{", b"}", b"[", b"]", b"<", b">", b'"', b":", b",", b"\x00", b"\xff", b"null", b"<!--", b"&amp;",
        b"PackageName: x\n", b"Relationship: a DEPENDS_ON\n", b"\n", b"@", b"%", b"pkg:"]  # fmt: skip


def mutate_bytes(rng: random.Random, data: bytes) -> bytes:
    buf = bytearray(data)
    for _ in range(rng.randint(1, 8)):
        if not buf:
            buf.extend(rng.choice(JUNK))
            continue
        i = rng.randrange(len(buf))
        op = rng.randrange(4)
        if op == 0:
            buf[i] = rng.randrange(256)
        elif op == 1:
            del buf[i : i + rng.randint(1, 64)]
        elif op == 2:
            j = rng.randrange(len(buf))
            buf[i:i] = buf[j : j + rng.randint(1, 128)]
        else:
            buf[i:i] = rng.choice(JUNK)
    return bytes(buf)


def exercise(data: bytes) -> None:
    try:
        sbom = parse_bytes(data)
    except SbomParseError:
        return
    # Whatever parsed must also survive the downstream steps.
    score(sbom)
    diff(sbom, sbom)
    sbom.depths()


@pytest.mark.parametrize("fmt", FORMATS)
def test_byte_mutations_never_crash(fmt):
    rng = random.Random(f"bytes-{fmt}")
    original = (NEW_DIR / fmt).read_bytes()
    for _ in range(150):
        exercise(mutate_bytes(rng, original))


WRONG = [None, 0, -1, 1.5, True, "", "x", [], {}, [None], {"a": None}, "pkg:", "NOASSERTION", ["garbage", 1]]


def scramble(rng: random.Random, node, depth=0):
    if isinstance(node, dict):
        out = {}
        for k, v in node.items():
            r = rng.random()
            if r < 0.05:
                continue
            out[k] = rng.choice(WRONG) if r < 0.15 else scramble(rng, v, depth + 1)
        return out
    if isinstance(node, list):
        items = [scramble(rng, v, depth + 1) for v in node if rng.random() > 0.05]
        if rng.random() < 0.1:
            items.append(rng.choice(WRONG))
        return items
    return rng.choice(WRONG) if rng.random() < 0.1 else node


@pytest.mark.parametrize("fmt", ["bom.cdx.json", "bom.spdx.json"])
def test_structure_mutations_never_crash(fmt):
    rng = random.Random(f"struct-{fmt}")
    doc = json.loads((NEW_DIR / fmt).read_text(encoding="utf-8"))
    for _ in range(150):
        exercise(json.dumps(scramble(rng, doc)).encode())


def test_pathological_shapes():
    deep_components = {"bomFormat": "CycloneDX", "specVersion": "1.6", "components": []}
    cur = deep_components["components"]
    for i in range(200):
        child = {"bom-ref": f"c{i}", "name": f"c{i}", "components": []}
        cur.append(child)
        cur = child["components"]
    exercise(json.dumps(deep_components).encode())
    exercise(b"[" * 100000 + b"]" * 100000)
    exercise(b"<bom>" * 5000)
    cyclic = {"bomFormat": "CycloneDX", "specVersion": "1.6",
              "components": [{"bom-ref": "a", "name": "a"}, {"bom-ref": "b", "name": "b"}],
              "dependencies": [{"ref": "a", "dependsOn": ["b"]}, {"ref": "b", "dependsOn": ["a"]}]}  # fmt: skip
    exercise(json.dumps(cyclic).encode())


TOKENS = ["MIT", "Apache-2.0", "GPL-2.0", "+", "(", ")", " AND ", " OR ", " WITH ", "Classpath-exception-2.0",
          "LicenseRef-x", "DocumentRef-a:", ":", " ", "and", "or", "with", "-", ".", "é", "/",
          "LicenseRef-"]  # fmt: skip


def test_expression_parser_fuzz():
    rng = random.Random("expr")
    for _ in range(3000):
        text = "".join(rng.choice(TOKENS) for _ in range(rng.randint(0, 12)))
        try:
            parse(text)
        except ExpressionError:
            pass


PURL_TOKENS = ["pkg:", "npm", "pypi", "maven", "/", "@", "?", "#", "&", "=", "%40", "%", "a", "B_c", "1.0", "..",
               ".", "%zz", " ", "pkg:pkg:"]  # fmt: skip


def test_purl_parser_fuzz():
    rng = random.Random("purl")
    for _ in range(3000):
        text = "".join(rng.choice(PURL_TOKENS) for _ in range(rng.randint(0, 12)))
        try:
            p = parse_purl(text)
        except PurlError:
            continue
        # Anything accepted must canonicalize to a fixed point.
        assert parse_purl(p.to_string()).to_string() == p.to_string()
