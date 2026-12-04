import json

import pytest
from conftest import FORMATS, NEW_DIR, OLD_DIR
from helpers import make

from sbom_diff.diff import diff
from sbom_diff.ntia import score
from sbom_diff.parsers import parse_file, parse_text
from sbom_diff.writers import convert


def common(sbom):
    """The common subset, keyed by purl so ref renaming does not matter."""
    by_ref = sbom.components
    comps = {
        c.purl: (c.name, c.version, c.license, tuple(sorted(c.hashes.items())), c.supplier) for c in by_ref.values()
    }
    edges = sorted(
        (by_ref[a].purl, by_ref[b].purl)
        for a, ds in sbom.dependencies.items()
        for b in ds
        if a in by_ref and b in by_ref
    )
    root = by_ref[sbom.root].purl if sbom.root in by_ref else None
    return comps, edges, root, sbom.timestamp, sbom.authors


@pytest.mark.parametrize("src", FORMATS)
@pytest.mark.parametrize("hops", [["spdx", "cyclonedx"], ["cyclonedx", "spdx"], ["spdx-tv", "cyclonedx-xml"],
                                  ["cyclonedx-xml", "spdx-tv", "spdx", "cyclonedx"]])  # fmt: skip
def test_round_trip_common_subset(src, hops):
    original = parse_file(NEW_DIR / src)
    cur = original
    for target in hops:
        text, _ = convert(cur, target)
        cur = parse_text(text)
    assert common(cur) == common(original)
    assert diff(original, cur).changes == []


def test_convert_is_deterministic():
    s = parse_file(OLD_DIR / "bom.cdx.json")
    assert convert(s, "spdx")[0] == convert(s, "spdx")[0]
    assert convert(s, "cyclonedx")[0] == convert(s, "cyclonedx")[0]


def test_convert_outputs_valid_shapes():
    s = parse_file(OLD_DIR / "bom.cdx.json")
    spdx = json.loads(convert(s, "spdx")[0])
    assert spdx["spdxVersion"] == "SPDX-2.3" and spdx["SPDXID"] == "SPDXRef-DOCUMENT"
    assert all(p["SPDXID"].startswith("SPDXRef-") for p in spdx["packages"])
    assert any(r["relationshipType"] == "DESCRIBES" for r in spdx["relationships"])
    cdx = json.loads(convert(parse_text(json.dumps(spdx)), "cyclonedx")[0])
    assert cdx["bomFormat"] == "CycloneDX" and cdx["specVersion"] == "1.6"
    assert cdx["serialNumber"].startswith("urn:uuid:")


def test_convert_notes_and_bad_target():
    s = make({"a": "pkg:maven/org.x/a@1.0"})
    s.components["a"].group = "org.x"
    _, notes = convert(s, "spdx")
    assert any("group" in n for n in notes)
    with pytest.raises(ValueError):
        convert(s, "yaml")


def test_ntia_full_marks():
    s = make({"a": "pkg:npm/a@1.0.0"}, {"app": ["a"]}, timestamp="2026-01-01T00:00:00Z", authors=["Team"])
    for c in s.components.values():
        c.supplier = "Org"
    q = score(s)
    assert q.score == 100.0 and q.complete


def test_ntia_partial_scores():
    s = make({"a": "pkg:npm/a@1.0.0", "b": "pkg:npm/b@1.0.0", "c": "pkg:npm/c@1.0.0"}, {"app": ["a"]})
    s.tools = ["gen"]
    s.components["b"].version = None
    s.components["c"].purl = None
    s.components["a"].supplier = "Org"
    q = score(s)
    by = {e.id: e for e in q.elements}
    assert (by["supplier"].have, by["supplier"].total) == (1, 4)
    assert by["version"].have == 3
    assert by["unique_id"].have == 3
    assert by["dependency"].have == 2  # app and a
    assert by["author"].have == 0 and by["timestamp"].have == 0
    assert any("Only a tool" in n for n in q.notes)
    expected = round(100 * (1 / 4 + 1 + 3 / 4 + 3 / 4 + 2 / 4 + 0 + 0) / 7, 1)
    assert q.score == expected


def test_ntia_examples_improve():
    old = score(parse_file(OLD_DIR / "bom.cdx.json"))
    new = score(parse_file(NEW_DIR / "bom.cdx.json"))
    assert new.score > old.score
    assert {e.id: e.have for e in old.elements}["author"] == 0


def test_ntia_empty():
    s = make({}, root=None)
    q = score(s)
    assert q.components == 0 and any("no components" in n for n in q.notes)
