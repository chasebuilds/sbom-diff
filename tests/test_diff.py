from conftest import FORMATS, NEW_DIR, OLD_DIR
from helpers import make

from sbom_diff.diff import diff
from sbom_diff.parsers import parse_file


def kinds(result):
    return sorted((c.kind, c.name) for c in result.changes)


def test_identical_is_empty():
    a = make({"x": "pkg:npm/x@1.0.0"}, {"app": ["x"]})
    assert diff(a, a).changes == []


def test_added_removed_upgraded():
    old = make({"x": "pkg:npm/x@1.0.0", "y": "pkg:npm/y@2.0.0"}, {"app": ["x", "y"]})
    new = make({"x": "pkg:npm/x@1.1.0", "z": "pkg:npm/z@0.1.0"}, {"app": ["x", "z"]})
    r = diff(old, new)
    assert kinds(r) == [("added", "z"), ("removed", "y"), ("upgraded", "x")]
    up = r.by_kind("upgraded")[0]
    assert (up.old_version, up.new_version, up.level) == ("1.0.0", "1.1.0", "minor")
    assert r.by_kind("added")[0].transitive is False


def test_purl_canonicalization_prevents_false_add_remove():
    old = make({"a": "pkg:pypi/Flask_Limiter@3.0"})
    new = make({"a": "pkg:pypi/flask-limiter@3.0"})
    old.components["a"].purl = "pkg:PYPI/Flask_Limiter@3.0"  # raw, as a sloppy generator might write it
    assert diff(old, new).changes == []


def test_same_version_different_spelling_is_not_a_change():
    old = make({"a": "pkg:pypi/a@1.0"})
    new = make({"a": "pkg:pypi/a@1.0.0"})
    assert diff(old, new).changes == []


def test_hash_change_same_version_flag():
    old = make({"c": ("pkg:pypi/certifi@2024.7.4", "MPL-2.0", {"SHA-256": "aa", "SHA-1": "11"})})
    new = make({"c": ("pkg:pypi/certifi@2024.7.4", "MPL-2.0", {"SHA-256": "bb", "SHA-1": "11"})})
    r = diff(old, new)
    assert [c.kind for c in r.changes] == ["hash_changed"]
    c = r.changes[0]
    assert c.severity == "high"
    assert "SHA-256" in c.detail and "SHA-1" not in c.detail


def test_hash_change_with_version_change_is_not_flagged():
    old = make({"c": ("pkg:pypi/c@1.0", None, {"SHA-256": "aa"})})
    new = make({"c": ("pkg:pypi/c@1.1", None, {"SHA-256": "bb"})})
    assert [c.kind for c in diff(old, new).changes] == ["upgraded"]


def test_hash_only_on_one_side_is_not_flagged():
    old = make({"c": ("pkg:pypi/c@1.0", None, {"SHA-256": "aa"})})
    new = make({"c": ("pkg:pypi/c@1.0", None, {"SHA-512": "bb"})})
    assert diff(old, new).changes == []


def test_license_change_detected_and_normalized():
    old = make({"a": ("pkg:npm/a@1.0.0", "mit")})
    same = make({"a": ("pkg:npm/a@1.0.0", "MIT")})
    new = make({"a": ("pkg:npm/a@1.0.0", "BUSL-1.1")})
    assert diff(old, same).changes == []
    r = diff(old, new)
    assert [c.kind for c in r.changes] == ["license_changed"]
    assert (r.changes[0].old_license, r.changes[0].new_license) == ("MIT", "BUSL-1.1")


def test_new_transitive_with_introducing_path():
    old = make({"f": "pkg:pypi/flask@2.0"}, {"app": ["f"]})
    new = make(
        {"f": "pkg:pypi/flask@2.0", "l": "pkg:pypi/limiter@1.0", "d": "pkg:pypi/deprecated@1.2"},
        {"app": ["f", "l"], "l": ["d"]},
    )
    r = diff(old, new)
    added = {c.name: c for c in r.by_kind("added")}
    assert added["l"].transitive is False
    assert added["d"].transitive is True
    assert added["d"].path == ["app@1.0", "l@1.0", "d@1.2"]
    assert r.counts()["added:transitive"] == 1


def test_depth_change():
    old = make({"a": "pkg:npm/a@1.0.0", "b": "pkg:npm/b@1.0.0"}, {"app": ["a"], "a": ["b"]})
    new = make({"a": "pkg:npm/a@1.0.0", "b": "pkg:npm/b@1.0.0"}, {"app": ["a", "b"], "a": ["b"]})
    r = diff(old, new)
    assert [(c.kind, c.name, c.old_depth, c.new_depth) for c in r.changes] == [("depth_changed", "b", 2, 1)]


def test_downgrade_and_major():
    old = make({"y": "pkg:pypi/pyyaml@6.0.1", "u": "pkg:pypi/urllib3@1.26.18"})
    new = make({"y": "pkg:pypi/pyyaml@5.4.1", "u": "pkg:pypi/urllib3@2.2.2"})
    r = diff(old, new)
    assert kinds(r) == [("downgraded", "y"), ("upgraded", "u")]
    assert r.by_kind("upgraded")[0].level == "major"
    assert r.by_kind("downgraded")[0].severity == "medium"


def test_multiple_versions_of_same_package():
    old = make({"a#1": "pkg:npm/a@1.0.0", "a#2": "pkg:npm/a@2.0.0"})
    new = make({"a#1": "pkg:npm/a@2.0.0", "a#2": "pkg:npm/a@3.0.0"})
    r = diff(old, new)
    # 2.0.0 stays (exact match); 1.0.0 pairs with 3.0.0 as an upgrade.
    assert [(c.kind, c.old_version, c.new_version) for c in r.changes] == [("upgraded", "1.0.0", "3.0.0")]


def test_components_without_purl_match_by_name():
    old = make({"x": "pkg:npm/x@1.0.0"})
    new = make({"x": "pkg:npm/x@1.0.0"})
    for s in (old, new):
        s.components["x"].purl = None
    assert diff(old, new).changes == []


def test_unorderable_versions_are_version_changed():
    old = make({"g": "pkg:github/o/g@abc123"})
    new = make({"g": "pkg:github/o/g@def456"})
    r = diff(old, new)
    assert r.changes[0].kind in ("version_changed", "upgraded", "downgraded")


def test_example_releases_cross_format():
    """Every format pairing of the example releases gives the same diff."""
    expected = None
    for fo in FORMATS:
        for fn in FORMATS:
            r = diff(parse_file(OLD_DIR / fo), parse_file(NEW_DIR / fn))
            got = sorted((c.kind, c.key, c.old_version or "", c.new_version or "", c.level or "") for c in r.changes)
            expected = expected or got
            assert got == expected, (fo, fn)
    counts = diff(parse_file(OLD_DIR / FORMATS[0]), parse_file(NEW_DIR / FORMATS[0])).counts()
    assert counts["hash_changed"] == 1
    assert counts["downgraded"] == 1
    assert counts["license_changed"] == 1
    assert counts["upgraded:major"] == 3
    assert counts["added:transitive"] == 5
    assert counts["removed"] == 1


def test_loose_match_when_purl_missing_or_pep503_spelling():
    old = make({"z": "pkg:pypi/zope.interface@6.0", "w": "pkg:npm/widget@1.0.0"})
    new = make({"z": "pkg:pypi/zope-interface@6.1", "w": "pkg:npm/widget@1.0.0"})
    new.components["w"].purl = None  # generator forgot the purl this time
    r = diff(old, new)
    assert [(c.kind, c.name, c.level) for c in r.changes] == [("upgraded", "z", "minor")]


def test_loose_match_respects_ecosystem_and_namespace():
    old = make({"a": "pkg:npm/%40one/util@1.0.0", "b": "pkg:pypi/tool@1.0"})
    new = make({"a": "pkg:npm/%40two/util@1.0.0", "b": "pkg:cargo/tool@1.0.0"})
    old.components["a"].name = new.components["a"].name = "util"
    assert sorted(c.kind for c in diff(old, new).changes) == ["added", "added", "removed", "removed"]
