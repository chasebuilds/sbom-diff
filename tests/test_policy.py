from datetime import date
from itertools import product

import pytest

from sbom_diff.licenses import load_db
from sbom_diff.model import Component, Sbom
from sbom_diff.policy import Policy, PolicyError, check, evaluate_component
from sbom_diff.spdx_expr import ALLOW, DENY, UNKNOWN, evaluate, parse

# Leaf verdicts for the truth tables: A allowed, D denied, U unknown.
LEAF = {"MIT": ALLOW, "AGPL-3.0-only": DENY, "Foo-1.0": UNKNOWN}
NAME = {ALLOW: "MIT", DENY: "AGPL-3.0-only", UNKNOWN: "Foo-1.0"}
RANK = {DENY: 0, UNKNOWN: 1, ALLOW: 2}


def leaf_verdict(leaf):
    return LEAF[str(leaf)]


@pytest.mark.parametrize("a,b", list(product([ALLOW, DENY, UNKNOWN], repeat=2)))
def test_or_truth_table(a, b):
    node = parse(f"{NAME[a]} OR {NAME[b]}") if a != b else parse(NAME[a])
    expected = max([a, b], key=RANK.__getitem__)
    assert evaluate(node, leaf_verdict) == expected


@pytest.mark.parametrize("a,b", list(product([ALLOW, DENY, UNKNOWN], repeat=2)))
def test_and_truth_table(a, b):
    node = parse(f"{NAME[a]} AND {NAME[b]}") if a != b else parse(NAME[a])
    expected = min([a, b], key=RANK.__getitem__)
    assert evaluate(node, leaf_verdict) == expected


@pytest.mark.parametrize("a,b,c", list(product([ALLOW, DENY, UNKNOWN], repeat=3)))
def test_mixed_precedence_truth_table(a, b, c):
    # a OR (b AND c), built with distinct-looking ids by reusing names
    names = {ALLOW: "MIT", DENY: "AGPL-3.0-only", UNKNOWN: "Foo-1.0"}
    node = parse(f"{names[a]} OR {names[b]} AND {names[c]}")
    inner = min([b, c], key=RANK.__getitem__)
    assert evaluate(node, leaf_verdict) == max([a, inner], key=RANK.__getitem__)


def policy(**kw) -> Policy:
    lic = {"allow_categories": ["permissive"], "deny_categories": ["network-copyleft"], **kw.pop("lic", {})}
    return Policy.from_dict({"licenses": lic, **kw})


def comp(lic, name="pkg", purl=None, version="1.0"):
    return Component(ref=name, name=name, version=version, purl=purl, license=lic)


def test_or_choice_semantics_dual_license():
    p = policy(lic={"deny": ["GPL-3.0-or-later"]})
    v = evaluate_component(p, comp("MIT OR GPL-3.0-or-later"))
    assert v.status == "pass"
    assert v.choice == "MIT"
    assert "allowed via MIT" in v.reason


def test_and_requires_all():
    p = policy()
    assert evaluate_component(p, comp("MIT AND AGPL-3.0-only")).status == "fail"
    assert evaluate_component(p, comp("MIT AND Zlib")).status == "pass"


def test_deny_beats_allow():
    p = policy(lic={"allow": ["AGPL-3.0-only"]})
    assert evaluate_component(p, comp("AGPL-3.0-only")).status == "fail"


def test_explicit_deny_of_permissive():
    p = policy(lic={"deny": ["WTFPL"]})
    assert evaluate_component(p, comp("WTFPL")).status == "fail"


def test_unknown_and_missing_modes():
    for mode, status in (("allow", "pass"), ("warn", "warn"), ("fail", "fail")):
        p = policy(lic={"unknown": mode, "missing": mode})
        assert evaluate_component(p, comp("LicenseRef-Custom")).status == status
        assert evaluate_component(p, comp(None)).status == status


def test_strong_copyleft_category_and_plus():
    p = policy(lic={"deny_categories": ["strong-copyleft"]})
    v = evaluate_component(p, comp("GPL-2.0+"))
    assert v.status == "fail"


def test_with_exception_allowed():
    p = policy(lic={"deny_categories": ["strong-copyleft"], "allow_exceptions": ["Classpath-exception-2.0"]})
    assert evaluate_component(p, comp("GPL-2.0-only WITH Classpath-exception-2.0")).status == "pass"
    # Named deny on the base license still wins over the exception.
    p2 = policy(lic={"deny": ["GPL-2.0-only"], "allow_exceptions": ["Classpath-exception-2.0"]})
    assert evaluate_component(p2, comp("GPL-2.0-only WITH Classpath-exception-2.0")).status == "fail"


def test_full_with_string_in_allow_list():
    p = policy(lic={"deny_categories": ["strong-copyleft"], "allow": ["GPL-2.0-only WITH Linux-syscall-note"]})
    assert evaluate_component(p, comp("GPL-2.0-only WITH Linux-syscall-note")).status == "pass"


def test_allow_osi():
    p = Policy.from_dict({"licenses": {"allow_osi": True}})
    assert evaluate_component(p, comp("MPL-2.0")).status == "pass"
    assert evaluate_component(p, comp("SSPL-1.0")).status == "warn"


def test_waiver_by_purl_and_license_scope():
    data = {
        "licenses": {"allow_categories": ["permissive"], "deny_categories": ["network-copyleft", "source-available"]},
        "exceptions": [{"component": "pkg:pypi/foo", "licenses": ["BUSL-1.1"], "reason": "signed off"}],
    }
    p = Policy.from_dict(data)
    assert evaluate_component(p, comp("BUSL-1.1", "foo", "pkg:pypi/Foo@2.0")).status == "pass"
    # Waiver covers BUSL only, not AGPL in the same expression.
    assert evaluate_component(p, comp("BUSL-1.1 AND AGPL-3.0-only", "foo", "pkg:pypi/foo@2.0")).status == "fail"
    # Different package: no waiver.
    assert evaluate_component(p, comp("BUSL-1.1", "bar", "pkg:pypi/bar@1.0")).status == "fail"


def test_blanket_waiver_by_name_and_expiry():
    data = {
        "licenses": {"deny_categories": ["network-copyleft"]},
        "exceptions": [{"component": "widget", "reason": "until rewrite", "expires": "2026-01-31"}],
    }
    p = Policy.from_dict(data)
    c = comp("AGPL-3.0-only", "widget")
    assert evaluate_component(p, c, today=date(2026, 1, 1)).status == "pass"
    assert evaluate_component(p, c, today=date(2026, 2, 1)).status == "fail"


def test_waiver_with_version_pin():
    data = {"licenses": {"deny_categories": ["network-copyleft"]},
            "exceptions": [{"component": "pkg:npm/w@1.0"}]}  # fmt: skip
    p = Policy.from_dict(data)
    assert evaluate_component(p, comp("AGPL-3.0-only", "w", "pkg:npm/w@1.0")).status == "pass"
    assert evaluate_component(p, comp("AGPL-3.0-only", "w", "pkg:npm/w@1.1")).status == "fail"


def test_unparseable_expression_follows_unknown_mode():
    p = policy(lic={"unknown": "fail"})
    v = evaluate_component(p, comp("MIT OR"))
    assert v.status == "fail" and "unparseable" in v.reason


@pytest.mark.parametrize(
    "data,msg",
    [
        ({"licenses": {"unknown": "maybe"}}, "unknown must be one of"),
        ({"licenses": {"allow": "MIT"}}, "must be a list of strings"),
        ({"licenses": {"deny_categories": ["evil"]}}, "unknown license categories"),
        ({"licenses": {}, "exceptions": [{"reason": "x"}]}, "needs a 'component'"),
        ({"licenses": {}, "exceptions": [{"component": "x", "expires": "soon"}]}, "bad expires"),
        ({"licenses": []}, "must be a table"),
    ],
)
def test_policy_validation(data, msg):
    with pytest.raises(PolicyError, match=msg):
        Policy.from_dict(data)


def test_load_bad_toml(tmp_path):
    f = tmp_path / "p.toml"
    f.write_text("[licenses\nallow = 1", encoding="utf-8")
    with pytest.raises(PolicyError, match="invalid TOML"):
        Policy.load(f)


def test_check_skips_root_and_orders_failures_first():
    s = Sbom("t", "1")
    s.add_component(Component("root", "app", "1", license="AGPL-3.0-only"))
    s.root = "root"
    s.add_component(Component("a", "a", "1", license="MIT"))
    s.add_component(Component("b", "b", "1", license="AGPL-3.0-only"))
    res = check(policy(), s)
    assert [v.name for v in res.verdicts] == ["b", "a"]
    assert not res.passed
    assert res.counts() == {"pass": 1, "warn": 0, "fail": 1}


def test_bundled_list_has_about_80_licenses_and_version():
    db = load_db()
    real = [i for i in db.licenses.values() if not i.deprecated]
    assert 75 <= len(real) <= 100
    assert db.version == "3.25"
    assert set(i.category for i in db.licenses.values()) <= set(db.categories)
