import pytest

from sbom_diff.spdx_expr import (
    And,
    ExpressionError,
    License,
    Or,
    With,
    choices,
    license_ids,
    normalize,
    parse,
    unknown_ids,
)


def test_single_id_canonical_case():
    assert parse("mit") == License("MIT")
    assert parse("apache-2.0") == License("Apache-2.0")


def test_and_binds_tighter_than_or():
    node = parse("MIT OR Apache-2.0 AND BSD-3-Clause")
    assert isinstance(node, Or)
    assert node.args[0] == License("MIT")
    assert node.args[1] == And((License("Apache-2.0"), License("BSD-3-Clause")))


def test_with_binds_tighter_than_and():
    node = parse("GPL-2.0-only WITH Classpath-exception-2.0 AND MIT")
    assert node == And((With(License("GPL-2.0-only"), "Classpath-exception-2.0"), License("MIT")))


def test_parentheses_override_precedence():
    node = parse("(MIT OR Apache-2.0) AND BSD-3-Clause")
    assert isinstance(node, And)
    assert node.args[0] == Or((License("MIT"), License("Apache-2.0")))
    assert str(node) == "(MIT OR Apache-2.0) AND BSD-3-Clause"


def test_flattening_and_redundant_parens():
    assert normalize("((MIT)) OR (Apache-2.0 OR ISC)") == "MIT OR Apache-2.0 OR ISC"


def test_plus_operator():
    node = parse("GPL-2.0+")
    assert node == License("GPL-2.0", or_later=True)
    assert str(node) == "GPL-2.0+"
    assert unknown_ids(node) == []  # resolves to GPL-2.0-or-later


def test_license_ref_and_document_ref():
    assert parse("LicenseRef-Acme-1") == License("LicenseRef-Acme-1")
    node = parse("DocumentRef-ext:LicenseRef-Foo OR MIT")
    assert license_ids(node) == ["DocumentRef-ext:LicenseRef-Foo", "MIT"]


def test_lowercase_operators_accepted():
    assert normalize("mit or apache-2.0 and isc") == "MIT OR Apache-2.0 AND ISC"


def test_unknown_id_lenient_and_strict():
    node = parse("Foo-License OR MIT")
    assert unknown_ids(node) == ["Foo-License"]
    with pytest.raises(ExpressionError, match="unknown license id"):
        parse("Foo-License OR MIT", strict=True)


def test_unknown_exception_reported():
    node = parse("GPL-2.0-only WITH Made-Up-exception")
    assert unknown_ids(node) == ["Made-Up-exception"]


@pytest.mark.parametrize(
    "text,fragment",
    [
        ("", "empty"),
        ("   ", "empty"),
        ("MIT OR", "ends where a license id was expected"),
        ("AND MIT", "operator AND"),
        ("(MIT OR Apache-2.0", "missing ')'"),
        ("MIT OR Apache-2.0)", "unbalanced ')'"),
        ("MIT Apache-2.0", "expected AND, OR or WITH"),
        ("MIT WITH", "WITH needs an exception id"),
        ("(MIT OR ISC) WITH Classpath-exception-2.0", "WITH must follow a single license id"),
        ("MIT++", "misplaced '+'"),
        ("LicenseRef-x+", "'+' cannot follow a LicenseRef"),
        ("LicenseRef-", "invalid license reference"),
        ("MIT / Apache-2.0", "unexpected character '/'"),
        ("MIT And Apache-2.0", "expected AND, OR or WITH"),
        ("()", "unexpected ')'"),
        ("foo:bar", "invalid license id"),
    ],
)
def test_malformed_input_gives_clear_errors(text, fragment):
    with pytest.raises(ExpressionError) as info:
        parse(text)
    assert fragment in str(info.value)


def test_error_has_position():
    with pytest.raises(ExpressionError) as info:
        parse("MIT OR Apache-2.0)")
    assert info.value.position == 17


def test_deep_nesting_is_an_error_not_a_crash():
    with pytest.raises(ExpressionError, match="nested too deeply"):
        parse("(" * 500 + "MIT" + ")" * 500)


def test_choices_dnf():
    node = parse("(MIT OR Apache-2.0) AND (ISC OR BSD-3-Clause)")
    got = {tuple(str(x) for x in c) for c in choices(node)}
    assert got == {("MIT", "ISC"), ("MIT", "BSD-3-Clause"), ("Apache-2.0", "ISC"), ("Apache-2.0", "BSD-3-Clause")}


def test_round_trip_normalize_is_stable():
    for text in ["MIT", "MIT OR GPL-3.0-or-later", "(MIT OR ISC) AND Zlib", "GPL-2.0-only WITH Classpath-exception-2.0",
                 "LGPL-2.1+ AND (MIT OR Apache-2.0 AND ISC)"]:  # fmt: skip
        once = normalize(text)
        assert normalize(once) == once
