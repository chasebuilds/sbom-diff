import pytest

from sbom_diff.versions import classify, compare, parse_generic, parse_pep440, parse_semver


@pytest.mark.parametrize(
    "a,b",
    [
        # PEP 440 ordering from the spec's examples
        ("1.0.dev456", "1.0a1"),
        ("1.0a1", "1.0a2.dev456"),
        ("1.0a2.dev456", "1.0a12.dev456"),
        ("1.0a12", "1.0b1.dev456"),
        ("1.0b2", "1.0b2.post345.dev456"),
        ("1.0b2.post345", "1.0rc1.dev456"),
        ("1.0rc1", "1.0"),
        ("1.0", "1.0+abc.5"),
        ("1.0+abc.5", "1.0+abc.7"),
        ("1.0+abc.7", "1.0+5"),
        ("1.0+5", "1.0.post456.dev34"),
        ("1.0.post456.dev34", "1.0.post456"),
        ("1.0.post456", "1.1.dev1"),
        ("1.9", "1.10"),
        ("2024.7.4", "2024.8.30"),
        ("1!0.5", "1!1.0"),
        ("99.0", "1!0.1"),
    ],
)
def test_pep440_order(a, b):
    assert compare(a, b, "pypi") == -1
    assert compare(b, a, "pypi") == 1


@pytest.mark.parametrize("a,b", [("1.0", "1.0.0"), ("1.0alpha1", "1.0a1"), ("1.0-post1", "1.0.post1"),
                                 ("v2.0", "2.0"), ("1.0c1", "1.0rc1"), ("1.0.0RC1", "1.0rc1")])  # fmt: skip
def test_pep440_equivalent_spellings(a, b):
    assert compare(a, b, "pypi") == 0


@pytest.mark.parametrize(
    "a,b",
    [
        # SemVer 2.0 section 11 example chain
        ("1.0.0-alpha", "1.0.0-alpha.1"),
        ("1.0.0-alpha.1", "1.0.0-alpha.beta"),
        ("1.0.0-alpha.beta", "1.0.0-beta"),
        ("1.0.0-beta", "1.0.0-beta.2"),
        ("1.0.0-beta.2", "1.0.0-beta.11"),
        ("1.0.0-beta.11", "1.0.0-rc.1"),
        ("1.0.0-rc.1", "1.0.0"),
        ("1.9.0", "1.10.0"),
        ("v1.2.3", "v1.2.10"),
    ],
)
def test_semver_order(a, b):
    assert compare(a, b, "npm") == -1


def test_semver_build_metadata_ignored():
    assert compare("1.0.0+build.1", "1.0.0+build.2", "npm") == 0


@pytest.mark.parametrize(
    "a,b",
    [
        ("1.0-alpha-1", "1.0-beta-1"),
        ("1.0-beta", "1.0-rc1"),
        ("1.0-rc1", "1.0-SNAPSHOT"),
        ("1.0-SNAPSHOT", "1.0"),
        ("1.0", "1.0-sp1"),
        ("1.0-sp1", "1.0.1"),
        ("1.0", "1.0.1"),
        ("2.14.1", "2.17.1"),
        ("9.4.43.v20210629", "9.4.44.v20210927"),
    ],
)
def test_generic_maven_like_order(a, b):
    assert compare(a, b, "maven") == -1


def test_generic_release_words_equal():
    assert compare("1.0", "1.0.0-GA", "maven") == 0
    assert compare("1.0-final", "1.0", "maven") == 0


@pytest.mark.parametrize(
    "old,new,eco,level",
    [
        ("1.26.18", "2.2.2", "pypi", "major"),
        ("2.31.0", "2.32.3", "pypi", "minor"),
        ("6.0.1", "6.0.2", "pypi", "patch"),
        ("1.0rc1", "1.0", "pypi", "patch"),
        ("1!1.0", "1!1.0.post1", "pypi", "patch"),
        ("1.0", "1!0.1", "pypi", "major"),
        ("4.17.20", "4.17.21", "npm", "patch"),
        ("18.2.0", "19.0.0", "npm", "major"),
        ("1.6.0", "1.7.2", "npm", "minor"),
        ("v1.2.3", "v1.3.0", "golang", "minor"),
        ("2.14.1", "2.17.1", "maven", "minor"),
        ("1.2.3.4", "1.2.3.5", "maven", "patch"),
        ("6.0.1", "5.4.1", "pypi", "downgrade"),
        ("1.0", "1.0.0", "pypi", "same"),
        ("1.0.0", "1.0.0", "npm", "same"),
        ("2.0", "1.9", None, "downgrade"),
        ("1.0", None, "npm", "unknown"),
        ("abc", "1.0", "npm", "unknown"),
    ],
)
def test_classify(old, new, eco, level):
    assert classify(old, new, eco) == level


def test_parsers_reject_garbage():
    assert parse_pep440("not.a.version!") is None
    assert parse_semver("1.2.3.4") is None
    assert parse_generic("") is None
    assert parse_generic("...") is None


def test_npm_falls_back_to_generic_for_four_parts():
    assert compare("1.2.3.4", "1.2.3.10", "npm") == -1
