"""Cases written from the purl spec rules (PURL-SPECIFICATION.rst and PURL-TYPES.rst),
in the style of the spec's test-suite-data.json: input, canonical output, parts, or error."""

import pytest

from sbom_diff.purl import PurlError, canonicalize, parse_purl, try_canonicalize

CASES = [
    # (description, input, canonical, type, namespace, name, version, qualifiers, subpath)
    ("valid maven purl", "pkg:maven/org.apache.commons/io@1.3.4", "pkg:maven/org.apache.commons/io@1.3.4",
     "maven", "org.apache.commons", "io", "1.3.4", {}, None),
    ("maven keeps case", "pkg:maven/org.Apache.Commons/IO@1.3.4", "pkg:maven/org.Apache.Commons/IO@1.3.4",
     "maven", "org.Apache.Commons", "IO", "1.3.4", {}, None),
    ("type is lowercased", "pkg:MAVEN/org.apache/log4j@2.0", "pkg:maven/org.apache/log4j@2.0",
     "maven", "org.apache", "log4j", "2.0", {}, None),
    ("scheme is case-insensitive", "PKG:npm/lodash@4.17.21", "pkg:npm/lodash@4.17.21",
     "npm", None, "lodash", "4.17.21", {}, None),
    ("slashes after scheme are ignored", "pkg:///npm/lodash", "pkg:npm/lodash", "npm", None, "lodash", None, {}, None),
    ("pypi name lowercased, underscore to dash", "pkg:PYPI/Django_package@1.11.1.dev1",
     "pkg:pypi/django-package@1.11.1.dev1", "pypi", None, "django-package", "1.11.1.dev1", {}, None),
    ("npm scope percent-encoded", "pkg:npm/%40angular/animation@12.3.1", "pkg:npm/%40angular/animation@12.3.1",
     "npm", "@angular", "animation", "12.3.1", {}, None),
    ("npm raw @ scope accepted, lowercased", "pkg:npm/@Angular/Animation@12.3.1",
     "pkg:npm/%40angular/animation@12.3.1", "npm", "@angular", "animation", "12.3.1", {}, None),
    ("npm scoped without version", "pkg:npm/@babel/core", "pkg:npm/%40babel/core", "npm", "@babel", "core", None,
     {}, None),
    ("github lowercases namespace and name", "pkg:github/Package-URL/Purl-Spec@244fd47e07d1004",
     "pkg:github/package-url/purl-spec@244fd47e07d1004", "github", "package-url", "purl-spec", "244fd47e07d1004",
     {}, None),
    ("qualifiers sorted, keys lowercased", "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?Type=pom&classifier=dist",
     "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?classifier=dist&type=pom", "maven", "org.apache.xmlgraphics",
     "batik-anim", "1.9.1", {"classifier": "dist", "type": "pom"}, None),
    ("qualifier value keeps slashes",
     "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?repository_url=repo.spring.io/release",
     "pkg:maven/org.apache.xmlgraphics/batik-anim@1.9.1?repository_url=repo.spring.io/release", "maven",
     "org.apache.xmlgraphics", "batik-anim", "1.9.1", {"repository_url": "repo.spring.io/release"}, None),
    ("empty qualifier value dropped", "pkg:npm/lodash@4.17.21?arch=&os=linux", "pkg:npm/lodash@4.17.21?os=linux",
     "npm", None, "lodash", "4.17.21", {"os": "linux"}, None),
    ("subpath cleaned of . and ..", "pkg:golang/google.golang.org/genproto#/googleapis/./api/../annotations/",
     "pkg:golang/google.golang.org/genproto#googleapis/api/annotations", "golang", "google.golang.org", "genproto",
     None, {}, "googleapis/api/annotations"),
    ("golang path namespace", "pkg:golang/github.com/gorilla/context@234fd47e07d1004f0aed9c",
     "pkg:golang/github.com/gorilla/context@234fd47e07d1004f0aed9c", "golang", "github.com/gorilla", "context",
     "234fd47e07d1004f0aed9c", {}, None),
    ("version is percent-decoded then re-encoded", "pkg:nuget/EnterpriseLibrary.Common@6.0.1304%2B1",
     "pkg:nuget/EnterpriseLibrary.Common@6.0.1304%2B1", "nuget", None, "EnterpriseLibrary.Common", "6.0.1304+1",
     {}, None),
    ("docker with qualifiers", "pkg:docker/customer/dockerimage@sha256%3A244fd47e07d10?repository_url=gcr.io",
     "pkg:docker/customer/dockerimage@sha256:244fd47e07d10?repository_url=gcr.io", "docker", "customer",
     "dockerimage", "sha256:244fd47e07d10", {"repository_url": "gcr.io"}, None),
    ("generic type", "pkg:generic/openssl@1.1.10g", "pkg:generic/openssl@1.1.10g", "generic", None, "openssl",
     "1.1.10g", {}, None),
    ("whitespace in name is encoded", "pkg:generic/my%20tool@1.0", "pkg:generic/my%20tool@1.0", "generic", None,
     "my tool", "1.0", {}, None),
    ("composer lowercases", "pkg:composer/Laravel/Laravel@5.5.0", "pkg:composer/laravel/laravel@5.5.0", "composer",
     "laravel", "laravel", "5.5.0", {}, None),
]  # fmt: skip


@pytest.mark.parametrize("desc,text,canon,type_,ns,name,version,quals,subpath", CASES, ids=[c[0] for c in CASES])
def test_parse_and_canonicalize(desc, text, canon, type_, ns, name, version, quals, subpath):
    p = parse_purl(text)
    assert (p.type, p.namespace, p.name, p.version, p.qualifiers, p.subpath) == (
        type_, ns, name, version, quals, subpath
    )  # fmt: skip
    assert p.to_string() == canon
    # Canonical form is a fixed point.
    assert canonicalize(canon) == canon


INVALID = [
    ("no scheme", "npm/lodash@4.17.21"),
    ("wrong scheme", "http://npm/lodash"),
    ("missing name", "pkg:npm"),
    ("missing name after type slash", "pkg:npm/"),
    ("type starts with digit", "pkg:3npm/lodash"),
    ("type with bad char", "pkg:n%pm/lodash"),
    ("maven needs namespace", "pkg:maven/log4j@1.2"),
    ("github needs namespace", "pkg:github/purl-spec"),
    ("pypi takes no namespace", "pkg:pypi/django/django@4.0"),
    ("qualifier without =", "pkg:npm/lodash?debug"),
    ("bad qualifier key", "pkg:npm/lodash?a b=c"),
    ("duplicate qualifier", "pkg:npm/lodash?os=a&OS=b"),
    ("empty", "   "),
]


@pytest.mark.parametrize("desc,text", INVALID, ids=[c[0] for c in INVALID])
def test_invalid(desc, text):
    with pytest.raises(PurlError):
        parse_purl(text)


def test_base_drops_version_qualifiers_subpath():
    assert parse_purl("pkg:npm/%40a/b@1.0?os=x#sub").base() == "pkg:npm/%40a/b"


def test_try_canonicalize_none_on_bad():
    assert try_canonicalize("not a purl") is None
    assert try_canonicalize(None) is None
    assert try_canonicalize("pkg:PyPI/Foo_Bar") == "pkg:pypi/foo-bar"


def test_non_string_rejected():
    with pytest.raises(PurlError):
        parse_purl(123)  # type: ignore[arg-type]
