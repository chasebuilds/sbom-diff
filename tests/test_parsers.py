import json

import pytest
from conftest import FORMATS, NEW_DIR, OLD_DIR

from sbom_diff.model import SbomParseError
from sbom_diff.parsers import parse_bytes, parse_file, parse_text


def signature(sbom):
    comps = sorted((c.purl, c.version, c.license, tuple(sorted(c.hashes.items())), c.supplier)
                   for c in sbom.components.values())  # fmt: skip
    edges = sorted(
        (sbom.components[a].purl, sbom.components[b].purl)
        for a, deps in sbom.dependencies.items()
        for b in deps
        if a in sbom.components and b in sbom.components
    )
    root = sbom.components[sbom.root].purl if sbom.root else None
    return comps, edges, root, sbom.timestamp, sbom.authors


@pytest.mark.parametrize("folder", [OLD_DIR, NEW_DIR], ids=["1.4.0", "1.5.0"])
def test_all_four_formats_agree(folder):
    sigs = [signature(parse_file(folder / f)) for f in FORMATS]
    assert all(s == sigs[0] for s in sigs[1:])
    assert len(sigs[0][0]) >= 28


def test_format_detection():
    assert parse_file(OLD_DIR / "bom.cdx.json").format == "cyclonedx-json"
    assert parse_file(OLD_DIR / "bom.cdx.xml").format == "cyclonedx-xml"
    assert parse_file(OLD_DIR / "bom.spdx.json").format == "spdx-json"
    assert parse_file(OLD_DIR / "bom.spdx").format == "spdx-tag-value"
    assert parse_file(OLD_DIR / "bom.cdx.xml").spec_version == "1.6"


CDX14 = {
    "bomFormat": "CycloneDX",
    "specVersion": "1.4",
    "metadata": {
        "timestamp": "2024-01-01T00:00:00Z",
        "tools": [{"vendor": "x", "name": "old-tool", "version": "1"}],
        "component": {"bom-ref": "app", "name": "app", "version": "1", "type": "application"},
    },
    "components": [
        {
            "bom-ref": "a",
            "name": "a",
            "version": "1.0",
            "purl": "pkg:PyPI/A_B@1.0",
            "author": "Someone",
            "licenses": [{"license": {"id": "MIT"}}, {"license": {"name": "Custom Thing"}}],
            "hashes": [{"alg": "SHA-256", "content": "ABCDEF"}],
            "components": [{"bom-ref": "a-sub", "name": "sub", "version": "0.1"}],
        },
        {"name": "no-ref"},
        "garbage",
    ],
    "dependencies": [{"ref": "app", "dependsOn": ["a"]}, {"ref": "a"}],
}


def test_cyclonedx_14_json_details():
    s = parse_text(json.dumps(CDX14))
    a = s.components["a"]
    assert a.purl == "pkg:pypi/a-b@1.0"
    assert a.license == "MIT AND LicenseRef-Custom-Thing"
    assert a.hashes == {"SHA-256": "abcdef"}
    assert a.author == "Someone"
    assert s.tools == ["old-tool-1"]
    assert s.root == "app"
    # nested component becomes a child edge
    assert "a-sub" in s.dependencies["a"]
    # component without bom-ref gets a synthetic ref
    assert any(c.name == "no-ref" for c in s.components.values())


def test_cyclonedx_15_tools_object_and_expression():
    doc = dict(CDX14, specVersion="1.5")
    doc["metadata"] = {"tools": {"components": [{"name": "syft", "version": "1.0"}]}, "authors": [{"name": "Team"}]}
    doc["components"] = [{"bom-ref": "x", "name": "x", "licenses": [{"expression": "mit or apache-2.0"}]}]
    s = parse_text(json.dumps(doc))
    assert s.tools == ["syft-1.0"]
    assert s.authors == ["Team"]
    assert s.components["x"].license == "MIT OR Apache-2.0"


CDX_XML_15 = """<?xml version="1.0"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata>
    <timestamp>2024-02-02T00:00:00Z</timestamp>
    <tools><tool><vendor>v</vendor><name>legacy</name><version>2</version></tool></tools>
    <component type="application" bom-ref="root"><name>root</name></component>
  </metadata>
  <components>
    <component type="library" bom-ref="pkg:maven/org.x/y@1.0">
      <supplier><name>Org X</name></supplier>
      <group>org.x</group><name>y</name><version>1.0</version>
      <hashes><hash alg="SHA-1">AA</hash></hashes>
      <licenses><license><id>Apache-2.0</id></license></licenses>
      <purl>pkg:maven/org.x/y@1.0</purl>
      <components><component type="library" bom-ref="inner"><name>inner</name></component></components>
    </component>
  </components>
  <dependencies>
    <dependency ref="root"><dependency ref="pkg:maven/org.x/y@1.0"/></dependency>
  </dependencies>
</bom>"""


def test_cyclonedx_xml_15():
    s = parse_text(CDX_XML_15)
    assert s.spec_version == "1.5"
    y = s.components["pkg:maven/org.x/y@1.0"]
    assert (y.group, y.supplier, y.license, y.hashes) == ("org.x", "Org X", "Apache-2.0", {"SHA-1": "aa"})
    assert s.tools == ["legacy-2"]
    assert s.dependencies["root"] == ["pkg:maven/org.x/y@1.0"]
    assert "inner" in s.dependencies["pkg:maven/org.x/y@1.0"]


def test_xml_doctype_refused():
    evil = '<?xml version="1.0"?><!DOCTYPE bom [<!ENTITY a "aaaa">]><bom xmlns="http://cyclonedx.org/schema/bom/1.6">&a;</bom>'
    with pytest.raises(SbomParseError, match="DOCTYPE"):
        parse_text(evil)


def test_xml_wrong_root():
    with pytest.raises(SbomParseError, match="expected CycloneDX"):
        parse_text("<html></html>")


SPDX_JSON = {
    "spdxVersion": "SPDX-2.3",
    "SPDXID": "SPDXRef-DOCUMENT",
    "name": "doc",
    "creationInfo": {"created": "2024-03-03T00:00:00Z", "creators": ["Tool: gen-1", "Person: Pat (pat@example.com)"]},
    "packages": [
        {"SPDXID": "SPDXRef-app", "name": "app", "versionInfo": "1"},
        {"SPDXID": "SPDXRef-lib", "name": "lib", "versionInfo": "2.0", "supplier": "Organization: Lib Org",
         "licenseConcluded": "NOASSERTION", "licenseDeclared": "BSD-3-Clause",
         "checksums": [{"algorithm": "SHA256", "checksumValue": "FF"}],
         "externalRefs": [{"referenceCategory": "PACKAGE_MANAGER", "referenceType": "purl",
                           "referenceLocator": "pkg:npm/lib@2.0"}]},
        {"SPDXID": "SPDXRef-dev", "name": "devtool", "versionInfo": "NOASSERTION"},
    ],
    "relationships": [
        {"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES", "relatedSpdxElement": "SPDXRef-app"},
        {"spdxElementId": "SPDXRef-app", "relationshipType": "DEPENDS_ON", "relatedSpdxElement": "SPDXRef-lib"},
        {"spdxElementId": "SPDXRef-dev", "relationshipType": "DEV_DEPENDENCY_OF", "relatedSpdxElement": "SPDXRef-app"},
    ],
}  # fmt: skip


def test_spdx_json_details():
    s = parse_text(json.dumps(SPDX_JSON))
    assert s.root == "SPDXRef-app"
    lib = s.components["SPDXRef-lib"]
    assert (lib.supplier, lib.license, lib.purl, lib.hashes) == ("Lib Org", "BSD-3-Clause", "pkg:npm/lib@2.0",
                                                                {"SHA-256": "ff"})  # fmt: skip
    assert s.components["SPDXRef-dev"].version is None
    assert s.dependencies["SPDXRef-app"] == ["SPDXRef-lib", "SPDXRef-dev"]
    assert s.tools == ["gen-1"] and s.authors == ["Pat"]


SPDX_TV = """SPDXVersion: SPDX-2.3
DataLicense: CC0-1.0
SPDXID: SPDXRef-DOCUMENT
DocumentName: tv-doc
Creator: Organization: Acme
Created: 2024-04-04T00:00:00Z
DocumentComment: <text>A comment
that spans lines: with colons
</text>

PackageName: app
SPDXID: SPDXRef-app
PackageVersion: 3.0

FileName: ./src/main.c
SPDXID: SPDXRef-file1
FileChecksum: SHA1: 1234

PackageName: zlib
SPDXID: SPDXRef-zlib
PackageVersion: 1.3
PackageSupplier: Organization: zlib project
PackageChecksum: SHA256: AB12
PackageLicenseConcluded: Zlib
ExternalRef: PACKAGE-MANAGER purl pkg:generic/zlib@1.3
ExternalRef: SECURITY cpe23Type cpe:2.3:a:zlib:zlib:1.3:*:*:*:*:*:*:*

Relationship: SPDXRef-DOCUMENT DESCRIBES SPDXRef-app
Relationship: SPDXRef-zlib DEPENDENCY_OF SPDXRef-app
"""


def test_spdx_tag_value_details():
    s = parse_text(SPDX_TV)
    assert s.name == "tv-doc"
    assert s.root == "SPDXRef-app"
    assert set(s.components) == {"SPDXRef-app", "SPDXRef-zlib"}  # file is not a package
    z = s.components["SPDXRef-zlib"]
    assert z.hashes == {"SHA-256": "ab12"}
    assert z.cpe.startswith("cpe:2.3:a:zlib")
    assert z.purl == "pkg:generic/zlib@1.3"
    assert s.dependencies["SPDXRef-app"] == ["SPDXRef-zlib"]
    assert s.authors == ["Acme"]


SPDX3 = {
    "@context": "https://spdx.org/rdf/3.0.1/spdx-context.jsonld",
    "@graph": [
        {"type": "CreationInfo", "@id": "_:ci", "created": "2025-01-01T00:00:00Z", "createdBy": ["urn:agent:org"]},
        {"type": "Organization", "spdxId": "urn:agent:org", "name": "Example Org"},
        {"type": "software_Sbom", "spdxId": "urn:sbom", "rootElement": ["urn:pkg:app"]},
        {"type": "software_Package", "spdxId": "urn:pkg:app", "name": "app", "software_packageVersion": "1.0"},
        {"type": "software_Package", "spdxId": "urn:pkg:lib", "name": "lib", "software_packageVersion": "2.0",
         "software_packageUrl": "pkg:pypi/Lib@2.0", "suppliedBy": "urn:agent:org",
         "verifiedUsing": [{"type": "Hash", "algorithm": "sha256", "hashValue": "CC"}]},
        {"type": "simplelicensing_LicenseExpression", "spdxId": "urn:lic:1",
         "simplelicensing_licenseExpression": "MIT"},
        {"type": "Relationship", "spdxId": "urn:rel:1", "from": "urn:pkg:app", "relationshipType": "dependsOn",
         "to": ["urn:pkg:lib"]},
        {"type": "Relationship", "spdxId": "urn:rel:2", "from": "urn:pkg:lib",
         "relationshipType": "hasConcludedLicense", "to": ["urn:lic:1"]},
    ],
}  # fmt: skip


def test_spdx3_basic():
    s = parse_text(json.dumps(SPDX3))
    assert s.format == "spdx3-jsonld"
    lib = s.components["urn:pkg:lib"]
    assert (lib.purl, lib.license, lib.supplier, lib.hashes) == ("pkg:pypi/lib@2.0", "MIT", "Example Org",
                                                                {"SHA-256": "cc"})  # fmt: skip
    assert s.root == "urn:pkg:app"
    assert s.dependencies["urn:pkg:app"] == ["urn:pkg:lib"]
    assert s.authors == ["Example Org"]


@pytest.mark.parametrize(
    "data,msg",
    [
        (b"", "unrecognized"),
        (b"hello", "unrecognized"),
        (b"{not json", "invalid JSON"),
        (b"[]", "unrecognized"),
        (b"[1, 2]", "unrecognized"),
        (b'{"foo": 1}', "neither CycloneDX"),
        (b"<bom", "invalid XML"),
        (b"\xff\xfe\x00\xd8", "not UTF-8"),
    ],
)
def test_bad_inputs(data, msg):
    with pytest.raises(SbomParseError, match=msg):
        parse_bytes(data)


def test_json_array_is_rejected_cleanly():
    with pytest.raises(SbomParseError):
        parse_text('[{"bomFormat": "CycloneDX"}]')


def test_utf8_bom_and_utf16():
    raw = json.dumps(CDX14).encode("utf-8-sig")
    assert parse_bytes(raw).components
    assert parse_bytes(json.dumps(CDX14).encode("utf-16")).components


def test_missing_file_is_parse_error(tmp_path):
    with pytest.raises(SbomParseError, match="cannot read"):
        parse_file(tmp_path / "nope.json")


def test_duplicate_bom_refs_are_kept_apart():
    doc = {"bomFormat": "CycloneDX", "specVersion": "1.6",
           "components": [{"bom-ref": "x", "name": "a"}, {"bom-ref": "x", "name": "b"}]}  # fmt: skip
    s = parse_text(json.dumps(doc))
    assert len(s.components) == 2
