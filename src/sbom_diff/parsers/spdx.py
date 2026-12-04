"""SPDX 2.3 (JSON and tag-value) and a basic SPDX 3.0 JSON-LD reader."""

from __future__ import annotations

import re
from typing import Any

from ..model import Component, Sbom, normalize_hash_alg
from ._util import as_dict, as_list, as_str, clean_expression, clean_purl, party_name, value_or_none

# relationship type -> direction: +1 means "element depends on related", -1 the reverse
_REL_DIRECTION = {
    "DEPENDS_ON": 1,
    "CONTAINS": 1,
    "DEPENDENCY_OF": -1,
    "CONTAINED_BY": -1,
    "DEV_DEPENDENCY_OF": -1,
    "BUILD_DEPENDENCY_OF": -1,
    "RUNTIME_DEPENDENCY_OF": -1,
    "OPTIONAL_DEPENDENCY_OF": -1,
    "PROVIDED_DEPENDENCY_OF": -1,
    "TEST_DEPENDENCY_OF": -1,
}


def _split_creators(sbom: Sbom, creators: list[Any]) -> None:
    for c in creators:
        s = as_str(c)
        if not s:
            continue
        kind, _, _ = s.partition(":")
        name = party_name(s)
        if not name:
            continue
        if kind.strip().lower() == "tool":
            sbom.tools.append(name)
        else:
            sbom.authors.append(name)


def _apply_relationship(sbom: Sbom, a: str | None, rel: str | None, b: str | None, doc_id: str | None) -> None:
    if not a or not rel or not b:
        return
    rel = rel.upper()
    if rel == "DESCRIBES" and a == doc_id:
        sbom.root = sbom.root or b
        return
    if rel == "DESCRIBED_BY" and b == doc_id:
        sbom.root = sbom.root or a
        return
    direction = _REL_DIRECTION.get(rel)
    if direction == 1:
        sbom.add_edge(a, b)
    elif direction == -1:
        sbom.add_edge(b, a)


def _package_license(concluded: Any, declared: Any) -> str | None:
    return clean_expression(value_or_none(concluded) or value_or_none(declared))


# ---------- SPDX 2.3 JSON ----------


def parse_spdx_json(doc: dict) -> Sbom:
    version = (as_str(doc.get("spdxVersion")) or "SPDX-2.3").removeprefix("SPDX-")
    sbom = Sbom(format="spdx-json", spec_version=version)
    doc_id = as_str(doc.get("SPDXID")) or "SPDXRef-DOCUMENT"
    sbom.name = as_str(doc.get("name"))
    sbom.serial = as_str(doc.get("documentNamespace"))
    info = as_dict(doc.get("creationInfo"))
    sbom.timestamp = as_str(info.get("created"))
    _split_creators(sbom, as_list(info.get("creators")))
    for i, pkg in enumerate(as_list(doc.get("packages"))):
        if not isinstance(pkg, dict):
            continue
        ref = as_str(pkg.get("SPDXID")) or f"SPDXRef-package-{i}"
        purl = None
        cpe = None
        for ext in as_list(pkg.get("externalRefs")):
            ext = as_dict(ext)
            rtype = (as_str(ext.get("referenceType")) or "").lower()
            loc = as_str(ext.get("referenceLocator"))
            if rtype == "purl" and loc and purl is None:
                purl = clean_purl(loc)
            elif rtype.startswith("cpe") and loc and cpe is None:
                cpe = loc
        hashes = {}
        for ch in as_list(pkg.get("checksums")):
            ch = as_dict(ch)
            alg, val = as_str(ch.get("algorithm")), as_str(ch.get("checksumValue"))
            if alg and val:
                hashes[normalize_hash_alg(alg)] = val.lower()
        sbom.add_component(
            Component(
                ref=ref,
                name=as_str(pkg.get("name")) or ref,
                name_missing=as_str(pkg.get("name")) is None,
                version=value_or_none(pkg.get("versionInfo")),
                purl=purl,
                supplier=party_name(pkg.get("supplier")),
                author=party_name(pkg.get("originator")),
                license=_package_license(pkg.get("licenseConcluded"), pkg.get("licenseDeclared")),
                hashes=hashes,
                cpe=cpe,
                type=(as_str(pkg.get("primaryPackagePurpose")) or "library").lower(),
            )
        )
    for described in as_list(doc.get("documentDescribes")):
        if (d := as_str(described)) and sbom.root is None:
            sbom.root = d
    for rel in as_list(doc.get("relationships")):
        rel = as_dict(rel)
        _apply_relationship(
            sbom,
            as_str(rel.get("spdxElementId")),
            as_str(rel.get("relationshipType")),
            as_str(rel.get("relatedSpdxElement")),
            doc_id,
        )
    if sbom.root in sbom.components:
        sbom.name = sbom.name or sbom.components[sbom.root].name
    return sbom


# ---------- SPDX 2.3 tag-value ----------

_TEXT_BLOCK = re.compile(r"<text>.*?</text>", re.DOTALL)


def _tv_pairs(text: str) -> list[tuple[str, str]]:
    # Multi-line <text> values: collapse them onto one line so the line split works.
    text = _TEXT_BLOCK.sub(lambda m: m.group(0).replace("\n", " ").replace("\r", " "), text)
    pairs = []
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or ":" not in line:
            continue
        tag, _, value = line.partition(":")
        value = value.strip()
        if value.startswith("<text>"):
            value = value.removeprefix("<text>").removesuffix("</text>").strip()
        pairs.append((tag.strip(), value))
    return pairs


def parse_spdx_tag_value(text: str) -> Sbom:
    sbom = Sbom(format="spdx-tag-value", spec_version="2.3")
    doc_id = "SPDXRef-DOCUMENT"
    creators: list[str] = []
    rels: list[tuple[str, str, str]] = []
    pkg: dict[str, Any] | None = None
    packages: list[dict[str, Any]] = []
    in_file = False
    for tag, value in _tv_pairs(text):
        if tag == "SPDXVersion":
            sbom.spec_version = value.removeprefix("SPDX-") or "2.3"
        elif tag == "PackageName":
            pkg = {"name": value, "checksums": {}}
            packages.append(pkg)
            in_file = False
        elif tag in ("FileName", "SnippetSPDXID"):
            in_file = True
        elif tag == "Relationship":
            parts = value.split()
            if len(parts) >= 3:
                rels.append((parts[0], parts[1], parts[2]))
        elif tag == "Creator":
            creators.append(value)
        elif tag == "Created":
            sbom.timestamp = value
        elif tag == "DocumentName":
            sbom.name = value
        elif tag == "DocumentNamespace":
            sbom.serial = value
        elif tag == "SPDXID":
            if pkg is None and not in_file:
                doc_id = value
            elif pkg is not None and not in_file:
                pkg["SPDXID"] = value
        elif pkg is not None and not in_file:
            if tag == "PackageChecksum" and ":" in value:
                alg, _, val = value.partition(":")
                if val.strip():
                    pkg["checksums"][normalize_hash_alg(alg.strip())] = val.strip().lower()
            elif tag == "ExternalRef":
                parts = value.split()
                if len(parts) >= 3 and parts[1].lower() == "purl":
                    pkg.setdefault("purl", parts[2])
                elif len(parts) >= 3 and parts[1].lower().startswith("cpe"):
                    pkg.setdefault("cpe", parts[2])
            else:
                pkg.setdefault(tag, value)
    _split_creators(sbom, creators)
    for i, p in enumerate(packages):
        ref = p.get("SPDXID") or f"SPDXRef-package-{i}"
        sbom.add_component(
            Component(
                ref=ref,
                name=p["name"] or ref,
                name_missing=not p["name"],
                version=value_or_none(p.get("PackageVersion")),
                purl=clean_purl(p.get("purl")),
                supplier=party_name(p.get("PackageSupplier")),
                author=party_name(p.get("PackageOriginator")),
                license=_package_license(p.get("PackageLicenseConcluded"), p.get("PackageLicenseDeclared")),
                hashes=p["checksums"],
                cpe=p.get("cpe"),
                type=(p.get("PrimaryPackagePurpose") or "library").lower(),
            )
        )
    for a, rel, b in rels:
        _apply_relationship(sbom, a, rel, b, doc_id)
    if sbom.root in sbom.components:
        sbom.name = sbom.name or sbom.components[sbom.root].name
    return sbom


# ---------- SPDX 3.0 JSON-LD (basic) ----------

_SPDX3_DEP = {"dependsOn": 1, "contains": 1}


def _spdx3_type(el: dict) -> str:
    t = as_str(el.get("type")) or as_str(el.get("@type")) or ""
    return t.rsplit("/", 1)[-1]


def _spdx3_id(el: dict) -> str | None:
    return as_str(el.get("spdxId")) or as_str(el.get("@id"))


def parse_spdx3_jsonld(doc: dict) -> Sbom:
    sbom = Sbom(format="spdx3-jsonld", spec_version="3.0")
    graph = [g for g in as_list(doc.get("@graph")) if isinstance(g, dict)]
    by_id = {i: g for g in graph if (i := _spdx3_id(g))}
    for el in graph:
        t = _spdx3_type(el)
        if t == "CreationInfo" and sbom.timestamp is None:
            sbom.timestamp = as_str(el.get("created"))
            for who in as_list(el.get("createdBy")):
                agent = by_id.get(as_str(who) or "", {})
                name = as_str(agent.get("name")) or as_str(who)
                if name:
                    sbom.authors.append(name)
            for tool in as_list(el.get("createdUsing")):
                name = as_str(by_id.get(as_str(tool) or "", {}).get("name")) or as_str(tool)
                if name:
                    sbom.tools.append(name)
        elif t in ("SpdxDocument", "software_Sbom", "Sbom"):
            sbom.name = sbom.name or as_str(el.get("name"))
            if sbom.root is None:
                roots = as_list(el.get("rootElement"))
                if roots and t != "SpdxDocument":
                    sbom.root = as_str(roots[0])
        elif t in ("software_Package", "Package"):
            ref = _spdx3_id(el) or f"pkg-{len(sbom.components)}"
            hashes = {}
            for h in as_list(el.get("verifiedUsing")):
                h = as_dict(h)
                alg, val = as_str(h.get("algorithm")), as_str(h.get("hashValue"))
                if alg and val:
                    hashes[normalize_hash_alg(alg)] = val.lower()
            supplier = as_str(el.get("suppliedBy"))
            supplier = as_str(by_id.get(supplier or "", {}).get("name")) or supplier
            sbom.add_component(
                Component(
                    ref=ref,
                    name=as_str(el.get("name")) or ref,
                    name_missing=as_str(el.get("name")) is None,
                    version=as_str(el.get("software_packageVersion")) or as_str(el.get("packageVersion")),
                    purl=clean_purl(el.get("software_packageUrl") or el.get("packageUrl")),
                    supplier=supplier,
                    hashes=hashes,
                )
            )
    licenses: dict[str, str] = {}
    for el in graph:
        if _spdx3_type(el) != "Relationship":
            continue
        src = as_str(el.get("from"))
        rel = as_str(el.get("relationshipType")) or ""
        for dst in as_list(el.get("to")):
            dst = as_str(dst)
            if not src or not dst:
                continue
            if rel in ("hasConcludedLicense", "hasDeclaredLicense"):
                target = by_id.get(dst, {})
                expr = as_str(target.get("simplelicensing_licenseExpression")) or as_str(target.get("name"))
                if expr and (rel == "hasConcludedLicense" or src not in licenses):
                    licenses[src] = expr
            elif rel == "describes" and sbom.root is None:
                sbom.root = dst
            elif _SPDX3_DEP.get(rel) == 1:
                sbom.add_edge(src, dst)
    for ref, expr in licenses.items():
        if ref in sbom.components:
            sbom.components[ref].license = clean_expression(expr)
    return sbom
