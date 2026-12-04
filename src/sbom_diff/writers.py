"""Write the common subset back out as CycloneDX 1.6 (JSON, XML) or SPDX 2.3 (JSON, tag-value).

The common subset: document name, timestamp, authors, tools, and per component the
name, version, purl, cpe, supplier, author, license expression, hashes and the
dependency graph. Anything else (services, vulnerabilities, files, snippets,
annotations) is dropped, and ``convert`` says so in its notes.
"""

from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from datetime import UTC, datetime

from . import __version__
from .model import Component, Sbom
from .spdx_expr import ExpressionError, license_ids, parse

_SPDX_ALG = {"SHA-1": "SHA1", "SHA-224": "SHA224", "SHA-256": "SHA256", "SHA-384": "SHA384", "SHA-512": "SHA512",
             "SHA3-256": "SHA3-256", "SHA3-384": "SHA3-384", "SHA3-512": "SHA3-512", "MD5": "MD5",
             "BLAKE2b-256": "BLAKE2b-256", "BLAKE2b-384": "BLAKE2b-384", "BLAKE2b-512": "BLAKE2b-512",
             "BLAKE3": "BLAKE3"}  # fmt: skip


def _now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _stable_uuid(sbom: Sbom, timestamp: str) -> uuid.UUID:
    """Same input, same id: keeps converted output reproducible."""
    seed = "|".join([sbom.name or "", timestamp, *sorted(c.purl or c.ref for c in sbom.components.values())])
    return uuid.uuid5(uuid.NAMESPACE_URL, "sbom-diff:" + seed)


def _cdx_licenses(expr: str | None) -> list[dict]:
    if not expr:
        return []
    try:
        node = parse(expr)
    except ExpressionError:
        return [{"license": {"name": expr}}]
    ids = license_ids(node)
    if len(ids) == 1 and str(node) == ids[0]:
        return [{"license": {"id": ids[0]}}]
    return [{"expression": str(node)}]


def _cdx_component(c: Component) -> dict:
    out: dict = {"type": c.type if c.type in _CDX_TYPES else "library", "bom-ref": c.ref, "name": c.name}
    if c.group:
        out["group"] = c.group
    if c.version:
        out["version"] = c.version
    if c.supplier:
        out["supplier"] = {"name": c.supplier}
    if c.author:
        out["authors"] = [{"name": c.author}]
    if c.hashes:
        out["hashes"] = [{"alg": alg, "content": val} for alg, val in sorted(c.hashes.items())]
    if lic := _cdx_licenses(c.license):
        out["licenses"] = lic
    if c.cpe:
        out["cpe"] = c.cpe
    if c.purl:
        out["purl"] = c.purl
    return out


_CDX_TYPES = {"application", "framework", "library", "container", "platform", "operating-system", "device",
              "device-driver", "firmware", "file", "machine-learning-model", "data", "cryptographic-asset"}  # fmt: skip


def to_cyclonedx(sbom: Sbom, timestamp: str | None = None) -> dict:
    ts = timestamp or sbom.timestamp or _now()
    meta: dict = {"timestamp": ts}
    tools = [{"type": "application", "name": t} for t in sbom.tools if not t.startswith("sbom-diff")]
    tools.append({"type": "application", "name": "sbom-diff", "version": __version__})
    meta["tools"] = {"components": tools}
    if sbom.authors:
        meta["authors"] = [{"name": a} for a in sbom.authors]
    root = sbom.components.get(sbom.root) if sbom.root else None
    if root:
        meta["component"] = _cdx_component(root)
    doc = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": sbom.serial
        if (sbom.serial or "").startswith("urn:uuid:")
        else f"urn:uuid:{_stable_uuid(sbom, ts)}",
        "version": 1,
        "metadata": meta,
        "components": [_cdx_component(c) for ref, c in sbom.components.items() if ref != sbom.root],
        "dependencies": [{"ref": ref, "dependsOn": list(deps)} for ref, deps in sbom.dependencies.items()],
    }
    return doc


def _spdx_id(ref: str, used: set[str]) -> str:
    base = ref if ref.startswith("SPDXRef-") else "SPDXRef-" + re.sub(r"[^A-Za-z0-9.\-]+", "-", ref).strip("-")
    cand, n = base, 1
    while cand in used or cand == "SPDXRef-":
        n += 1
        cand = f"{base}-{n}"
    used.add(cand)
    return cand


def to_spdx(sbom: Sbom, timestamp: str | None = None) -> dict:
    used: set[str] = {"SPDXRef-DOCUMENT"}
    ids = {ref: _spdx_id(ref, used) for ref in sbom.components}
    for ref in sbom.dependencies:
        ids.setdefault(ref, _spdx_id(ref, used))
    packages = []
    for ref, c in sbom.components.items():
        pkg: dict = {
            "SPDXID": ids[ref],
            "name": c.name,
            "downloadLocation": "NOASSERTION",
            "filesAnalyzed": False,
            "licenseConcluded": c.license or "NOASSERTION",
            "licenseDeclared": "NOASSERTION",
            "copyrightText": "NOASSERTION",
        }
        if c.version:
            pkg["versionInfo"] = c.version
        pkg["supplier"] = f"Organization: {c.supplier}" if c.supplier else "NOASSERTION"
        if c.author:
            pkg["originator"] = f"Person: {c.author}"
        if c.hashes:
            pkg["checksums"] = [
                {"algorithm": _SPDX_ALG.get(alg, alg.replace("-", "")), "checksumValue": val}
                for alg, val in sorted(c.hashes.items())
            ]
        refs = []
        if c.purl:
            refs.append({"referenceCategory": "PACKAGE-MANAGER", "referenceType": "purl", "referenceLocator": c.purl})
        if c.cpe:
            kind = "cpe23Type" if c.cpe.startswith("cpe:2.3:") else "cpe22Type"
            refs.append({"referenceCategory": "SECURITY", "referenceType": kind, "referenceLocator": c.cpe})
        if refs:
            pkg["externalRefs"] = refs
        packages.append(pkg)
    rels = []
    if sbom.root and sbom.root in ids:
        rels.append({"spdxElementId": "SPDXRef-DOCUMENT", "relationshipType": "DESCRIBES",
                     "relatedSpdxElement": ids[sbom.root]})  # fmt: skip
    for src, deps in sbom.dependencies.items():
        for dst in deps:
            if dst in ids:
                rels.append(
                    {"spdxElementId": ids[src], "relationshipType": "DEPENDS_ON", "relatedSpdxElement": ids[dst]}
                )
    creators = [f"Organization: {a}" for a in sbom.authors]
    creators += [f"Tool: {t}" for t in sbom.tools if not t.startswith("sbom-diff")]
    creators.append(f"Tool: sbom-diff-{__version__}")
    name = sbom.name or "sbom"
    ts = timestamp or sbom.timestamp or _now()
    return {
        "spdxVersion": "SPDX-2.3",
        "dataLicense": "CC0-1.0",
        "SPDXID": "SPDXRef-DOCUMENT",
        "name": name,
        "documentNamespace": sbom.serial
        if (sbom.serial or "").startswith("http")
        else f"https://example.com/spdxdocs/{re.sub(r'[^A-Za-z0-9.-]+', '-', name)}-{_stable_uuid(sbom, ts)}",
        "creationInfo": {"created": ts, "creators": creators},
        "packages": packages,
        "relationships": rels,
    }


CDX_NS = "http://cyclonedx.org/schema/bom/1.6"


def _xml_component(parent: ET.Element, comp: dict, tag: str = "component") -> None:
    el = ET.SubElement(parent, tag, {"type": comp["type"], "bom-ref": comp["bom-ref"]})
    if "supplier" in comp:
        ET.SubElement(ET.SubElement(el, "supplier"), "name").text = comp["supplier"]["name"]
    if "authors" in comp:
        authors = ET.SubElement(el, "authors")
        for a in comp["authors"]:
            ET.SubElement(ET.SubElement(authors, "author"), "name").text = a["name"]
    if "group" in comp:
        ET.SubElement(el, "group").text = comp["group"]
    ET.SubElement(el, "name").text = comp["name"]
    if "version" in comp:
        ET.SubElement(el, "version").text = comp["version"]
    if "hashes" in comp:
        hashes = ET.SubElement(el, "hashes")
        for h in comp["hashes"]:
            ET.SubElement(hashes, "hash", {"alg": h["alg"]}).text = h["content"]
    if "licenses" in comp:
        lic_el = ET.SubElement(el, "licenses")
        for entry in comp["licenses"]:
            if "expression" in entry:
                ET.SubElement(lic_el, "expression").text = entry["expression"]
            else:
                lic = ET.SubElement(lic_el, "license")
                key = "id" if "id" in entry["license"] else "name"
                ET.SubElement(lic, key).text = entry["license"][key]
    if "cpe" in comp:
        ET.SubElement(el, "cpe").text = comp["cpe"]
    if "purl" in comp:
        ET.SubElement(el, "purl").text = comp["purl"]


def to_cyclonedx_xml(sbom: Sbom, timestamp: str | None = None) -> str:
    doc = to_cyclonedx(sbom, timestamp)
    root = ET.Element("bom", {"xmlns": CDX_NS, "serialNumber": doc["serialNumber"], "version": "1"})
    meta = ET.SubElement(root, "metadata")
    ET.SubElement(meta, "timestamp").text = doc["metadata"]["timestamp"]
    tools = ET.SubElement(ET.SubElement(meta, "tools"), "components")
    for t in doc["metadata"]["tools"]["components"]:
        tool = ET.SubElement(tools, "component", {"type": "application"})
        ET.SubElement(tool, "name").text = t["name"]
        if "version" in t:
            ET.SubElement(tool, "version").text = t["version"]
    if "authors" in doc["metadata"]:
        authors = ET.SubElement(meta, "authors")
        for a in doc["metadata"]["authors"]:
            ET.SubElement(ET.SubElement(authors, "author"), "name").text = a["name"]
    if "component" in doc["metadata"]:
        _xml_component(meta, doc["metadata"]["component"])
    comps = ET.SubElement(root, "components")
    for c in doc["components"]:
        _xml_component(comps, c)
    deps = ET.SubElement(root, "dependencies")
    for d in doc["dependencies"]:
        dep = ET.SubElement(deps, "dependency", {"ref": d["ref"]})
        for target in d["dependsOn"]:
            ET.SubElement(dep, "dependency", {"ref": target})
    ET.indent(root)
    return '<?xml version="1.0" encoding="UTF-8"?>\n' + ET.tostring(root, encoding="unicode") + "\n"


def to_spdx_tag_value(sbom: Sbom, timestamp: str | None = None) -> str:
    doc = to_spdx(sbom, timestamp)
    out = [
        f"SPDXVersion: {doc['spdxVersion']}",
        f"DataLicense: {doc['dataLicense']}",
        f"SPDXID: {doc['SPDXID']}",
        f"DocumentName: {doc['name']}",
        f"DocumentNamespace: {doc['documentNamespace']}",
        *[f"Creator: {c}" for c in doc["creationInfo"]["creators"]],
        f"Created: {doc['creationInfo']['created']}",
    ]
    for p in doc["packages"]:
        out += ["", f"PackageName: {p['name']}", f"SPDXID: {p['SPDXID']}"]
        if "versionInfo" in p:
            out.append(f"PackageVersion: {p['versionInfo']}")
        out.append(f"PackageSupplier: {p['supplier']}")
        if "originator" in p:
            out.append(f"PackageOriginator: {p['originator']}")
        out += [f"PackageDownloadLocation: {p['downloadLocation']}", "FilesAnalyzed: false"]
        for ch in p.get("checksums", []):
            out.append(f"PackageChecksum: {ch['algorithm']}: {ch['checksumValue']}")
        out += [f"PackageLicenseConcluded: {p['licenseConcluded']}", f"PackageLicenseDeclared: {p['licenseDeclared']}",
                f"PackageCopyrightText: {p['copyrightText']}"]  # fmt: skip
        for ref in p.get("externalRefs", []):
            out.append(f"ExternalRef: {ref['referenceCategory']} {ref['referenceType']} {ref['referenceLocator']}")
    out.append("")
    for r in doc["relationships"]:
        out.append(f"Relationship: {r['spdxElementId']} {r['relationshipType']} {r['relatedSpdxElement']}")
    return "\n".join(out) + "\n"


TARGETS = ("spdx", "spdx-tv", "cyclonedx", "cyclonedx-xml")


def convert(sbom: Sbom, target: str) -> tuple[str, list[str]]:
    """Return the converted document as text, plus notes about what did not carry over."""
    notes = []
    if target.startswith("spdx"):
        if any(c.group for c in sbom.components.values()):
            notes.append("CycloneDX 'group' has no SPDX 2.3 field; it is kept only inside the purl.")
        if target == "spdx-tv":
            return to_spdx_tag_value(sbom), notes
        return json.dumps(to_spdx(sbom), indent=2, ensure_ascii=False) + "\n", notes
    if target.startswith("cyclonedx"):
        if sbom.format.startswith("spdx") and sbom.root is None:
            notes.append("No DESCRIBES relationship: metadata.component is left empty.")
        if target == "cyclonedx-xml":
            return to_cyclonedx_xml(sbom), notes
        return json.dumps(to_cyclonedx(sbom), indent=2, ensure_ascii=False) + "\n", notes
    raise ValueError(f"unknown target format {target!r} (use one of {', '.join(TARGETS)})")
