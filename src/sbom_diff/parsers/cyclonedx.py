"""CycloneDX 1.4 to 1.6, JSON and XML."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..model import Component, Sbom, SbomParseError, normalize_hash_alg
from ._util import as_dict, as_list, as_str, clean_purl, join_licenses, license_ref_from_name

MAX_NESTING = 64


# ---------- JSON ----------


def _json_licenses(entries: Any) -> str | None:
    parts: list[str] = []
    for entry in as_list(entries):
        entry = as_dict(entry)
        if expr := as_str(entry.get("expression")):
            parts.append(expr)
            continue
        lic = as_dict(entry.get("license"))
        if lic_id := as_str(lic.get("id")):
            parts.append(lic_id)
        elif name := as_str(lic.get("name")):
            parts.append(license_ref_from_name(name))
    return join_licenses(parts)


def _json_party(x: Any) -> str | None:
    if isinstance(x, str):
        return as_str(x)
    return as_str(as_dict(x).get("name"))


def _json_component(raw: dict, fallback_ref: str) -> Component:
    name = as_str(raw.get("name"))
    hashes = {}
    for h in as_list(raw.get("hashes")):
        h = as_dict(h)
        alg, content = as_str(h.get("alg")), as_str(h.get("content"))
        if alg and content:
            hashes[normalize_hash_alg(alg)] = content.lower()
    authors = [_json_party(a) for a in as_list(raw.get("authors"))]
    author = as_str(raw.get("author")) or ", ".join(a for a in authors if a) or None
    supplier = _json_party(raw.get("supplier")) or _json_party(raw.get("manufacturer")) or as_str(raw.get("publisher"))
    return Component(
        ref=as_str(raw.get("bom-ref")) or fallback_ref,
        name=name or fallback_ref,
        name_missing=name is None,
        version=as_str(raw.get("version")),
        purl=clean_purl(raw.get("purl")),
        group=as_str(raw.get("group")),
        supplier=supplier,
        author=author,
        license=_json_licenses(raw.get("licenses")),
        hashes=hashes,
        cpe=as_str(raw.get("cpe")),
        type=as_str(raw.get("type")) or "library",
    )


def _walk_json(items: Any, sbom: Sbom, parent: str | None, depth: int, counter: list[int]) -> None:
    if depth > MAX_NESTING:
        raise SbomParseError("components nested too deeply")
    for raw in as_list(items):
        if not isinstance(raw, dict):
            continue
        counter[0] += 1
        comp = _json_component(raw, f"component-{counter[0]}")
        sbom.add_component(comp)
        if parent:
            sbom.add_edge(parent, comp.ref)
        _walk_json(raw.get("components"), sbom, comp.ref, depth + 1, counter)


def parse_cyclonedx_json(doc: dict) -> Sbom:
    meta = as_dict(doc.get("metadata"))
    sbom = Sbom(format="cyclonedx-json", spec_version=as_str(doc.get("specVersion")) or "unknown")
    sbom.serial = as_str(doc.get("serialNumber"))
    sbom.timestamp = as_str(meta.get("timestamp"))
    sbom.authors = [a for a in (_json_party(x) for x in as_list(meta.get("authors"))) if a]
    if not sbom.authors and (manu := _json_party(meta.get("manufacture")) or _json_party(meta.get("manufacturer"))):
        sbom.authors = [manu]
    tools = meta.get("tools")
    tool_items = as_list(tools) or as_list(as_dict(tools).get("components")) + as_list(as_dict(tools).get("services"))
    for t in tool_items:
        t = as_dict(t)
        if name := as_str(t.get("name")):
            sbom.tools.append(f"{name}-{as_str(t.get('version'))}" if t.get("version") else name)
    counter = [0]
    if isinstance(meta.get("component"), dict):
        root = _json_component(meta["component"], "root")
        sbom.add_component(root)
        sbom.root = root.ref
        sbom.name = root.name
        if root.supplier is None:
            root.supplier = _json_party(meta.get("supplier"))
    _walk_json(doc.get("components"), sbom, None, 0, counter)
    for dep in as_list(doc.get("dependencies")):
        dep = as_dict(dep)
        if ref := as_str(dep.get("ref")):
            sbom.dependencies.setdefault(ref, [])
            for target in as_list(dep.get("dependsOn")):
                if t := as_str(target):
                    sbom.add_edge(ref, t)
    return sbom


# ---------- XML ----------


def _local(tag: Any) -> str:
    return tag.rsplit("}", 1)[-1] if isinstance(tag, str) else ""


def _child(el: ET.Element, name: str) -> ET.Element | None:
    for c in el:
        if _local(c.tag) == name:
            return c
    return None


def _first(el: ET.Element | None, *names: str) -> ET.Element | None:
    if el is None:
        return None
    for name in names:
        found = _child(el, name)
        if found is not None:
            return found
    return None


def _children(el: ET.Element | None, name: str) -> list[ET.Element]:
    return [] if el is None else [c for c in el if _local(c.tag) == name]


def _text(el: ET.Element | None, name: str | None = None) -> str | None:
    if el is not None and name is not None:
        el = _child(el, name)
    return as_str(el.text) if el is not None else None


def _xml_licenses(el: ET.Element | None) -> str | None:
    parts: list[str] = []
    if el is None:
        return None
    for c in el:
        kind = _local(c.tag)
        if kind == "expression" and (expr := _text(c)):
            parts.append(expr)
        elif kind == "license":
            if lic_id := _text(c, "id"):
                parts.append(lic_id)
            elif name := _text(c, "name"):
                parts.append(license_ref_from_name(name))
    return join_licenses(parts)


def _xml_component(el: ET.Element, fallback_ref: str) -> Component:
    hashes = {}
    for h in _children(_child(el, "hashes"), "hash"):
        alg, content = as_str(h.get("alg")), _text(h)
        if alg and content:
            hashes[normalize_hash_alg(alg)] = content.lower()
    authors = [_text(a, "name") for a in _children(_child(el, "authors"), "author")]
    supplier_el = _first(el, "supplier", "manufacturer")
    return Component(
        ref=as_str(el.get("bom-ref")) or fallback_ref,
        name=_text(el, "name") or fallback_ref,
        name_missing=_text(el, "name") is None,
        version=_text(el, "version"),
        purl=clean_purl(_text(el, "purl")),
        group=_text(el, "group"),
        supplier=_text(supplier_el, "name") if supplier_el is not None else _text(el, "publisher"),
        author=_text(el, "author") or ", ".join(a for a in authors if a) or None,
        license=_xml_licenses(_child(el, "licenses")),
        hashes=hashes,
        cpe=_text(el, "cpe"),
        type=as_str(el.get("type")) or "library",
    )


def _walk_xml(container: ET.Element | None, sbom: Sbom, parent: str | None, depth: int, counter: list[int]) -> None:
    if depth > MAX_NESTING:
        raise SbomParseError("components nested too deeply")
    for el in _children(container, "component"):
        counter[0] += 1
        comp = _xml_component(el, f"component-{counter[0]}")
        sbom.add_component(comp)
        if parent:
            sbom.add_edge(parent, comp.ref)
        _walk_xml(_child(el, "components"), sbom, comp.ref, depth + 1, counter)


def _xml_deps(el: ET.Element, sbom: Sbom, depth: int = 0) -> None:
    if depth > MAX_NESTING:
        return
    ref = as_str(el.get("ref"))
    if ref:
        sbom.dependencies.setdefault(ref, [])
    for child in _children(el, "dependency"):
        if ref and (target := as_str(child.get("ref"))):
            sbom.add_edge(ref, target)
        _xml_deps(child, sbom, depth + 1)


def parse_cyclonedx_xml(root: ET.Element) -> Sbom:
    ns = root.tag[1:].split("}", 1)[0] if isinstance(root.tag, str) and root.tag.startswith("{") else ""
    version = (
        ns.rsplit("/", 1)[-1] if ns.startswith("http://cyclonedx.org/schema/bom/") else root.get("version", "unknown")
    )
    sbom = Sbom(format="cyclonedx-xml", spec_version=version)
    sbom.serial = as_str(root.get("serialNumber"))
    meta = _child(root, "metadata")
    counter = [0]
    if meta is not None:
        sbom.timestamp = _text(meta, "timestamp")
        sbom.authors = [a for a in (_text(x, "name") for x in _children(_child(meta, "authors"), "author")) if a]
        if not sbom.authors and (manu := _first(meta, "manufacture", "manufacturer")) is not None:
            sbom.authors = [n for n in [_text(manu, "name")] if n]
        tools = _child(meta, "tools")
        tool_els = _children(tools, "tool") + _children(
            _child(tools, "components") if tools is not None else None, "component"
        )
        for t in tool_els:
            if name := _text(t, "name"):
                ver = _text(t, "version")
                sbom.tools.append(f"{name}-{ver}" if ver else name)
        comp_el = _child(meta, "component")
        if comp_el is not None:
            root_comp = _xml_component(comp_el, "root")
            sbom.add_component(root_comp)
            sbom.root = root_comp.ref
            sbom.name = root_comp.name
            if root_comp.supplier is None and (sup := _child(meta, "supplier")) is not None:
                root_comp.supplier = _text(sup, "name")
    _walk_xml(_child(root, "components"), sbom, None, 0, counter)
    for dep in _children(_child(root, "dependencies"), "dependency"):
        _xml_deps(dep, sbom)
    return sbom
