"""Format detection and the single entry point every caller uses."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

from ..model import Sbom, SbomParseError
from .cyclonedx import parse_cyclonedx_json, parse_cyclonedx_xml
from .spdx import parse_spdx3_jsonld, parse_spdx_json, parse_spdx_tag_value

MAX_BYTES = 200 * 1024 * 1024
_DTD = re.compile(r"<!\s*(DOCTYPE|ENTITY)", re.IGNORECASE)

__all__ = ["parse_bytes", "parse_file", "detect_format", "SbomParseError"]


def _decode(data: bytes) -> str:
    for enc in ("utf-8-sig", "utf-16"):
        try:
            return data.decode(enc)
        except UnicodeDecodeError:
            continue
    raise SbomParseError("input is not UTF-8 or UTF-16 text")


def detect_format(text: str) -> str:
    head = text.lstrip()[:4096]
    if head.startswith("{"):
        return "json"
    if head.startswith("<"):
        return "xml"
    if re.search(r"^\s*SPDXVersion\s*:", head, re.MULTILINE):
        return "spdx-tag-value"
    raise SbomParseError("unrecognized SBOM format (expected CycloneDX JSON/XML or SPDX JSON/tag-value)")


def _parse_json(text: str) -> Sbom:
    try:
        doc = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        raise SbomParseError(f"invalid JSON: {exc}") from None
    if not isinstance(doc, dict):
        raise SbomParseError("JSON SBOM must be an object")
    if doc.get("bomFormat") == "CycloneDX" or ("specVersion" in doc and "components" in doc):
        return parse_cyclonedx_json(doc)
    if isinstance(doc.get("spdxVersion"), str):
        return parse_spdx_json(doc)
    ctx = json.dumps(doc.get("@context", ""))
    if "@graph" in doc and "spdx" in ctx.lower():
        return parse_spdx3_jsonld(doc)
    raise SbomParseError("JSON is neither CycloneDX (bomFormat) nor SPDX (spdxVersion / @context)")


def _parse_xml(text: str) -> Sbom:
    if _DTD.search(text):
        raise SbomParseError("XML with a DOCTYPE or ENTITY declaration is refused (entity expansion risk)")
    try:
        root = ET.fromstring(text)
    except ET.ParseError as exc:
        raise SbomParseError(f"invalid XML: {exc}") from None
    tag = root.tag if isinstance(root.tag, str) else ""
    if not (tag == "bom" or tag.endswith("}bom")):
        raise SbomParseError(f"XML root element is {tag!r}, expected CycloneDX <bom>")
    return parse_cyclonedx_xml(root)


def parse_text(text: str) -> Sbom:
    kind = detect_format(text)
    if kind == "json":
        return _parse_json(text)
    if kind == "xml":
        return _parse_xml(text)
    return parse_spdx_tag_value(text)


def parse_bytes(data: bytes, source: str | None = None) -> Sbom:
    if len(data) > MAX_BYTES:
        raise SbomParseError(f"input is larger than {MAX_BYTES} bytes")
    sbom = parse_text(_decode(data))
    sbom.source = source
    return sbom


def parse_file(path: str | Path) -> Sbom:
    p = Path(path)
    try:
        data = p.read_bytes()
    except OSError as exc:
        raise SbomParseError(f"cannot read {p}: {exc.strerror or exc}") from None
    return parse_bytes(data, source=str(path))
