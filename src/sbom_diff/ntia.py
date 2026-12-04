"""NTIA minimum elements check (NTIA, "The Minimum Elements For a Software Bill of
Materials", July 2021): supplier, component name, version, other unique identifier,
dependency relationship, author of SBOM data, timestamp.

The first four and the dependency relationship are scored per component (share of
components that have it); author and timestamp are document-level (0 or 1). The
score is the mean of the seven element scores, as a percentage.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .model import Sbom

ELEMENTS = [
    ("supplier", "Supplier name", "Who supplies the component (CycloneDX supplier, SPDX PackageSupplier)."),
    ("name", "Component name", "The name the supplier gives the component."),
    ("version", "Version", "The version string of the component."),
    ("unique_id", "Unique identifier", "A purl or CPE that identifies the component across SBOMs."),
    ("dependency", "Dependency relationship", "The component appears in the dependency graph."),
    ("author", "Author of SBOM data", "A person or organization named as author (a tool alone does not count)."),
    ("timestamp", "Timestamp", "When the SBOM was made."),
]


@dataclass
class ElementScore:
    id: str
    label: str
    description: str
    have: int
    total: int
    missing: list[str] = field(default_factory=list)

    @property
    def ratio(self) -> float:
        return self.have / self.total if self.total else 0.0

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "label": self.label,
            "have": self.have,
            "total": self.total,
            "ratio": round(self.ratio, 4),
            "missing": self.missing[:50],
        }


@dataclass
class QualityReport:
    elements: list[ElementScore]
    components: int
    notes: list[str] = field(default_factory=list)

    @property
    def score(self) -> float:
        return round(100 * sum(e.ratio for e in self.elements) / len(self.elements), 1)

    @property
    def complete(self) -> bool:
        return all(e.ratio == 1.0 for e in self.elements)

    def to_dict(self) -> dict:
        return {
            "score": self.score,
            "complete": self.complete,
            "components": self.components,
            "elements": [e.to_dict() for e in self.elements],
            "notes": self.notes,
        }


def score(sbom: Sbom) -> QualityReport:
    comps = list(sbom.components.values())
    total = len(comps)
    in_graph: set[str] = set()
    for src, deps in sbom.dependencies.items():
        if deps:
            in_graph.add(src)
            in_graph.update(deps)
    if sbom.root and any(sbom.dependencies.get(sbom.root, [])):
        in_graph.add(sbom.root)

    def per_component(eid: str, test) -> ElementScore:
        _, label, desc = next(e for e in ELEMENTS if e[0] == eid)
        missing = [sbom.label(c.ref) for c in comps if not test(c)]
        return ElementScore(eid, label, desc, total - len(missing), total, missing)

    notes: list[str] = []
    elements = [
        per_component("supplier", lambda c: bool(c.supplier)),
        per_component("name", lambda c: bool(c.name) and not c.name_missing),
        per_component("version", lambda c: bool(c.version)),
        per_component("unique_id", lambda c: bool(c.unique_id)),
        per_component("dependency", lambda c: c.ref in in_graph),
    ]
    _, label, desc = ELEMENTS[5]
    has_author = bool(sbom.authors)
    if not has_author and sbom.tools:
        notes.append("Only a tool is named as creator; NTIA asks for the author of the SBOM data.")
    elements.append(ElementScore("author", label, desc, int(has_author), 1, [] if has_author else ["document"]))
    _, label, desc = ELEMENTS[6]
    has_ts = bool(sbom.timestamp)
    elements.append(ElementScore("timestamp", label, desc, int(has_ts), 1, [] if has_ts else ["document"]))
    if total == 0:
        notes.append("The SBOM lists no components.")
    return QualityReport(elements, total, notes)
