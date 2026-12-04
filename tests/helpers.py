"""Tiny builder for crafted SBOM pairs."""

from sbom_diff.model import Component, Sbom


def make(pkgs: dict, deps: dict | None = None, root: str | None = "app", **meta) -> Sbom:
    """pkgs: {name: (purl, license, hashes) or purl}. deps: {name: [names]} with 'app' as root."""
    s = Sbom("test", "1.6", **meta)
    if root:
        s.add_component(Component(root, root, "1.0", purl=f"pkg:generic/{root}@1.0", type="application"))
        s.root = root
    for name, spec in pkgs.items():
        if isinstance(spec, str):
            spec = (spec, None, {})
        purl, lic, hashes = (list(spec) + [None, {}])[:3]
        version = purl.rsplit("@", 1)[1] if "@" in purl else None
        s.add_component(Component(name, name.split("#")[0], version, purl=purl, license=lic, hashes=hashes or {}))
    for src, targets in (deps or {}).items():
        for t in targets:
            s.add_edge(src, t)
    return s
