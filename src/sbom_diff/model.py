"""Format-neutral SBOM model shared by every parser, writer and check."""

from __future__ import annotations

from collections import deque
from dataclasses import dataclass, field

from .purl import PurlError, parse_purl


class SbomParseError(ValueError):
    """Raised when an input cannot be read as a supported SBOM."""


HASH_ALIASES = {
    "SHA1": "SHA-1",
    "SHA224": "SHA-224",
    "SHA256": "SHA-256",
    "SHA384": "SHA-384",
    "SHA512": "SHA-512",
    "SHA3256": "SHA3-256",
    "SHA3384": "SHA3-384",
    "SHA3512": "SHA3-512",
    "BLAKE2B256": "BLAKE2b-256",
    "BLAKE2B384": "BLAKE2b-384",
    "BLAKE2B512": "BLAKE2b-512",
    "BLAKE3": "BLAKE3",
    "MD5": "MD5",
}


def normalize_hash_alg(alg: str) -> str:
    """Map 'sha256', 'SHA256' and 'SHA-256' to one spelling ('SHA-256')."""
    key = "".join(ch for ch in str(alg).upper() if ch.isalnum())
    return HASH_ALIASES.get(key, str(alg).upper())


@dataclass
class Component:
    ref: str
    name: str
    version: str | None = None
    purl: str | None = None
    group: str | None = None
    supplier: str | None = None
    author: str | None = None
    license: str | None = None
    hashes: dict[str, str] = field(default_factory=dict)
    cpe: str | None = None
    type: str = "library"
    name_missing: bool = False  # the parser had to invent the name from the ref

    @property
    def ecosystem(self) -> str | None:
        if not self.purl:
            return None
        try:
            return parse_purl(self.purl).type
        except PurlError:
            return None

    @property
    def key(self) -> str:
        """Identity across releases: the purl without version, qualifiers or subpath."""
        if self.purl:
            try:
                return parse_purl(self.purl).base()
            except PurlError:
                pass
        prefix = f"{self.group.lower()}/" if self.group else ""
        return f"name:{prefix}{self.name.lower()}"

    @property
    def unique_id(self) -> str | None:
        return self.purl or self.cpe

    def to_dict(self) -> dict:
        return {
            "ref": self.ref,
            "name": self.name,
            "version": self.version,
            "purl": self.purl,
            "group": self.group,
            "supplier": self.supplier,
            "author": self.author,
            "license": self.license,
            "hashes": dict(sorted(self.hashes.items())),
            "cpe": self.cpe,
            "type": self.type,
        }


@dataclass
class Sbom:
    format: str
    spec_version: str
    components: dict[str, Component] = field(default_factory=dict)
    dependencies: dict[str, list[str]] = field(default_factory=dict)
    root: str | None = None
    name: str | None = None
    timestamp: str | None = None
    authors: list[str] = field(default_factory=list)
    tools: list[str] = field(default_factory=list)
    serial: str | None = None
    source: str | None = None

    def add_component(self, comp: Component) -> None:
        ref = comp.ref
        n = 1
        while ref in self.components:
            n += 1
            ref = f"{comp.ref}#{n}"
        comp.ref = ref
        self.components[ref] = comp

    def add_edge(self, src: str, dst: str) -> None:
        if src == dst:
            return
        targets = self.dependencies.setdefault(src, [])
        if dst not in targets:
            targets.append(dst)

    def roots(self) -> list[str]:
        """The declared root if there is one, else every node nothing depends on."""
        if self.root and (self.root in self.components or self.root in self.dependencies):
            return [self.root]
        targets = {d for deps in self.dependencies.values() for d in deps}
        nodes = list(self.components) + [r for r in self.dependencies if r not in self.components]
        roots = [r for r in nodes if r not in targets]
        return roots or nodes[:1]

    def depths(self) -> dict[str, int]:
        """Shortest distance from a root to every reachable ref (root = 0)."""
        return {ref: len(path) - 1 for ref, path in self.shortest_paths().items()}

    def shortest_paths(self) -> dict[str, list[str]]:
        paths: dict[str, list[str]] = {}
        queue: deque[str] = deque()
        for r in self.roots():
            paths[r] = [r]
            queue.append(r)
        while queue:
            cur = queue.popleft()
            for nxt in self.dependencies.get(cur, []):
                if nxt not in paths:
                    paths[nxt] = paths[cur] + [nxt]
                    queue.append(nxt)
        return paths

    def label(self, ref: str) -> str:
        comp = self.components.get(ref)
        if comp is None:
            return ref
        return f"{comp.name}@{comp.version}" if comp.version else comp.name

    def to_dict(self) -> dict:
        return {
            "format": self.format,
            "spec_version": self.spec_version,
            "name": self.name,
            "timestamp": self.timestamp,
            "authors": self.authors,
            "tools": self.tools,
            "serial": self.serial,
            "root": self.root,
            "components": [c.to_dict() for c in self.components.values()],
            "dependencies": {k: list(v) for k, v in self.dependencies.items()},
        }
