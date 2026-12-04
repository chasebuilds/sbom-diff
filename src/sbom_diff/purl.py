"""Package URL (purl) parser and canonicalizer.

Follows the parsing and building rules of the purl specification
(https://github.com/package-url/purl-spec): split from the right on '#', '?' and '@',
lowercase the type, sort and lowercase qualifier keys, drop empty qualifiers, clean the
subpath, and apply type-specific rules:

- pypi: name lowercased, '_' replaced with '-'
- npm: namespace (the @scope) and name lowercased, '@' in the scope percent-encoded
- github, bitbucket: namespace and name lowercased
- maven: namespace (groupId) required, case kept
- composer, hex: namespace and name lowercased per their type definitions
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from urllib.parse import quote, unquote


class PurlError(ValueError):
    """A string that is not a valid package URL."""


_TYPE_RE = re.compile(r"^[a-zA-Z.+\-][a-zA-Z0-9.+\-]*$")
_QUAL_KEY_RE = re.compile(r"^[a-zA-Z.\-_][a-zA-Z0-9.\-_]*$")

_LOWER_NS_AND_NAME = {"npm", "github", "bitbucket", "composer", "hex"}
_NAMESPACE_REQUIRED = {"maven", "github", "bitbucket", "composer", "golang", "swift"}
_NAMESPACE_FORBIDDEN = {"pypi", "cargo", "gem", "nuget", "hackage"}


def _enc(segment: str, safe: str = ":") -> str:
    return quote(segment, safe=safe)


@dataclass(frozen=True)
class PackageURL:
    type: str
    name: str
    namespace: str | None = None
    version: str | None = None
    qualifiers: dict[str, str] = field(default_factory=dict)
    subpath: str | None = None

    def to_string(self) -> str:
        out = ["pkg:", _enc(self.type, safe="")]
        if self.namespace:
            out.append("/")
            out.append("/".join(_enc(seg) for seg in self.namespace.split("/")))
        out.append("/")
        out.append(_enc(self.name))
        if self.version is not None:
            out.append("@")
            out.append(_enc(self.version))
        if self.qualifiers:
            out.append("?")
            out.append("&".join(f"{k}={_enc(v, safe=':/')}" for k, v in sorted(self.qualifiers.items())))
        if self.subpath:
            out.append("#")
            out.append("/".join(_enc(seg) for seg in self.subpath.split("/")))
        return "".join(out)

    __str__ = to_string

    def base(self) -> str:
        """The package identity: type, namespace and name only."""
        return PackageURL(self.type, self.name, self.namespace).to_string()


def _normalize(type_: str, namespace: str | None, name: str) -> tuple[str | None, str]:
    if type_ in _LOWER_NS_AND_NAME:
        namespace = namespace.lower() if namespace else namespace
        name = name.lower()
    if type_ == "pypi":
        name = name.lower().replace("_", "-")
    return namespace, name


def parse_purl(text: str) -> PackageURL:
    """Parse and canonicalize a purl string. Raises PurlError on invalid input."""
    if not isinstance(text, str):
        raise PurlError("purl must be a string")
    s = text.strip()
    if not s:
        raise PurlError("purl is empty")

    subpath = None
    if "#" in s:
        s, raw_sub = s.rsplit("#", 1)
        segs = [unquote(p) for p in raw_sub.strip("/").split("/")]
        segs = [p for p in segs if p and p not in (".", "..")]
        subpath = "/".join(segs) or None

    qualifiers: dict[str, str] = {}
    if "?" in s:
        s, raw_q = s.rsplit("?", 1)
        for pair in raw_q.split("&"):
            if not pair:
                continue
            if "=" not in pair:
                raise PurlError(f"qualifier without '=': {pair!r}")
            k, v = pair.split("=", 1)
            k = k.lower()
            if not _QUAL_KEY_RE.match(k):
                raise PurlError(f"invalid qualifier key: {k!r}")
            if k in qualifiers:
                raise PurlError(f"duplicate qualifier key: {k!r}")
            v = unquote(v)
            if v:
                qualifiers[k] = v

    scheme, sep, rest = s.partition(":")
    if not sep or scheme.lower() != "pkg":
        raise PurlError(f"purl must start with 'pkg:': {text!r}")
    rest = rest.strip("/")

    type_, sep, rest = rest.partition("/")
    if not sep or not rest:
        raise PurlError(f"purl has no name: {text!r}")
    type_ = type_.lower()
    if not _TYPE_RE.match(type_):
        raise PurlError(f"invalid purl type: {type_!r}")

    # Version: rightmost '@' after the last '/'. An '@' inside the namespace (npm scope)
    # should be encoded as %40, but unencoded scopes are common, so accept them.
    version = None
    last_slash = rest.rfind("/")
    at = rest.rfind("@")
    if at > last_slash:
        rest, raw_v = rest[:at], rest[at + 1 :]
        version = unquote(raw_v) or None

    rest = rest.strip("/")
    if not rest:
        raise PurlError(f"purl has no name: {text!r}")
    parts = [unquote(p) for p in rest.split("/") if p]
    name = parts[-1]
    ns_parts = [p for p in parts[:-1] if p]
    namespace = "/".join(ns_parts) or None
    if not name:
        raise PurlError(f"purl has no name: {text!r}")

    if type_ in _NAMESPACE_REQUIRED and not namespace:
        raise PurlError(f"purl type {type_!r} requires a namespace: {text!r}")
    if type_ in _NAMESPACE_FORBIDDEN and namespace:
        raise PurlError(f"purl type {type_!r} does not use a namespace: {text!r}")

    namespace, name = _normalize(type_, namespace, name)
    return PackageURL(type_, name, namespace, version, qualifiers, subpath)


def canonicalize(text: str) -> str:
    return parse_purl(text).to_string()


def try_canonicalize(text: str | None) -> str | None:
    if not text:
        return None
    try:
        return canonicalize(text)
    except PurlError:
        return None
