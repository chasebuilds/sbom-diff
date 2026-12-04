"""Bundled subset of the SPDX License List with this project's category grouping."""

from __future__ import annotations

import json
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources


@dataclass(frozen=True)
class LicenseInfo:
    id: str
    name: str
    osi: bool
    category: str
    deprecated: bool = False
    replaced_by: str | None = None


class LicenseDB:
    def __init__(
        self,
        version: str,
        licenses: dict[str, LicenseInfo],
        exceptions: dict[str, str],
        categories: dict[str, str],
    ) -> None:
        self.version = version
        self.licenses = licenses
        self.exceptions = exceptions
        self.categories = categories
        self._lower = {k.lower(): v for k, v in licenses.items()}
        self._lower_exc = {k.lower(): k for k in exceptions}

    def lookup(self, license_id: str, or_later: bool = False) -> LicenseInfo | None:
        """Case-insensitive lookup. 'GPL-2.0' with '+' resolves to GPL-2.0-or-later."""
        key = license_id.lower()
        if or_later:
            base = key.removesuffix("-only").removesuffix("-or-later")
            hit = self._lower.get(f"{base}-or-later")
            if hit:
                return hit
        return self._lower.get(key)

    def canonical_id(self, license_id: str) -> str | None:
        info = self._lower.get(license_id.lower())
        return info.id if info else None

    def canonical_exception(self, exc_id: str) -> str | None:
        return self._lower_exc.get(exc_id.lower())


@lru_cache(maxsize=1)
def load_db() -> LicenseDB:
    text = resources.files("sbom_diff").joinpath("data/spdx_licenses.json").read_text(encoding="utf-8")
    raw = json.loads(text)
    licenses = {
        item["id"]: LicenseInfo(
            id=item["id"],
            name=item["name"],
            osi=bool(item.get("osi")),
            category=item["category"],
            deprecated=bool(item.get("deprecated")),
            replaced_by=item.get("replacedBy"),
        )
        for item in raw["licenses"]
    }
    exceptions = {item["id"]: item["name"] for item in raw["exceptions"]}
    return LicenseDB(raw["licenseListVersion"], licenses, exceptions, raw["categories"])
