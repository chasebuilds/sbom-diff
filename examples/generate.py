"""Generate the example SBOMs for a fictional app ("harbor-shop") at two releases.

Run from the repo root:  python examples/generate.py

Every package is a real public package identifier except the fictional ones
(harbor-shop itself, harbor-utils and @harbor/report-widgets). Versions, hashes and
the dependency graph are synthetic. Hashes are sha256 of a fixed string, not of
the real artifacts.
"""

from __future__ import annotations

import hashlib
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "src"))

from sbom_diff.model import Component, Sbom  # noqa: E402
from sbom_diff.writers import to_cyclonedx, to_cyclonedx_xml, to_spdx, to_spdx_tag_value  # noqa: E402

ORG = "Harbor Example Co"


def h(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


# name: (purl without version, license, supplier in v1, supplier in v2)
PACKAGES = {
    "flask": ("pkg:pypi/flask", "BSD-3-Clause", None, "Pallets"),
    "werkzeug": ("pkg:pypi/werkzeug", "BSD-3-Clause", None, "Pallets"),
    "jinja2": ("pkg:pypi/jinja2", "BSD-3-Clause", None, "Pallets"),
    "markupsafe": ("pkg:pypi/markupsafe", "BSD-3-Clause", None, "Pallets"),
    "itsdangerous": ("pkg:pypi/itsdangerous", "BSD-3-Clause", None, "Pallets"),
    "click": ("pkg:pypi/click", "BSD-3-Clause", None, "Pallets"),
    "blinker": ("pkg:pypi/blinker", "MIT", None, "Pallets"),
    "requests": ("pkg:pypi/requests", "Apache-2.0", None, "Python Software Foundation"),
    "urllib3": ("pkg:pypi/urllib3", "MIT", None, "urllib3 maintainers"),
    "certifi": ("pkg:pypi/certifi", "MPL-2.0", None, "certifi maintainers"),
    "idna": ("pkg:pypi/idna", "BSD-3-Clause", None, "idna maintainers"),
    "chardet": ("pkg:pypi/chardet", "LGPL-2.1-or-later", None, None),
    "charset-normalizer": ("pkg:pypi/charset-normalizer", "MIT", None, "charset-normalizer maintainers"),
    "pyyaml": ("pkg:pypi/pyyaml", "MIT", None, "The YAML Project"),
    "psycopg2": ("pkg:pypi/psycopg2", "LGPL-3.0-or-later", None, "psycopg maintainers"),
    "flask-limiter": ("pkg:pypi/flask-limiter", "MIT", None, "flask-limiter maintainers"),
    "limits": ("pkg:pypi/limits", "MIT", None, "limits maintainers"),
    "deprecated": ("pkg:pypi/deprecated", "MIT", None, None),
    "harbor-utils": ("pkg:pypi/harbor-utils", "MIT", ORG, ORG),
    "react": ("pkg:npm/react", "MIT", "Meta", "Meta"),
    "loose-envify": ("pkg:npm/loose-envify", "MIT", None, None),
    "js-tokens": ("pkg:npm/js-tokens", "MIT", None, None),
    "lodash": ("pkg:npm/lodash", "MIT", "OpenJS Foundation", "OpenJS Foundation"),
    "jszip": ("pkg:npm/jszip", "MIT OR GPL-3.0-or-later", None, "jszip maintainers"),
    "pako": ("pkg:npm/pako", "MIT AND Zlib", None, "pako maintainers"),
    "axios": ("pkg:npm/axios", "MIT", None, "axios maintainers"),
    "follow-redirects": ("pkg:npm/follow-redirects", "MIT", None, None),
    "@harbor/report-widgets": ("pkg:npm/%40harbor/report-widgets", "AGPL-3.0-only", ORG, ORG),
    "chart.js": ("pkg:npm/chart.js", "MIT", None, "Chart.js contributors"),
    "log4j-core": ("pkg:maven/org.apache.logging.log4j/log4j-core", "Apache-2.0",
                   "The Apache Software Foundation", "The Apache Software Foundation"),
    "log4j-api": ("pkg:maven/org.apache.logging.log4j/log4j-api", "Apache-2.0",
                  "The Apache Software Foundation", "The Apache Software Foundation"),
    "jackson-databind": ("pkg:maven/com.fasterxml.jackson.core/jackson-databind", "Apache-2.0",
                         "FasterXML", "FasterXML"),
    "jackson-core": ("pkg:maven/com.fasterxml.jackson.core/jackson-core", "Apache-2.0", "FasterXML", "FasterXML"),
    "jackson-annotations": ("pkg:maven/com.fasterxml.jackson.core/jackson-annotations", "Apache-2.0",
                            "FasterXML", "FasterXML"),
}  # fmt: skip

V1 = {
    "versions": {
        "flask": "2.3.3", "werkzeug": "2.3.8", "jinja2": "3.1.2", "markupsafe": "2.1.3", "itsdangerous": "2.1.2",
        "click": "8.1.7", "requests": "2.31.0", "urllib3": "1.26.18", "certifi": "2024.7.4", "idna": "3.6",
        "chardet": "5.2.0", "pyyaml": "6.0.1", "psycopg2": "2.9.9", "harbor-utils": "0.9.0",
        "react": "18.2.0", "loose-envify": "1.4.0", "js-tokens": "4.0.0", "lodash": "4.17.20", "jszip": "3.10.1",
        "pako": "1.0.11", "axios": "1.6.0", "follow-redirects": "1.15.3",
        "log4j-core": "2.14.1", "log4j-api": "2.14.1", "jackson-databind": "2.15.2", "jackson-core": "2.15.2",
        "jackson-annotations": "2.15.2",
    },
    "deps": {
        "ROOT": ["flask", "requests", "pyyaml", "psycopg2", "harbor-utils", "react", "lodash", "jszip", "axios",
                 "log4j-core", "jackson-databind"],
        "flask": ["werkzeug", "jinja2", "itsdangerous", "click"],
        "werkzeug": ["markupsafe"],
        "jinja2": ["markupsafe"],
        "requests": ["urllib3", "certifi", "idna", "chardet"],
        "harbor-utils": ["requests", "pyyaml"],
        "react": ["loose-envify"],
        "loose-envify": ["js-tokens"],
        "jszip": ["pako"],
        "axios": ["follow-redirects"],
        "log4j-core": ["log4j-api"],
        "jackson-databind": ["jackson-core", "jackson-annotations"],
    },
}  # fmt: skip

V2 = {
    "versions": {
        **V1["versions"],
        "flask": "3.0.3", "werkzeug": "3.0.3", "blinker": "1.8.2", "requests": "2.32.3", "urllib3": "2.2.2",
        "charset-normalizer": "3.3.2", "pyyaml": "5.4.1", "harbor-utils": "0.10.0", "flask-limiter": "3.7.0",
        "limits": "3.13.0", "deprecated": "1.2.14", "lodash": "4.17.21", "axios": "1.7.2",
        "follow-redirects": "1.15.6", "@harbor/report-widgets": "0.2.0", "chart.js": "4.4.1",
        "log4j-core": "2.17.1", "log4j-api": "2.17.1", "jackson-databind": "2.17.1", "jackson-core": "2.17.1",
        "jackson-annotations": "2.17.1",
    },
    "deps": {
        **V1["deps"],
        "ROOT": ["flask", "flask-limiter", "requests", "pyyaml", "psycopg2", "harbor-utils", "markupsafe", "react",
                 "lodash", "jszip", "axios", "@harbor/report-widgets", "log4j-core", "jackson-databind"],
        "flask": ["werkzeug", "jinja2", "itsdangerous", "click", "blinker"],
        "requests": ["urllib3", "certifi", "idna", "charset-normalizer"],
        "flask-limiter": ["flask", "limits"],
        "limits": ["deprecated"],
        "@harbor/report-widgets": ["chart.js", "pako"],
    },
}  # fmt: skip
V2["versions"].pop("chardet")

LICENSE_OVERRIDES_V2 = {"harbor-utils": "BUSL-1.1"}
REBUILT_V2 = {"certifi"}  # same version, different bytes: the red flag the diff should catch


def build(release: str, spec: dict, second: bool) -> Sbom:
    sbom = Sbom(format="model", spec_version="1.6", name="harbor-shop")
    sbom.timestamp = "2026-03-02T15:04:05Z" if not second else "2026-05-11T09:30:00Z"
    sbom.authors = [f"{ORG} Build Team"] if second else []
    root_purl = f"pkg:generic/harbor-shop@{release}"
    app = Component(ref=root_purl, name="harbor-shop", version=release, purl=root_purl, supplier=ORG,
                    license="LicenseRef-Harbor-Proprietary", type="application")  # fmt: skip
    sbom.add_component(app)
    sbom.root = root_purl
    refs = {"ROOT": root_purl}
    for name, version in spec["versions"].items():
        base, lic, sup1, sup2 = PACKAGES[name]
        purl = f"{base}@{version}"
        if second:
            lic = LICENSE_OVERRIDES_V2.get(name, lic)
        digest = h(("rebuilt:" if second and name in REBUILT_V2 else "") + purl)
        sbom.add_component(Component(ref=purl, name=name, version=version, purl=purl,
                                     supplier=sup2 if second else sup1, license=lic,
                                     hashes={"SHA-256": digest}))  # fmt: skip
        refs[name] = purl
    for src, targets in spec["deps"].items():
        for t in targets:
            sbom.add_edge(refs[src], refs[t])
        sbom.dependencies.setdefault(refs[src], [])
    for ref in refs.values():
        sbom.dependencies.setdefault(ref, [])
    return sbom


def main() -> None:
    import json

    for release, spec, second in (("1.4.0", V1, False), ("1.5.0", V2, True)):
        sbom = build(release, spec, second)
        out = HERE / f"harbor-shop-{release}"
        out.mkdir(exist_ok=True)
        (out / "bom.cdx.json").write_text(
            json.dumps(to_cyclonedx(sbom), indent=2) + "\n", encoding="utf-8", newline="\n"
        )
        (out / "bom.cdx.xml").write_text(to_cyclonedx_xml(sbom), encoding="utf-8", newline="\n")
        (out / "bom.spdx.json").write_text(json.dumps(to_spdx(sbom), indent=2) + "\n", encoding="utf-8", newline="\n")
        (out / "bom.spdx").write_text(to_spdx_tag_value(sbom), encoding="utf-8", newline="\n")
        print(f"wrote {out.name}/ ({len(sbom.components)} components)")


if __name__ == "__main__":
    main()
