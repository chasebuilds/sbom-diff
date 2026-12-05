# sbom-diff

Compare the SBOMs of two releases and see what changed in your supply chain: added, removed and upgraded components, license changes, new transitive dependencies with the path that pulled them in, and the red flag most diff tools miss, **a hash that changed while the version stayed the same**. It also checks a license policy written in TOML and scores each SBOM against the NTIA minimum elements.

- Reads CycloneDX 1.4 to 1.6 (JSON and XML) and SPDX 2.3 (JSON and tag-value), plus a basic SPDX 3.0 JSON-LD reader. The two releases can be in different formats.
- Writes text, JSON, SARIF 2.1.0, a Markdown summary for PR comments, and a single-file HTML report.
- Stdlib only. No network access, no downloads, no dependencies at runtime.
- Has its own purl parser, SPDX license expression parser, and SemVer / PEP 440 / Maven-style version comparison.

Companion to [osv-lockcheck](https://github.com/chasebuilds/osv-lockcheck), which does the vulnerability lookup this tool deliberately leaves out.

![HTML report, overview view](docs/report.png)

| Dependency tree with new paths outlined | License breakdown and policy verdicts |
|---|---|
| ![Tree view](docs/report-tree.png) | ![Licenses view](docs/report-licenses.png) |

The sample report is [docs/report.html](docs/report.html), made from the example SBOMs in `examples/`.

## Install

```bash
pip install .            # or: pip install -e ".[dev]" for tests and ruff
sbom-diff --version
```

Python 3.11 or newer. `python -m sbom_diff` works too.

## Usage

```bash
# What changed between two releases (formats can differ)
sbom-diff diff old.cdx.json new.spdx.json

# Same, with a license policy, as a PR comment body; exit 1 on a same-version hash change or a policy failure
sbom-diff diff old.cdx.json new.cdx.json --policy policy.toml -f markdown -o comment.md --fail-on hash,policy

# SARIF for GitHub code scanning, or the HTML report
sbom-diff diff old.cdx.json new.cdx.json -f sarif -o sbom-diff.sarif
sbom-diff diff old.cdx.json new.cdx.json --policy policy.toml -f html -o report.html

# License policy on one SBOM (exit 1 on a denied license, --strict also on warnings)
sbom-diff check bom.cdx.xml --policy policy.toml

# NTIA minimum elements score (exit 1 below --min-score)
sbom-diff quality bom.spdx --min-score 90

# Convert the common subset between formats
sbom-diff convert bom.cdx.json --to spdx          # also: spdx-tv, cyclonedx, cyclonedx-xml

# List components or print the dependency tree
sbom-diff show bom.cdx.json --tree
```

Exit codes: `0` fine, `1` findings matched `--fail-on` (or policy / score failed), `2` unreadable input or bad policy.

`--fail-on` takes a comma list of `hash`, `downgrade`, `major`, `license-change`, `new-transitive`, `policy`, `any`.

Example output on the bundled examples (`sbom-diff diff examples/harbor-shop-1.4.0/bom.cdx.json examples/harbor-shop-1.5.0/bom.spdx`):

```text
summary: added=7, added:transitive=5, depth_changed=1, downgraded=1, hash_changed=1, license_changed=1,
         removed=1, upgraded=13, upgraded:major=3, upgraded:minor=8, upgraded:patch=2

  [high  ] hash_changed     certifi 2024.7.4: SHA-256 differs for the same version
  [medium] downgraded       pyyaml 6.0.1 -> 5.4.1 (downgraded)
  [medium] license_changed  harbor-utils: license MIT -> BUSL-1.1
  [medium] upgraded         flask 2.3.3 -> 3.0.3 (major)
  ...
  [low   ] added            deprecated 1.2.14 added (transitive) via flask-limiter@3.7.0 > limits@3.13.0
  [info  ] removed          chardet 5.2.0 removed
  [info  ] depth_changed    markupsafe: depth 3 -> 1
```

The Markdown version of the same diff is in [examples/pr-comment.md](examples/pr-comment.md).

### License policy

```toml
[licenses]
allow_categories = ["permissive", "public-domain"]
deny_categories = ["network-copyleft", "source-available"]
allow = ["MPL-2.0", "LGPL-2.1-or-later", "LicenseRef-Harbor-Proprietary"]
deny = ["GPL-3.0-only"]
allow_exceptions = ["Classpath-exception-2.0"]
allow_osi = false      # true: any OSI-approved license in the bundled list is allowed
unknown = "warn"       # allow | warn | fail, for licenses the policy does not cover
missing = "warn"       # allow | warn | fail, for components with no license

[[exceptions]]
component = "pkg:pypi/harbor-utils"   # purl (version optional) or a plain component name
licenses = ["BUSL-1.1"]               # optional; leave out to waive the whole component
reason = "Internal library, use grant covers us"
expires = "2027-06-30"                # optional; an expired waiver no longer applies
```

How an expression is judged:

| Expression | Rule |
|---|---|
| `A` | Denied if listed in `deny` or its category is in `deny_categories` (deny wins). Else allowed if in `allow`, in `allow_categories`, or OSI with `allow_osi`. Else unknown. |
| `A OR B` | Satisfiable if any branch is allowed. The report names the branch it picked (`allowed via MIT`). |
| `A AND B` | Every part must be allowed. |
| `A WITH E` | Follows `A`, unless the full `A WITH E` string is listed, or `E` is in `allow_exceptions` and `A` is not named in `deny`. |
| `A+` | Treated as the `-or-later` id when the bundled list has one. |

Unknown and denied always beat allowed inside an AND; allowed beats them inside an OR. The truth tables are in `tests/test_policy.py`.

## How it works

```mermaid
flowchart LR
    A["old SBOM<br/>CycloneDX / SPDX"] --> P1["parser<br/>(format sniffing)"]
    B["new SBOM"] --> P2["parser"]
    P1 --> M1["model: components,<br/>purls, hashes, graph"]
    P2 --> M2["model"]
    M1 & M2 --> D["diff<br/>match by purl identity,<br/>then by normalized name"]
    D --> V["version classifier<br/>SemVer / PEP 440 / generic"]
    M2 --> L["license policy<br/>SPDX expression parser"]
    M1 & M2 --> N["NTIA scorer"]
    V & L & N --> O["text / JSON / SARIF /<br/>Markdown / HTML"]
```

1. **Parsing.** The input is sniffed (`{` JSON, `<` XML, `SPDXVersion:` tag-value). Every format lands in one model: components with name, version, purl, CPE, supplier, author, license expression, hashes, and the dependency graph. CycloneDX nested components become graph edges. SPDX `DEPENDS_ON`, `CONTAINS` and the `*_DEPENDENCY_OF` family become edges in the right direction; `DESCRIBES` marks the root. XML is read with `xml.etree`, and any document with a `DOCTYPE` or `ENTITY` declaration is refused before parsing.
2. **purl.** Parsed per the purl spec: split from the right on `#`, `?`, `@`; type lowercased; qualifiers sorted, keys lowercased, empty values dropped; subpath cleaned of `.` and `..`; type rules for pypi (lowercase, `_` to `-`), npm (lowercase, `@scope` as `%40scope`), github, bitbucket, composer, and the namespace requirement for maven, golang and others.
3. **Matching.** Components are paired across releases by purl identity (type, namespace, name). Equal versions pair first, the rest in version order, so several versions of one package are handled. Leftovers are paired again by a PEP 503 style normalized name when that is unambiguous (one SBOM forgot the purl, or spelled `zope.interface` as `zope-interface`), only within one ecosystem and namespace.
4. **Classifying.** Upgrades are major, minor or patch by the first release segment that moved. PEP 440 for PyPI (epochs, pre/post/dev, local versions, `1.0 == 1.0.0`), SemVer 2.0 for npm, cargo, golang and similar, and a Maven-like tokenizer elsewhere (`1.0-SNAPSHOT < 1.0 = 1.0-GA < 1.0-sp1 < 1.0.1`). Lower versions are `downgraded`; versions that cannot be ordered are `version_changed`.
5. **Red flags.** A shared hash algorithm whose value differs while the version is the same is reported as `hash_changed` with severity high. Downgrades and license changes are medium.
6. **Graph.** Breadth-first search from the root gives each added component its shortest introducing path and marks it transitive when that path is longer than root to direct dependency. Depth changes compare the shortest distance from the root in each release.
7. **NTIA.** Supplier, name, version, unique id (purl or CPE) and dependency relationship are scored per component; author and timestamp per document. A tool alone does not count as the author. The score is the mean of the seven element scores.

### SARIF rules

| Rule | Level | Meaning |
|---|---|---|
| SBOM001 | error | Same version, different hash |
| SBOM002 | warning | Downgrade |
| SBOM003 | warning | Major upgrade |
| SBOM004 | warning | License changed |
| SBOM005 | note | New transitive dependency (message includes the path) |
| SBOM006 / 007 | note | Component added / removed |
| SBOM008 | note | Minor or patch upgrade |
| SBOM009 / 010 | note | Depth changed / version changed but not orderable |
| LIC001 | error | License denied by policy |
| LIC002 | warning | License not covered by policy, or missing |
| NTIA001 | warning | An NTIA element is missing for some components |

Results carry a stable `partialFingerprints` value and point at the SBOM file. Absolute paths are cut to the file name so a SARIF upload does not leak local directories.

### GitHub Action

`action.yml` wraps the CLI:

```yaml
- uses: chasebuilds/sbom-diff@main
  with:
    old: sbom/previous.cdx.json
    new: sbom/current.cdx.json
    policy: .github/license-policy.toml
    format: sarif
    output: sbom-diff.sarif
    fail-on: hash,policy
```

## Evaluation

`eval/run_eval.py` builds 200 synthetic SBOM pairs with known changes, writes each side in a randomly chosen format, parses them back and scores the diff. **The data is synthetic**: the generator plants the kinds of change the tool is designed to find, so these numbers show the logic is consistent across formats and spelling noise. They do not measure accuracy on SBOMs from real generators. Full output: [eval/results.md](eval/results.md).

| Run | Planted changes | Precision | Recall | Upgrade level accuracy |
|---|---:|---:|---:|---:|
| Main (format mix, purl/version/license/hash spelling noise, renamed refs) | 1336 | 100.0% | 100.0% | 440/440 |
| Stress (also 12% of purls dropped, `.` vs `-` in PyPI names) | 1257 | 100.0% | 100.0% | 376/376 |
| Stress with the name fallback switched off (ablation) | 1257 | 41.0% | 92.8% | |

The ablation row is there to show the stress noise is real: without the second matching pass, every component that lost its purl shows up as one false removal and one false addition.

Cross-check against `cyclonedx-python-lib` and `spdx-tools`: **not run**. Neither package was installed when the evaluation was made, and the core stays stdlib-only. The parsers are instead checked against each other (the four example formats must parse to the same model) and by round-trip conversion tests.

## Tests

```bash
python -m pytest -q      # 278 tests, about 1 second
python -m ruff check .
```

What they cover: purl parse and canonicalize cases written from the purl spec rules; the expression parser (precedence, `WITH`, `+`, `LicenseRef-` and `DocumentRef-`, a set of malformed inputs with the expected error text and position); policy truth tables for OR, AND and mixed precedence; version ordering from the PEP 440 and SemVer spec examples plus Maven-style cases; crafted diff pairs including the same-version hash change; round-trip conversion through every format; NTIA scoring; SARIF shape; the HTML report staying self-contained and escaping `</script>`; the CLI exit codes; and seeded mutation fuzzing that checks the parsers only ever return a model or raise `SbomParseError`.

## Limits

- **The license list is a subset.** `src/sbom_diff/data/spdx_licenses.json` holds 83 licenses (plus 10 deprecated ids and 13 exceptions) following SPDX License List 3.25. Ids, names and OSI flags were written by hand from that list, not machine-checked against it. Anything else parses fine but is reported as unknown. The `category` field (permissive, weak-copyleft, and so on) is this project's own grouping, not part of SPDX.
- **Not legal advice.** The policy engine applies your rules to the license data in the SBOM. It does not read license texts, and the SBOM's license data can be wrong.
- **No vulnerability lookup.** Use [osv-lockcheck](https://github.com/chasebuilds/osv-lockcheck) for that; this tool only reports what changed.
- **SPDX 3.0 is basic.** Packages, versions, purls, hashes, suppliers, `dependsOn` / `contains` relationships and license expressions are read. Profiles, files, snippets, annotations and the rest of the JSON-LD graph are ignored, and nothing is written in SPDX 3.
- **Conversion covers the common subset**: names, versions, purls, CPEs, suppliers, authors, license expressions, hashes, the dependency graph, timestamp and document authors. Services, vulnerabilities, files, external references other than purl and CPE, and annotations are dropped. CycloneDX `group` survives only inside the purl.
- **Version classification is about version strings, not compatibility.** `0.x` SemVer bumps are reported literally (0.1 to 0.2 is "minor"), and calendar versions are treated as numbers.
- **Matching needs identity data.** Components with neither a purl nor a stable name cannot be paired; several versions of the same package are paired by version order, which can be wrong when both sides add and drop versions at once.
- **SBOMs are trusted to describe the build.** A hash change is only visible if both SBOMs carry hashes for the same algorithm.

## Related projects

- [openapi-diff](https://github.com/chasebuilds/openapi-diff): OpenAPI breaking-change detector with SARIF output
- [gha-lint](https://github.com/chasebuilds/gha-lint): offline GitHub Actions workflow security linter

## License

MIT, see [LICENSE](LICENSE).
