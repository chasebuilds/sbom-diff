### SBOM diff: `harbor-shop@1.4.0` -> `harbor-shop@1.5.0`

> [!WARNING]
> 2 red flag(s): same-version hash changes or downgrades. Review before merging.

| Added | Removed | Upgraded (major / minor / patch) | License changes | Hash changes | New transitive |
|---|---|---|---|---|---|
| 7 | 1 | 13 (3 / 8 / 2) | 1 | 1 | 5 |

<details open><summary><b>Red flags</b> (2)</summary>

| Component | Version | What |
|---|---|---|
| certifi | 2024.7.4 -> 2024.7.4 | SHA-256 differs for the same version |
| pyyaml | 6.0.1 -> 5.4.1 | downgraded |

</details>

<details open><summary><b>License changes</b> (1)</summary>

| Component | Old | New |
|---|---|---|
| harbor-utils | `MIT` | `BUSL-1.1` |

</details>

<details><summary><b>Upgrades</b> (13)</summary>

| Component | From | To | Level |
|---|---|---|---|
| flask | 2.3.3 | 3.0.3 | major |
| urllib3 | 1.26.18 | 2.2.2 | major |
| werkzeug | 2.3.8 | 3.0.3 | major |
| jackson-annotations | 2.15.2 | 2.17.1 | minor |
| jackson-core | 2.15.2 | 2.17.1 | minor |
| jackson-databind | 2.15.2 | 2.17.1 | minor |
| log4j-api | 2.14.1 | 2.17.1 | minor |
| log4j-core | 2.14.1 | 2.17.1 | minor |
| axios | 1.6.0 | 1.7.2 | minor |
| follow-redirects | 1.15.3 | 1.15.6 | patch |
| lodash | 4.17.20 | 4.17.21 | patch |
| harbor-utils | 0.9.0 | 0.10.0 | minor |
| requests | 2.31.0 | 2.32.3 | minor |

</details>

<details><summary><b>Added</b> (7)</summary>

| Component | Version | Introduced by |
|---|---|---|
| chart.js | 4.4.1 | harbor-shop@1.5.0 > @harbor/report-widgets@0.2.0 > chart.js@4.4.1 |
| blinker | 1.8.2 | harbor-shop@1.5.0 > flask@3.0.3 > blinker@1.8.2 |
| charset-normalizer | 3.3.2 | harbor-shop@1.5.0 > requests@2.32.3 > charset-normalizer@3.3.2 |
| deprecated | 1.2.14 | harbor-shop@1.5.0 > flask-limiter@3.7.0 > limits@3.13.0 > deprecated@1.2.14 |
| limits | 3.13.0 | harbor-shop@1.5.0 > flask-limiter@3.7.0 > limits@3.13.0 |
| @harbor/report-widgets | 0.2.0 | direct |
| flask-limiter | 3.7.0 | direct |

</details>

<details><summary><b>Removed</b> (1)</summary>

| Component | Version |
|---|---|
| chardet | 5.2.0 |

</details>

<details><summary><b>Depth changes</b> (1)</summary>

| Component | Old depth | New depth |
|---|---|---|
| markupsafe | 3 | 1 |

</details>

**License policy **failed****: 32 pass, 0 warn, 1 fail

| Status | Component | License | Reason |
|---|---|---|---|
| fail | @harbor/report-widgets 0.2.0 | `AGPL-3.0-only` | denied: AGPL-3.0-only |

**NTIA minimum elements**: 98/100 (was 76)

<sub>sbom-diff 0.1.0. License data is a bundled SPDX subset; not legal advice.</sub>
