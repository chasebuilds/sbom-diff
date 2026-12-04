import json
import re

import pytest
from conftest import EXAMPLES, NEW_DIR, OLD_DIR

from sbom_diff import html_report, report
from sbom_diff.cli import main
from sbom_diff.diff import diff
from sbom_diff.ntia import score
from sbom_diff.parsers import parse_file
from sbom_diff.policy import Policy, check

POLICY = EXAMPLES / "policy.toml"


@pytest.fixture(scope="module")
def pair():
    old, new = parse_file(OLD_DIR / "bom.cdx.json"), parse_file(NEW_DIR / "bom.cdx.json")
    return old, new, diff(old, new), check(Policy.load(POLICY), new)


def test_sarif_shape(pair):
    old, new, result, pres = pair
    doc = report.sarif(result, pres, score(new), "examples/harbor-shop-1.5.0/bom.cdx.json")
    assert doc["version"] == "2.1.0"
    assert doc["$schema"].endswith("sarif-2.1.0.json")
    run = doc["runs"][0]
    driver = run["tool"]["driver"]
    assert driver["name"] == "sbom-diff"
    rule_ids = [r["id"] for r in driver["rules"]]
    assert len(rule_ids) == len(set(rule_ids))
    for r in driver["rules"]:
        assert r["defaultConfiguration"]["level"] in ("error", "warning", "note")
        assert r["shortDescription"]["text"] and r["fullDescription"]["text"]
    assert run["results"]
    for res in run["results"]:
        assert res["ruleId"] == rule_ids[res["ruleIndex"]]
        assert res["level"] in ("error", "warning", "note")
        assert res["message"]["text"]
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] == "examples/harbor-shop-1.5.0/bom.cdx.json"
        assert loc["region"]["startLine"] >= 1
        assert re.fullmatch(r"[0-9a-f]{32}", res["partialFingerprints"]["sbomDiff/v1"])
    levels = {r["ruleId"]: r["level"] for r in run["results"]}
    assert levels["SBOM001"] == "error"  # hash change
    assert levels["LIC001"] == "error"  # AGPL denied
    fps = [r["partialFingerprints"]["sbomDiff/v1"] for r in run["results"]]
    assert len(fps) == len(set(fps))


def test_sarif_never_leaks_absolute_paths():
    doc = report.sarif(None, None, None, "D:/build/bom.json")
    assert doc["runs"][0]["results"] == []
    assert report._artifact_uri("D:/build/bom.json") == "bom.json"
    assert report._artifact_uri("/srv/build/bom.json") == "bom.json"


def test_markdown(pair):
    old, new, result, pres = pair
    md = report.markdown(result, pres, score(old), score(new))
    assert md.startswith("### SBOM diff: `harbor-shop@1.4.0` -> `harbor-shop@1.5.0`")
    assert "[!WARNING]" in md
    assert "License policy **failed**" in md
    assert "certifi" in md and "BUSL-1.1" in md
    assert "<details open><summary><b>Red flags</b>" in md
    assert "NTIA minimum elements" in md


def test_html_report_self_contained(pair):
    old, new, result, pres = pair
    page = html_report.render(result, pres, score(old), score(new))
    assert page.startswith("<!doctype html>")
    assert (
        "<script src" not in page and "<link" not in page and "http://" not in page.replace("http://cyclonedx.org", "")
    )
    assert "backdrop-filter" in page
    for view in ("overview", "changes", "tree", "licenses", "quality"):
        assert f'data-view="{view}"' in page
    m = re.search(r'<script id="data" type="application/json">(.*?)</script>', page, re.S)
    data = json.loads(m.group(1))
    assert data["counts"]["hash_changed"] == 1
    assert data["policy"]["passed"] is False
    assert any(n["p"] for n in data["tree"]["nodes"].values())  # new paths highlighted
    assert data["licenses"]["categories"]


def test_html_escapes_script_breakout():
    from helpers import make

    old = make({"a": "pkg:npm/a@1.0.0"})
    new = make({"a": "pkg:npm/a@1.0.0", "b": "pkg:npm/b@1.0.0"})
    new.components["b"].name = "</script><script>alert(1)</script>"
    page = html_report.render(diff(old, new))
    assert "</script><script>alert(1)" not in page


def test_text_outputs(pair):
    old, new, result, pres = pair
    t = report.text_diff(result)
    assert "hash_changed" in t and "certifi" in t
    assert "FAIL" in report.text_policy(pres)
    assert "score" in report.text_quality(score(old))


def run(capsys, *args):
    code = main([str(a) for a in args])
    out = capsys.readouterr()
    return code, out.out, out.err


def test_cli_diff_formats(capsys, tmp_path):
    old, new = OLD_DIR / "bom.cdx.json", NEW_DIR / "bom.spdx"
    code, out, _ = run(capsys, "diff", old, new)
    assert code == 0 and "hash_changed" in out
    code, out, _ = run(capsys, "diff", old, new, "-f", "json", "--policy", POLICY)
    data = json.loads(out)
    assert data["counts"]["removed"] == 1 and data["policy"]["passed"] is False and "quality" in data
    code, out, _ = run(capsys, "diff", old, new, "-f", "sarif")
    assert json.loads(out)["version"] == "2.1.0"
    code, out, _ = run(capsys, "diff", old, new, "-f", "markdown")
    assert out.startswith("### SBOM diff")
    target = tmp_path / "r.html"
    code, _, _ = run(capsys, "diff", old, new, "-f", "html", "-o", target)
    assert target.read_text(encoding="utf-8").startswith("<!doctype html>")


def test_cli_fail_on(capsys):
    old, new = OLD_DIR / "bom.cdx.json", NEW_DIR / "bom.cdx.json"
    assert run(capsys, "diff", old, new, "--fail-on", "hash")[0] == 1
    assert run(capsys, "diff", old, new, "--fail-on", "policy", "--policy", POLICY)[0] == 1
    assert run(capsys, "diff", old, old, "--fail-on", "any")[0] == 0
    with pytest.raises(SystemExit):
        main(["diff", str(old), str(new), "--fail-on", "nonsense"])


def test_cli_check_quality_convert_show(capsys, tmp_path):
    new = NEW_DIR / "bom.cdx.xml"
    code, out, _ = run(capsys, "check", new, "--policy", POLICY)
    assert code == 1 and "AGPL-3.0-only" in out
    code, out, _ = run(capsys, "check", OLD_DIR / "bom.cdx.json", "--policy", POLICY)
    assert code == 0
    code, out, _ = run(capsys, "check", new, "--policy", POLICY, "-f", "sarif")
    assert json.loads(out)["runs"][0]["results"]
    code, out, _ = run(capsys, "quality", OLD_DIR / "bom.spdx.json", "--min-score", "95")
    assert code == 1 and "Supplier name" in out
    code, out, _ = run(capsys, "quality", NEW_DIR / "bom.spdx.json", "-f", "json")
    assert json.loads(out)["score"] > 90
    dest = tmp_path / "out.spdx.json"
    code, _, _ = run(capsys, "convert", new, "--to", "spdx", "-o", dest)
    assert json.loads(dest.read_text(encoding="utf-8"))["spdxVersion"] == "SPDX-2.3"
    code, out, _ = run(capsys, "show", new, "--tree")
    assert code == 0 and "`-- " in out and "harbor-shop@1.5.0" in out
    code, out, _ = run(capsys, "show", new, "-f", "json")
    assert len(json.loads(out)["components"]) == 34


def test_cli_errors_exit_2(capsys, tmp_path):
    bad = tmp_path / "bad.json"
    bad.write_text("{}", encoding="utf-8")
    code, _, err = run(capsys, "show", bad)
    assert code == 2 and "error" in err
    bad_policy = tmp_path / "p.toml"
    bad_policy.write_text("[licenses]\nunknown = 'sometimes'\n", encoding="utf-8")
    code, _, err = run(capsys, "check", NEW_DIR / "bom.cdx.json", "--policy", bad_policy)
    assert code == 2 and "unknown must be one of" in err
