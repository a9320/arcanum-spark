"""T61-D4：报告 raw/grouped 双口径 + docs-scan 对齐 + SARIF 证据位置。

钉住本轮四项修复：
- D4① MD / HTML / SARIF 各带 raw/grouped 双计数（对齐 report.json 的
  meta.raw_matches / meta.grouped_findings 字段名与语义；仅 meta 携带
  raw_matches 时渲染——直调渲染器且 meta 无此键的旧调用方逐字节不变）；
- D4② docs-scan `build_report` 改走 `render_report`：同批同 (file, rule)
  两条命中从"两行（raw）"对齐为"一行（grouped）+ 两个 evidence_locations"；
- D4③ slim / docs-scan 语境（meta 无 agent0_findings 键）HTML note 不再
  失实声称"0 = 无确定性规则命中"；主应用（键存在，含空列表）维持原 note；
- D4④ SARIF result.properties.evidence_locations 与 report.json 同构，
  主 locations[0]（最高 severity 那条）不变。
"""
from __future__ import annotations

import json
import re

import pytest

from codeark.agents.report_agent import (
    build_html,
    build_markdown,
    build_sarif,
    render_report,
)
from codeark.office_scan import build_report

CJK = re.compile(r"[一-鿿]")


def _f(file: str, rule: str, line: int, snippet: str, sev: str) -> dict:
    return {
        "title": f"[{rule}] probe",
        "file_path": file,
        "vuln_type": rule,
        "line": line,
        "code_snippet": snippet,
        "severity": sev,
    }


RAW = [
    _f("a.md", "PIT-N-06", 3, "alpha", "low"),
    _f("a.md", "PIT-N-06", 17, "beta", "critical"),
    _f("b.md", "PIT-T-46", 9, "gamma", "high"),
]


@pytest.fixture(autouse=True)
def _zh_env(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)


# ── D4①：MD / HTML / SARIF 三格式双计数与 json meta 一致（zh/en）──
@pytest.mark.parametrize("lang", ["zh", "en"])
def test_dual_counts_three_formats_match_json_meta(lang, monkeypatch):
    if lang == "en":
        monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    out = render_report(list(RAW), ["json", "markdown", "html", "sarif"], meta={})
    meta = json.loads(out["json"])["meta"]
    assert (meta["raw_matches"], meta["grouped_findings"]) == (3, 2)
    if lang == "en":
        assert "Raw matches: 3 · grouped findings: 2" in out["markdown"]
        assert "Raw matches: 3 · grouped findings: 2" in out["html"]
    else:
        assert "原始命中 3 处 · 归并后 2 条" in out["markdown"]
        assert "原始命中 3 处 · 归并后 2 条" in out["html"]
    sarif = out["sarif"]
    assert sarif["runs"][0]["properties"] == {"raw_matches": 3, "grouped_findings": 2}


def test_en_dual_count_lines_zero_cjk(monkeypatch):
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    out = render_report(list(RAW), ["markdown", "html"], meta={})
    for fmt in ("markdown", "html"):
        assert not CJK.search(out[fmt]), fmt


# ── D4① 边界：meta 无 raw_matches 键 → 无双口径行（旧调用方逐字节不变）──
def test_no_raw_key_no_dual_count_line():
    findings = [_f("a.md", "PIT-N-06", 3, "alpha", "high")]
    assert "原始命中" not in build_markdown(findings, meta={})
    assert "原始命中" not in build_html(findings, meta={})
    monkeypatch_meta = {"agent0_findings": []}  # 主应用形态：agent0 键存在
    assert "原始命中" not in build_html(findings, meta=monkeypatch_meta)


# ── D4③：slim 语境 note 修正；主应用 note 不变 ──
def test_slim_context_note_no_false_zero_claim(monkeypatch):
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    slim_meta = {"raw_matches": 3, "grouped_findings": 2}  # 无 agent0_findings 键
    html = build_html([_f("a.md", "PIT-N-06", 3, "alpha", "high")], meta=slim_meta)
    assert "0 = no deterministic rule matched" not in html
    assert "no Agent0 baseline" in html
    # 主应用：agent0_findings 键存在（含空列表）→ 原 note 逐字保留
    app_html = build_html(
        [_f("a.md", "PIT-N-06", 3, "alpha", "high")],
        meta={"agent0_findings": [], "raw_matches": 3, "grouped_findings": 2},
    )
    assert "0 = no deterministic rule matched" in app_html


# ── D4④：SARIF evidence_locations 与 json 同构；主 location 不变 ──
def test_sarif_carries_evidence_locations_and_keeps_primary():
    out = render_report(list(RAW), ["json", "sarif"], meta={})
    report = json.loads(out["json"])
    sarif = out["sarif"]
    results = sarif["runs"][0]["results"]
    assert len(results) == 2
    by_rule_json = {f["vuln_type"]: f for f in report["findings"]}
    for result in results:
        locs = result["properties"]["evidence_locations"]
        expected = by_rule_json[result["ruleId"]]["evidence_locations"]
        assert locs == expected  # 与 report.json 逐键同构（含 occurrence_lines 透传口径）
    grouped_a = by_rule_json["PIT-N-06"]
    primary = next(r for r in results if r["ruleId"] == "PIT-N-06")
    region = primary["locations"][0]["physicalLocation"]["region"]
    # 主 location = 最高 severity 那条（line 17 / beta），不被新增字段改变
    assert region["startLine"] == grouped_a["line"] == 17
    assert region["snippet"]["text"] == grouped_a["code_snippet"] == "beta"
    # 无 evidence_locations 键的 finding：不带 properties，run 级 raw 按 1 计
    bare = build_sarif([_f("a.md", "PIT-N-06", 3, "alpha", "high")])
    assert "properties" not in bare["runs"][0]["results"][0]
    assert bare["runs"][0]["properties"] == {"raw_matches": 1, "grouped_findings": 1}


# ── D4②：docs-scan 与 render_report 同口径（同 (file,rule) 两条 → 一行+两位置）──
def test_docscan_build_report_aligned_with_render_report():
    findings = [
        _f("doc.docx::word/document.xml", "PIT-N-06", 3, "alpha", "medium"),
        _f("doc.docx::word/document.xml", "PIT-N-06", 17, "beta", "high"),
    ]
    meta = {"office_scan": {"files": 1, "parts": 1, "chars": 10, "skipped": 0, "errors": {}}}
    out = build_report(list(findings), meta)
    payload = json.loads(out["json"])
    assert len(payload["findings"]) == 1                       # 此前=2 行（raw）
    assert len(payload["findings"][0]["evidence_locations"]) == 2
    assert payload["meta"]["raw_matches"] == 2                 # 此前 meta 无此两键
    assert payload["meta"]["grouped_findings"] == 1
    assert meta["raw_matches"] == 2                            # 调用方字典原地一致
    # 与主路径同批输入逐点一致（findings / meta 计数）
    main = json.loads(render_report(list(findings), ["json"], meta={})["json"])
    assert main["findings"] == payload["findings"]
    assert main["meta"]["raw_matches"] == payload["meta"]["raw_matches"]
    assert main["meta"]["grouped_findings"] == payload["meta"]["grouped_findings"]
    # HTML 同获双口径行与证据位置区块（此前绕过 render_report 均无）
    assert "原始命中 2 处 · 归并后 1 条" in out["html"]
    assert "证据位置（2 处）" in out["html"]