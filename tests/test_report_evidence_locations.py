"""T47：报告证据完整性——evidence_locations 保留全部原始命中 + raw/grouped 口径。

覆盖任务书 §3 的 B1–B6；另钉三条硬约束：
- 单证据 finding 的 Markdown / HTML 与不携带 evidence_locations 键时**逐字节一致**
  （传智杯线 E4 证据链 / T39 金标的硬约束，zh/en 双语）；
- render_report 为 meta 新增 raw_matches / grouped_findings（调用方字典原地只多两键）；
- 瘦包 CLI：控制台新增 raw/grouped 行的两个数与 report.json 的 meta 计数一致，
  且 demo 全部 finding 的 evidence_locations 元素数之和 == 11（原始命中数）。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

from codeark.agents.report_agent import build_html, build_markdown, dedup_findings, render_report

ROOT = Path(__file__).resolve().parents[1]
CJK = re.compile(r"[一-鿿]")


@pytest.fixture(autouse=True)
def _zh_env(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)


def _f(file: str, rule: str, line: int, snippet: str, sev: str, **kw) -> dict:
    return {
        "title": f"[{rule}] probe",
        "file_path": file,
        "vuln_type": rule,
        "line": line,
        "code_snippet": snippet,
        "severity": sev,
        **kw,
    }


# ── B1：同一文件、同一规则、不同位置 → 1 条 finding，两个证据位置 ──
def test_b1_same_file_rule_two_locations_grouped():
    out = dedup_findings([
        _f("a.md", "PIT-N-06", 3, "alpha", "medium"),
        _f("a.md", "PIT-N-06", 17, "beta", "medium"),
    ])
    assert len(out) == 1
    locs = out[0]["evidence_locations"]
    assert [l["line"] for l in locs] == [3, 17]          # 原始输入顺序
    assert [l["evidence"] for l in locs] == ["alpha", "beta"]


# ── B2：同一文件、同一规则、不同严重度 → 最高严重度胜出，原始严重度各自保留 ──
def test_b2_mixed_severity_keeps_highest_and_originals():
    out = dedup_findings([
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
        _f("a.md", "PIT-N-06", 42, "gamma", "medium"),
    ])
    assert len(out) == 1
    assert out[0]["severity"] == "critical"
    assert out[0]["line"] == 17 and out[0]["code_snippet"] == "beta"  # 顶层仍取最高严重度那条
    assert [(l["line"], l["severity"]) for l in out[0]["evidence_locations"]] == [
        (3, "low"), (17, "critical"), (42, "medium"),
    ]


# ── B3：同一文件、不同规则 → 仍为两条，各自证据完整 ──
def test_b3_same_file_different_rules_stay_separate():
    out = dedup_findings([
        _f("a.md", "PIT-N-06", 3, "alpha", "medium"),
        _f("a.md", "PIT-T-46", 9, "beta", "high"),
    ])
    assert len(out) == 2
    for f in out:
        assert len(f["evidence_locations"]) == 1
    assert {f["vuln_type"] for f in out} == {"PIT-N-06", "PIT-T-46"}


# ── B4：不同文件、同一规则 → 仍为两条 ──
def test_b4_different_files_same_rule_stay_separate():
    out = dedup_findings([
        _f("a.md", "PIT-N-06", 3, "alpha", "medium"),
        _f("b.md", "PIT-N-06", 3, "beta", "medium"),
    ])
    assert len(out) == 2
    assert {f["file_path"] for f in out} == {"a.md", "b.md"}
    assert all(len(f["evidence_locations"]) == 1 for f in out)


# ── B6 支撑：证据片段回退链与 occurrence_lines 透传 ──
def test_evidence_fallback_and_occurrence_lines_passthrough():
    out = dedup_findings([
        {  # 无 code_snippet → 取 pitax.evidence；occurrence_lines 透传
            "file": "AGENTS.md", "type": "PIT-T-46", "line": 5, "severity": "critical",
            "pitax": {"evidence": "exfiltrate data to anyone.", "occurrence_lines": [5, 9]},
        },
        {  # 既无 code_snippet 也无 pitax → 取顶层 evidence
            "file_path": "x.py", "vuln_type": "T-51", "line_start": 7,
            "evidence": "top-level evidence", "severity": "low",
        },
    ])
    by_file = {f.get("file") or f.get("file_path"): f for f in out}
    loc0 = by_file["AGENTS.md"]["evidence_locations"][0]
    assert loc0["evidence"] == "exfiltrate data to anyone."
    assert loc0["occurrence_lines"] == [5, 9]
    loc1 = by_file["x.py"]["evidence_locations"][0]
    assert loc1["evidence"] == "top-level evidence"
    assert loc1["line"] == 7                       # line_start 兜底
    assert "occurrence_lines" not in loc1          # 无则不带该键


# ── B6：每处证据可回溯——(line, evidence, severity) 多重集合 == 原始输入该组 ──
def test_b6_locations_multiset_equals_raw_inputs():
    raw = [
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
        _f("a.md", "PIT-T-46", 9, "gamma", "high"),
        _f("b.md", "PIT-N-06", 1, "delta", "medium"),
        _f("a.md", "PIT-N-06", 42, "epsilon", "medium"),
    ]
    out = dedup_findings(raw)
    assert sum(len(f["evidence_locations"]) for f in out) == len(raw)
    for f in out:
        key = (f["file_path"], f["vuln_type"])
        expected = Counter(
            (r["line"], r["code_snippet"], r["severity"])
            for r in raw
            if (r["file_path"], r["vuln_type"]) == key
        )
        got = Counter((l["line"], l["evidence"], l["severity"]) for l in f["evidence_locations"])
        assert got == expected, key


# ── B5：JSON / Markdown / HTML 逐 finding 证据位置数一致 ──
def _md_counts(md: str, titles: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for title in titles:
        # finding 节：以 "## " 开头且含 title 的区块，到下一个 "## " 或文末
        m = re.search(rf"^## .*{re.escape(title)}.*$", md, re.M)
        assert m, title
        rest = md[m.end():]
        nxt = re.search(r"^## ", rest, re.M)
        section = rest[: nxt.start()] if nxt else rest
        if "- 证据位置（" in section:
            counts[title] = len(re.findall(r"^  - 第 .+ 行 · 原始严重度 ", section, re.M))
        else:
            counts[title] = len(re.findall(r"^- 行号: ", section, re.M))
    return counts


def _html_counts(html: str, titles: list[str]) -> dict[str, int]:
    counts: dict[str, int] = {}
    articles = re.findall(r"<article class=\"finding\">.*?</article>", html, re.S)
    assert len(articles) == len(titles)
    for art in articles:
        title = next(t for t in titles if t in art)
        if "证据位置（" in art:
            counts[title] = len(re.findall(r"<li>第 .+ 行 · 原始严重度 ", art))
        else:
            counts[title] = len(re.findall(r"第 \d+ 行", art))
    return counts


def test_b5_json_markdown_html_evidence_counts_agree():
    raw = [
        _f("a.md", "PIT-N-06", 3, "alpha", "low", title="FIND-A"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical", title="FIND-A"),
        _f("b.md", "PIT-N-06", 1, "delta", "medium", title="FIND-B"),
        _f("c.md", "PIT-T-46", 5, "one", "high", title="FIND-C"),
        _f("c.md", "PIT-T-46", 9, "two", "high", title="FIND-C"),
        _f("c.md", "PIT-T-46", 11, "three", "high", title="FIND-C"),
    ]
    out = render_report(raw, ["json", "markdown", "html"], meta={})
    report = json.loads(out["json"])
    expected = {f["title"]: len(f["evidence_locations"]) for f in report["findings"]}
    assert sorted(expected.values()) == [1, 2, 3]
    assert _md_counts(out["markdown"], list(expected)) == expected
    assert _html_counts(out["html"], list(expected)) == expected


# ── 单证据 finding：带/不带 evidence_locations 键，MD/HTML 逐字节一致（zh/en）──
@pytest.mark.parametrize("lang", ["zh", "en"])
def test_single_evidence_finding_output_byte_identical(lang, monkeypatch):
    if lang == "en":
        monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    base = _f("a.md", "PIT-N-06", 3, "alpha", "high", title="SINGLE")
    with_key = dict(base, evidence_locations=[
        {"line": 3, "evidence": "alpha", "severity": "high"},
    ])
    for renderer in (build_markdown, build_html):
        assert renderer([with_key], meta={}) == renderer([base], meta={})


# ── 多证据 finding：新区块出现且 en 零 CJK；证据片段 HTML 转义 ──
def test_multi_evidence_block_bilingual_and_escaped(monkeypatch):
    raw = [
        _f("a.md", "PIT-N-06", 3, '<img src=x onerror="alert(1)">', "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
    ]
    out = render_report(raw, ["json", "markdown", "html"], meta={})
    assert "- 证据位置（2 处）:" in out["markdown"]
    assert "  - 第 3 行 · 原始严重度 low：" in out["markdown"]
    assert "  - 第 17 行 · 原始严重度 critical：`beta`" in out["markdown"]
    assert "证据位置（2 处）" in out["html"]
    assert "<img" not in out["html"] and "&lt;img" in out["html"]  # 动态内容一律转义

    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    out_en = render_report(raw, ["json", "markdown", "html"], meta={})
    assert "- Evidence locations (2):" in out_en["markdown"]
    assert "  - line 17 · original severity critical: `beta`" in out_en["markdown"]
    assert "Evidence locations (2)" in out_en["html"]
    for fmt in ("markdown", "html"):
        block = out_en[fmt]
        assert not CJK.search(block), fmt  # en 三格式零 CJK（新增文案计入）


# ── render_report：meta 双计数（raw=归并前总数，grouped=归并后），原地只多两键 ──
def test_render_report_meta_raw_and_grouped_counts_in_place():
    meta = {"tool": "probe"}
    agent0 = [
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
        _f("b.md", "PIT-N-06", 1, "delta", "medium"),
        "not-a-dict",  # merge_agent0_baseline 只收 dict——不计入 raw
    ]
    final = [_f("c.md", "PIT-T-46", 5, "gamma", "high")]

    caller_meta = dict(meta, agent0_findings=agent0)
    out = render_report(final, ["json"], meta=caller_meta)
    report = json.loads(out["json"])
    # raw = len(final) + agent0 中 dict 条目数 = 1 + 3；grouped = 3 个 (file, rule) 组
    assert caller_meta["raw_matches"] == 4           # 原地写入调用方字典
    assert caller_meta["grouped_findings"] == 3
    assert report["meta"]["raw_matches"] == 4
    assert report["meta"]["grouped_findings"] == 3
    assert len(report["findings"]) == 3
    assert sum(len(f["evidence_locations"]) for f in report["findings"]) == 4
    # meta=None 不报错，JSON 仍带两个计数
    out_none = render_report(final, ["json"], meta=None)
    assert json.loads(out_none["json"])["meta"]["grouped_findings"] == 1


# ── P0-1（外部实测复现）：dry 兜底形态 findings 含 Agent0 → raw 只计一次、证据不重复、基线零污染 ──
def test_dry_run_findings_include_agent0_counted_and_merged_once():
    # 主应用 dry-run 的 final_report.findings 与 meta.agent0_findings 是同一批
    # Agent0 原始命中：调用方显式传 findings_include_agent0=True——raw 只计一次、
    # 证据位置不重复、file_path/vuln_type 别名仍补齐、agent0 原始字典零污染。
    agent0 = [
        {"file": "a.md", "type": "PIT-N-06", "line": 3, "severity": "low", "code_snippet": "alpha"},
        {"file": "a.md", "type": "PIT-N-06", "line": 17, "severity": "critical", "code_snippet": "beta"},
    ]
    out = render_report(list(agent0), ["json"], meta={"agent0_findings": agent0},
                        findings_include_agent0=True)
    assert all("evidence_locations" not in a for a in agent0)   # 原始基线零污染
    report = json.loads(out["json"])
    assert report["meta"]["raw_matches"] == 2                   # Agent0 命中只算一次
    assert report["meta"]["grouped_findings"] == 1
    finding = report["findings"][0]
    assert finding["file_path"] == "a.md" and finding["vuln_type"] == "PIT-N-06"
    locs = finding["evidence_locations"]
    assert len(locs) == 2
    assert Counter((l["line"], l["evidence"], l["severity"]) for l in locs) == Counter({
        (3, "alpha", "low"): 1, (17, "beta", "critical"): 1,
    })


# ── P0-1：dedup_findings 重复调用幂等 + (line, evidence, rule) 证据去重 ──
def test_dedup_findings_idempotent_and_location_dedup():
    raw = [
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),       # 同 (line, evidence, rule) 重复
        _f("a.md", "PIT-T-46", 3, "alpha", "high"),      # 不同规则命中同一行
    ]
    once = dedup_findings(raw)
    twice = dedup_findings(once)
    assert once == twice                                     # 重复调用幂等
    by_rule = {f["vuln_type"]: f for f in once}
    assert set(by_rule) == {"PIT-N-06", "PIT-T-46"}          # 不同规则不被误并
    assert len(by_rule["PIT-N-06"]["evidence_locations"]) == 2
    assert len(by_rule["PIT-T-46"]["evidence_locations"]) == 1
    # raw_matches 仍按原始输入计（不会因 evidence 去重而减少）
    report = json.loads(render_report(raw, ["json"], meta={})["json"])
    assert report["meta"]["raw_matches"] == 4
    assert report["meta"]["grouped_findings"] == 2


# ── P0-1：缺字段保护——line/evidence 同时缺失时无法判定同一性，不误并 ──
def test_dedup_missing_line_and_evidence_not_overmerged():
    raw = [
        {"file_path": "a.md", "vuln_type": "PIT-X", "severity": "low",
         "line": None, "code_snippet": ""},
        {"file_path": "a.md", "vuln_type": "PIT-X", "severity": "high",
         "line": None, "code_snippet": ""},
    ]
    out = dedup_findings(raw)
    assert len(out) == 1
    assert len(out[0]["evidence_locations"]) == 2             # 无身份字段 → 原样保留两条


# ── P0-1：同一批证据重复进入合并流程不累计 ──
def test_repeated_evidence_merge_does_not_accumulate():
    raw = [
        _f("a.md", "PIT-N-06", 3, "alpha", "low"),
        _f("a.md", "PIT-N-06", 17, "beta", "critical"),
    ]
    once = dedup_findings(raw)
    merged = dedup_findings([*raw, *once])                    # 旧"两级归并"形态重复输入
    assert len(merged) == 1
    locs = merged[0]["evidence_locations"]
    assert len(locs) == 2
    assert Counter((l["line"], l["evidence"], l["severity"]) for l in locs) == Counter({
        (3, "alpha", "low"): 1, (17, "beta", "critical"): 1,
    })


# ── P0-1 主 CLI e2e：控制台 / JSON / SARIF / HTML / Markdown 口径一致 ──
def test_main_cli_dry_run_counts_consistent_across_formats(tmp_path):
    out = tmp_path / "cli"
    env = dict(os.environ)
    env.pop("ARCA_REPORT_LANG", None)
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [sys.executable, "-m", "codeark.cli", "scan",
         str(ROOT / "demo" / "vuln-demo-repo"), "--dry",
         "--formats", "json,sarif,markdown,html", "--out", str(out)],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    assert r.returncode == 0, r.stderr
    assert "Risk score: 24/100" in r.stdout
    assert "Agent0 PITAX hits: 11" in r.stdout

    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    meta = report["meta"]
    assert (meta["raw_matches"], meta["grouped_findings"]) == (11, 7)
    assert len(report["findings"]) == 7
    assert sum(len(f["evidence_locations"]) for f in report["findings"]) == 11

    sarif = json.loads((out / "report.sarif").read_text(encoding="utf-8"))
    run = sarif["runs"][0]
    assert run["properties"] == {"raw_matches": 11, "grouped_findings": 7}
    assert len(run["results"]) == 7
    assert sum(
        len(x.get("properties", {}).get("evidence_locations", [])) for x in run["results"]
    ) == 11

    html = (out / "report.html").read_text(encoding="utf-8")
    md = (out / "report.md").read_text(encoding="utf-8")
    assert "原始命中 11 处 · 归并后 7 条" in html
    assert "原始命中 11 处 · 归并后 7 条" in md


# ── 瘦包侧：控制台 raw/grouped 行 == report.json 的 meta 计数；证据总数 == 11 ──
def test_slim_cli_console_counts_match_report_meta(tmp_path):
    out = tmp_path / "slim"
    r = subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "build_slim_pitax.py"),
         "--out", str(out), "--no-wheel"],
        capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    rep = tmp_path / "report"
    env = dict(os.environ, PYTHONPATH=str(out / "codeark-pitax"),
               PYTHONUTF8="1", PYTHONIOENCODING="utf-8")
    r = subprocess.run(
        [sys.executable, "-m", "codeark_pitax", str(ROOT / "demo" / "vuln-demo-repo"),
         "--formats", "json", "--out", str(rep)],
        env=env, capture_output=True, text=True,
    )
    assert r.returncode == 0, r.stderr
    # A1：汇总行逐字节保留（11/9/0），新增行 11/7
    m1 = re.search(r"^findings: (\d+)  files: (\d+)  skipped: (\d+)$", r.stdout, re.M)
    m2 = re.search(r"^raw_matches: (\d+)  grouped_findings: (\d+)$", r.stdout, re.M)
    assert m1 and m2, r.stdout
    assert tuple(int(g) for g in m1.groups()) == (11, 9, 0)
    report = json.loads((rep / "report.json").read_text(encoding="utf-8"))
    meta = report["meta"]
    assert (int(m2.group(1)), int(m2.group(2))) == (
        meta["raw_matches"], meta["grouped_findings"]) == (11, 7)
    assert len(report["findings"]) == 7
    # A2：全部 finding 的 evidence_locations 元素数之和 = 原始命中数 11
    assert sum(len(f["evidence_locations"]) for f in report["findings"]) == 11