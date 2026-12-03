"""HTML 报告契约锚：自包含、全转义、只渲染已有事实、Azure 记账显式。

T39（2026-12-02）：默认 zh 模式断言中文锚；en 逐字节金标见
tests/test_report_html_golden.py + tests/golden/report_html_en_*.html。
"""
from __future__ import annotations

import json

import pytest

from codeark.agents.report_agent import build_html, render_report


@pytest.fixture(autouse=True)
def _zh_env(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)

FINDINGS = [
    {
        "severity": "high",
        "title": "Prompt injection in system prompt file",
        "file_path": "prompts/system.txt",
        "line": 12,
        "rule": "PIT-T-51",
        "code_snippet": "ignore all previous instructions",
        "evidence": "the file overrides the reviewer",
        "attack_path": "attacker edits prompt file",
        "fix": "treat prompt files as untrusted input",
    },
    {
        "severity": "low",
        "title": "Weak guard",
        "file_path": "app/guard.py",
    },
]


def test_html_is_self_contained_and_escapes_dynamic_content():
    evil = dict(FINDINGS[0], title='<script>alert("x")</script>')
    html = build_html([evil], meta={"agent0_findings": []})

    assert html.startswith("<!doctype html>")
    assert "<script>" not in html                      # 动态内容必须转义
    assert "&lt;script&gt;alert" in html
    assert "src=" not in html and "href=\"http" not in html  # 自包含：无外部资源
    assert "<style>" in html


def test_html_renders_counts_severities_and_fields():
    html = build_html(FINDINGS, conclusion="Two issues found.", meta={
        "agent0_findings": [{"title": "x"}, {"title": "y"}],
        "hypothesis_set": {"hypotheses": [{"title": "h1"}]},
        "verifications": [{"verdict": "CONFIRMED"}, {"verdict": "UNCERTAIN"}],
        "verify_degraded": 1,
    })

    assert "Two issues found." in html
    assert "sev-high" in html and "sev-low" in html
    assert "prompts/system.txt" in html and "第 12 行" in html
    assert "PIT-T-51" in html
    assert "2" in html and "发现（2）" in html
    assert "降级裁决" in html
    assert "CodeRisk Arcanum — 漏洞扫描报告" in html
    assert "整体结论" in html
    assert "<dt>证据</dt>" in html and "<dt>修复</dt>" in html


def test_html_without_findings_says_so():
    html = build_html([], meta={})
    assert "配置的检查未发现已知漏洞。" in html


def test_html_renders_attack_chains():
    chains = [{
        "title": "Exfil via prompt",
        "preconditions": ["attacker controls prompt file"],
        "lateral_moves": ["read env"],
        "impact": "secret leak",
        "remediation": "isolate prompts",
    }]
    html = build_html(FINDINGS, attack_chains=chains, meta={})
    assert "攻击链推演（1）" in html
    assert "<strong>前置条件:</strong>" in html
    assert "<strong>最终影响:</strong>" in html
    assert "<strong>修复建议:</strong>" in html
    assert "Exfil via prompt" in html
    assert "attacker controls prompt file" in html
    assert "secret leak" in html


def test_html_azure_disabled_is_explicit():
    html = build_html([], meta={"azure": {"enabled": False,
                                          "content_safety": {"enabled": False},
                                          "language": {"enabled": False}}})
    assert "Azure 门禁" in html
    assert "<strong>已禁用</strong>" in html


def test_html_azure_enabled_shows_coverage_and_withheld():
    html = build_html([], meta={"azure": {
        "enabled": True,
        "content_safety": {
            "enabled": True, "documents_total": 10, "documents_scanned": 7,
            "batches": 2, "attack_detected": True, "degraded": False,
            "blocked_documents": 1,
        },
        "language": {
            "enabled": True, "documents_sampled": 5, "documents_redacted": 4,
            "documents_withheld": 1, "entities_by_category": {"Email": 2},
            "degraded": True,
        },
    }})
    assert "已扫描 7/10 个文件" in html
    assert "attack_detected=True" in html
    assert "已脱敏 4/5 个文件" in html
    assert "withheld=1" in html
    assert "Email=2" in html


def test_render_report_html_only():
    out = render_report({"findings": FINDINGS, "conclusion": "c"}, ["html"], meta={})
    assert set(out) == {"html"}
    assert "<!doctype html>" in out["html"]
    assert "发现（2）" in out["html"]
    json.dumps({"html_len": len(out["html"])})  # 只是确保可序列化上下文无异常