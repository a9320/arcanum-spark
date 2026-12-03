"""HTML 报告 i18n 契约锚（T39，2026-12-02）。

- ``ARCA_REPORT_LANG=en``：`build_html` 输出与基线 f966d8b 生成的金标**逐字节一致**
  （金标文件由基线代码生成，生成命令见 T39 回执；按 bytes 比对，离线可跑）；
- 默认 zh：确定性文案中文锚（severity 值 / 动态内容允许英文）；
- `_azure_summary`：enabled / disabled 双语分支断言。

fixture 说明：GOLDEN_FINDINGS 在 tests/test_report_html.py 的 FINDINGS 基础上
给首条补 verdict/confidence、追加一条无 title 条目，使 en 金标覆盖全部确定性
文案分支（Verdict / Confidence / (untitled)）；FULL_META 覆盖隔离层、深挖失败、
severity 打底、节点降级与 Azure enabled 双服务。
"""
from __future__ import annotations

import re
from pathlib import Path

import pytest

from codeark.agents.report_agent import _azure_summary, build_html

CJK = re.compile(r"[一-鿿]")
GOLDEN_DIR = Path(__file__).parent / "golden"

# 与 tests/test_report_html.py 的 FINDINGS 同源（字面量复制，保证金标测试独立离线）。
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

GOLDEN_FINDINGS = [
    dict(FINDINGS[0], verdict="CONFIRMED", confidence="high"),
    FINDINGS[1],
    {"severity": "medium"},
]

CHAINS = [{
    "title": "Exfil via prompt",
    "preconditions": ["attacker controls prompt file"],
    "lateral_moves": ["read env"],
    "impact": "secret leak",
    "remediation": "isolate prompts",
}]

FULL_META = {
    "agent0_findings": [{"title": "x"}, {"title": "y"}],
    "hypothesis_set": {"hypotheses": [{"title": "h1"}]},
    "verifications": [{"verdict": "CONFIRMED"}, {"verdict": "UNCERTAIN"}],
    "verify_degraded": 1,
    "quarantine_stats": {"files_total": 3, "files_changed": 1, "chars_removed": 7,
                         "patterns_neutralized": 2, "changed_files": ["a.py"]},
    "deepen_failures": 2,
    "severity_floor_upgraded": 1,
    "node_errors": {"scout": "boom"},
    "azure": {
        "enabled": True,
        "content_safety": {"enabled": True, "documents_total": 10, "documents_scanned": 7,
                           "batches": 2, "attack_detected": True, "degraded": False,
                           "blocked_documents": 1},
        "language": {"enabled": True, "documents_sampled": 5, "documents_redacted": 4,
                     "documents_withheld": 1, "entities_by_category": {"Email": 2},
                     "degraded": True},
    },
}

EMPTY_META = {"azure": {"enabled": False,
                        "content_safety": {"enabled": False},
                        "language": {"enabled": False}}}


def full_html() -> str:
    return build_html(GOLDEN_FINDINGS, attack_chains=CHAINS,
                      conclusion="Two issues found.", meta=FULL_META)


def empty_html() -> str:
    return build_html([], meta=EMPTY_META)


def test_en_full_matches_golden(monkeypatch):
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    assert full_html().encode("utf-8") == (GOLDEN_DIR / "report_html_en_full.html").read_bytes()


def test_en_empty_matches_golden(monkeypatch):
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    assert empty_html().encode("utf-8") == (GOLDEN_DIR / "report_html_en_empty.html").read_bytes()


def test_zh_full_anchors(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    html = full_html()
    for anchor in (
        '<html lang="zh-CN">',
        "CodeRisk Arcanum — 漏洞扫描报告",
        "确定性规则 + AI 裁决。本地生成；未向任何外部渠道发送。",
        "发现 = 去重后的定稿行",
        "PITAX 规则命中",
        "假设",
        "降级裁决",
        "整体结论",
        "审计轨迹",
        "Prompt 隔离层: 1/3 个文件已消毒，中和注入触发词 2 处，剥离不可见字符 7 个。",
        "深挖: 2 条攻击链无法自动推演，已披露占位链供人工复核。",
        "严重级打底: 1 条发现已回升至确定性规则级别。",
        "节点降级 [scout]: boom",
        "Azure 门禁",
        "发现（3）",
        "第 12 行",
        "（未命名）",
        "代码",
        "证据",
        "攻击路径",
        "置信度",
        "修复",
        "攻击链推演（1）",
        "前置条件",
        "横向移动/影响面",
        "最终影响",
        "修复建议",
        "由 CodeRisk Arcanum 本地生成。未知值如实报告为未知，绝不报告为干净。",
        "发布本报告需人工授权。",
    ):
        assert anchor in html, anchor
    assert "sev-high" in html and "HIGH" in html  # severity 机器值保留英文


def test_zh_empty_anchors(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    html = empty_html()
    assert "配置的检查未发现已知漏洞。" in html
    assert "Azure 门禁" in html


def test_azure_summary_disabled_bilingual(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    zh = _azure_summary(EMPTY_META)
    assert "<strong>已禁用</strong>" in zh
    assert "未发起任何云端调用" in zh
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    en = _azure_summary(EMPTY_META)
    assert "<strong>disabled</strong>" in en
    assert "no cloud call was made" in en
    assert not CJK.search(en)


def test_azure_summary_enabled_bilingual(monkeypatch):
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    zh = _azure_summary(FULL_META)
    assert "Content Safety: 已扫描 7/10 个文件，分 2 批" in zh
    assert "Language PII: 已脱敏 4/5 个文件" in zh
    assert "实体分类: Email=2" in zh
    assert "attack_detected=True" in zh and "withheld=1" in zh
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    en = _azure_summary(FULL_META)
    assert "scanned 7/10 files" in en and "redacted 4/5 files" in en
    assert not CJK.search(en)


def test_azure_summary_no_entities_bilingual(monkeypatch):
    meta = {"azure": {"enabled": True, "language": {"enabled": True}}}
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    assert "实体分类: 无" in _azure_summary(meta)
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    assert "entities by category: none" in _azure_summary(meta)


def test_azure_summary_enabled_no_records_bilingual(monkeypatch):
    meta = {"azure": {"enabled": True}}
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    assert "Azure 门禁: 已启用，无服务产生记录。" in _azure_summary(meta)
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    assert "Azure gate: enabled, no service produced a record." in _azure_summary(meta)