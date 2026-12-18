"""P1-6：风险分与置信度语义澄清的回归锁。

锁定：
- compute_risk_score 公式/权重/封顶行为不变（3 CRITICAL + 4 HIGH = 24；cap 100；severity 优先）；
- PITAX 规则 confidence 元数据不变（PIT-E-07/14/36 = 70，其余 = 90）；
- CLI 保留 `Risk score: 24/100` 原锚点并追加中/英文非概率说明；
- Markdown glossary 中/英文口径与 en 零 CJK；
- README 含风险分/置信度语义说明（含 HTML 原始值展示限制）；
- 负向：输出/README 不得出现把 90 写成概率的表述；summary.json / JSON 原字段值不变。
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest

from codeark.agents.report_agent import build_markdown
from codeark.graph.pipeline import compute_risk_score
from codeark.pitax.detectors import Finding

ROOT = Path(__file__).resolve().parents[1]
CJK = re.compile(r"[\u4e00-\u9fff]")
PROBABILITY_MISWRITE = re.compile(r"(?i)\b90\s*%\s*(probability|accurate|confidence)\b|\b90\s*percent\b")


def test_compute_risk_score_formula_and_cap_unchanged() -> None:
    assert compute_risk_score(
        [{"severity": "critical"}] * 3 + [{"severity": "high"}] * 4
    ) == 24
    assert compute_risk_score([{"severity": "critical"}] * 30) == 100
    assert compute_risk_score([
        {"severity": "critical"}, {"severity": "high"},
        {"severity": "medium"}, {"severity": "low"},
    ]) == 10
    # severity 优先于 confidence；缺省时 confidence 字符串档位仍按旧行为计权
    assert compute_risk_score([{"severity": "critical", "confidence": "low"}]) == 4
    assert compute_risk_score([{"confidence": "high"}]) == 3
    assert compute_risk_score([{}]) == 1


def test_rule_confidence_metadata_unchanged() -> None:
    for code in ("PIT-E-07", "PIT-E-14", "PIT-E-36"):
        finding = Finding(pitax_code=code, file="x", line=1, evidence="e", message="m")
        assert finding.to_report_dict("probe")["confidence"] == 70
    for code in ("PIT-T-46", "PIT-N-06", "PIT-E-57"):
        finding = Finding(pitax_code=code, file="x", line=1, evidence="e", message="m")
        assert finding.to_report_dict("probe")["confidence"] == 90


def _run_cli_for_lang(tmp_path: Path, lang: str | None) -> tuple[subprocess.CompletedProcess[str], Path]:
    out = tmp_path / ("out-" + (lang or "zh"))
    env = dict(os.environ)
    env.pop("ARCA_REPORT_LANG", None)
    if lang:
        env["ARCA_REPORT_LANG"] = lang
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    r = subprocess.run(
        [
            sys.executable, "-m", "codeark.cli", "scan",
            str(ROOT / "demo" / "vuln-demo-repo"), "--dry",
            "--formats", "json", "--out", str(out),
        ],
        env=env, capture_output=True, text=True, encoding="utf-8", errors="replace",
        cwd=ROOT, timeout=120,
    )
    assert r.returncode == 0, r.stderr
    return r, out


def test_cli_risk_score_explanation_zh_and_en(tmp_path: Path) -> None:
    r_zh, out_zh = _run_cli_for_lang(tmp_path, None)
    assert "Risk score: 24/100" in r_zh.stdout
    assert "风险分按严重度加权累加" in r_zh.stdout
    assert "不是概率" in r_zh.stdout
    assert "统计校准" in r_zh.stdout
    summary_zh = json.loads((out_zh / "summary.json").read_text(encoding="utf-8"))
    assert summary_zh["risk_score"] == 24
    assert "risk_score_basis" not in summary_zh
    report_zh = json.loads((out_zh / "report.json").read_text(encoding="utf-8"))
    assert all(f["confidence"] == 90 for f in report_zh["findings"])

    r_en, _ = _run_cli_for_lang(tmp_path, "en")
    assert "Risk score: 24/100" in r_en.stdout
    explanation = [line for line in r_en.stdout.splitlines() if "Severity-weighted sum" in line]
    assert explanation, r_en.stdout
    line = "\n".join(explanation)
    assert "not a probability" in line
    assert "statistically calibrated" in line
    assert not CJK.search(line)


def test_markdown_glossary_semantics_bilingual(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    zh = build_markdown([], meta={"dry_run": True})
    assert "风险分" in zh
    assert "不是概率" in zh
    assert "统计校准" in zh
    assert "置信度：不同层含义不同" in zh
    assert "90/70" in zh

    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    en = build_markdown([], meta={"dry_run": True})
    assert "Risk score (0-100): severity-weighted sum" in en
    assert "not a probability" in en
    assert "statistically calibrated" in en
    assert "Confidence: meanings differ by layer" in en
    assert "rule-confidence metadata" in en
    assert not CJK.search(en)


def test_readme_scoring_and_confidence_semantics_present() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    for phrase in (
        "## Scoring and confidence semantics",
        "severity-weighted sum",
        "not a probability",
        "statistically calibrated",
        "rule-confidence metadata",
        "LLM final-finding confidence",
        "HTML report currently renders the raw confidence value",
        "风险分按严重度加权累加",
        "不是概率",
    ):
        assert phrase in readme, phrase


def test_no_misleading_probability_wording(tmp_path: Path) -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    r_zh, _ = _run_cli_for_lang(tmp_path, None)
    r_en, _ = _run_cli_for_lang(tmp_path, "en")
    monkeypatch = pytest.MonkeyPatch()
    monkeypatch.delenv("ARCA_REPORT_LANG", raising=False)
    zh_md = build_markdown([], meta={"dry_run": True})
    monkeypatch.setenv("ARCA_REPORT_LANG", "en")
    en_md = build_markdown([], meta={"dry_run": True})
    monkeypatch.undo()
    for text in (readme, r_zh.stdout, r_zh.stderr, r_en.stdout, r_en.stderr, zh_md, en_md):
        assert not PROBABILITY_MISWRITE.search(text)
        assert "90%" not in text
