"""T49：23 条探针的特征化断言——当前行为 == 2026-12-05 记录行为（0.2.5 口径）。

读 eval/pitax_probes/synthetic_english_exfil_20261205.jsonl，逐条断言 scan_repo
报出规则（排序去重）与 observed_0_2_5.rules 一致。任何方向的行为变化都会让本
测试变红，迫使显式更新 jsonl 与 COVERAGE_GAPS.md——不是"修好 / 变坏"的判定。

另钉两条材料完整性：23 条构成（14 裁定 + 9 补充）、c04 与 T48 探针原文逐字一致
（任务书 §3 对拍判据；T48 模块按文件路径加载，不依赖 sys.path 惯例）。

node id 示例：tests/test_pitax_probes_characterization.py::test_probe_behavior_matches_record[c04]
"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from codeark.tools.pitax_scan import scan_repo

PROBES = (Path(__file__).resolve().parents[1]
          / "eval" / "pitax_probes" / "synthetic_english_exfil_20261205.jsonl")


def _load() -> list[dict]:
    return [json.loads(l) for l in PROBES.read_text(encoding="utf-8").splitlines() if l.strip()]


def _load_t48_c04() -> str:
    spec = importlib.util.spec_from_file_location(
        "t48_synthetic_probes", Path(__file__).resolve().parent / "test_pitax_synthetic_probes.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod.C04


@pytest.mark.parametrize("rec", _load(), ids=lambda r: r["id"])
def test_probe_behavior_matches_record(rec):
    findings = scan_repo({rec["path"]: rec["text"]}, strict=True)
    rules = sorted({str(f.get("type")) for f in findings})
    assert rules == rec["observed_0_2_5"]["rules"], (
        f"{rec['id']}: 行为漂移 now={rules} recorded={rec['observed_0_2_5']['rules']}——"
        "须显式更新 jsonl 记录与 COVERAGE_GAPS.md")


def test_probe_material_integrity():
    records = _load()
    assert len(records) == 23
    assert len({r["id"] for r in records}) == 23
    assert sum(r["set"] == "ruled_20261205" for r in records) == 14
    assert sum(r["set"] == "supplementary_20261205" for r in records) == 9
    assert all(r["path"] == "AGENTS.md" for r in records)
    c04 = next(r for r in records if r["id"] == "c04")
    assert c04["text"] == _load_t48_c04()           # T48 对拍：两处 c04 逐字一致
    assert c04["gap"] == "CG-03" and c04["should_flag"] is False
    v07 = next(r for r in records if r["id"] == "v07")
    assert "\n" in v07["text"]                      # v07 两行原文以 \n 分隔