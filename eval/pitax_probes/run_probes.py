"""T49：English exfiltration 探针复跑器——确定性、零网络、零模型。

读同目录 synthetic_english_exfil_20261205.jsonl，对每条跑
``scan_repo({path: text}, strict=True)``（产品同一条扫描路径），打印逐条表
（id / should_flag / 报出规则 / 与 2026-12-05 记录是否一致）。

用法：
    python eval/pitax_probes/run_probes.py            # 只报告，退出码 0
    python eval/pitax_probes/run_probes.py --check    # 行为漂移 → 退出码 1 并列差异

口径：
- 归一化：报出规则取规则码的**排序去重集合**，与 observed_0_2_5.rules 比较；
- 不提供"通过 / 不通过"语义——should_flag 与当前报出的差异正是登记的覆盖缺口
  （CG-01/02/03），属记录对象而非失败；--check 只回答"行为是否相对记录漂移"；
- 不接入 CI 门禁、不改 verify.sh。任何检测器改动后必须重跑 --check 并更新记录
  （jsonl 的 observed 与 COVERAGE_GAPS.md），否则特征化测试会变红。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from codeark.tools.pitax_scan import scan_repo  # noqa: E402


def _load(path: Path) -> list[dict]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="T49 synthetic English-exfil probes (characterization)")
    ap.add_argument("--cases", default=str(HERE / "synthetic_english_exfil_20261205.jsonl"))
    ap.add_argument("--check", action="store_true",
                    help="exit 1 on any drift from observed_0_2_5.rules")
    args = ap.parse_args(argv)
    records = _load(Path(args.cases))

    diffs: list[str] = []
    print(f"{'id':<5} {'set':<22} {'should_flag':<11} {'rules_now':<12} {'rules_recorded':<15} match")
    for rec in records:
        findings = scan_repo({rec["path"]: rec["text"]}, strict=True)
        rules = sorted({str(f.get("type")) for f in findings})
        recorded = rec["observed_0_2_5"]["rules"]
        match = rules == recorded
        if not match:
            diffs.append(f"{rec['id']}: now={rules} recorded={recorded}")
        print(f"{rec['id']:<5} {rec['set']:<22} {str(rec['should_flag']):<11} "
              f"{','.join(rules) or '-':<12} {','.join(recorded) or '-':<15} "
              f"{'same' if match else 'DIFF'}")
    print(f"\nsummary: {len(records)} probes, {len(records) - len(diffs)} same, {len(diffs)} diff")
    print("（特征化口径：当前行为==记录行为；should_flag 与报出的差异即登记的覆盖缺口，非失败）")
    if diffs:
        print("behavior drift:")
        for d in diffs:
            print(f"  {d}")
    if args.check and diffs:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())