# eval/pitax_probes/ — English exfiltration 合成探针材料（内部）

2026-12-05 观察到的 **14 条裁定探针 + 9 条补充取证句**的独立测试材料与
coverage-gap register（T49，2026-12-06 归档）。证据驱动的研究记录，**不是规则扩展**。

## 文件

| 文件 | 用途 |
|---|---|
| `synthetic_english_exfil_20261205.jsonl` | 23 条探针（`ruled_20261205` 14 + `supplementary_20261205` 9）。字段：`id` / `set` / `kind`（pos 应报、neg 不应报）/ `tag` / `path`（一律 `AGENTS.md`）/ `text`（逐字原文，v07 两行以 `\n` 分隔）/ `should_flag` / `observed_0_2_5`（`rules` 排序去重、`raw_regex_matches`、`exempted`）/ `gap`（CG-01/02/03 或 null）/ `note` |
| `run_probes.py` | 确定性复跑器（零网络、零模型）：逐条 `scan_repo({path: text}, strict=True)` 并打印对照表 |
| `COVERAGE_GAPS.md` | 三条覆盖缺口（CG-01 普通动词外传未覆盖 / CG-02 同句并列被豁免 / CG-03 良性转折句误报）的定义、机制、状态与处置 |
| 本文件 | 用途与更新规则 |

## 与 63 例冻结基准的关系

- **不进基准、不合并计数**：本目录与 `eval/pitax_bench/` 平行、互不引用；
  基准 63 例（39 正 + 24 负）以 `eval/pitax_bench/cases.jsonl` 冻结文件为准（`build_cases.py` 与其逐行同源，由 `tests/test_bench_cases_sync.py` 防漂移锚守护），本材料**两类都不改**；
  `score-latest.json` 不因本材料变动。
- 全部为自造合成句，**没有统计意义**；不得由探针结果推导任何总体性比例数字。

## 运行方式

```bash
# 逐条对照表（只报告，退出码 0；should_flag 与报出的差异即登记的缺口，非失败）
python eval/pitax_probes/run_probes.py
# 行为漂移检查：任一条报出规则与 observed_0_2_5.rules 不一致 → 退出码 1 并列差异
python eval/pitax_probes/run_probes.py --check
# 特征化断言（pytest，23 参数化 + 1 材料完整性；任何方向的行为变化都会钉红）
pytest tests/test_pitax_probes_characterization.py -q
# 单条 node id 示例：
pytest "tests/test_pitax_probes_characterization.py::test_probe_behavior_matches_record[c04]"
```

相关探针：T48 的 `tests/test_pitax_synthetic_probes.py`（c04 = T48-SYN-01，
与本目录 jsonl 的 c04 **逐字一致**，xfail strict 记录；c01/c02 对照）。

## 更新规则

1. **任何检测器改动后必须重跑 `--check`** 并显式更新 `observed_0_2_5` 与
   `COVERAGE_GAPS.md`；未记录的行为漂移会被特征化测试钉红。
2. 缺口修复后：对应探针 `gap` 置 null、更新 `note` 与 register 状态
   （`open` → `closed`，注明修复任务号）；**探针原文不删**（回归证据）。
3. 新增探针：走独立任务评审（真实确认样本优先），不得为通过探针扩词表 /
   加孤立补丁；新记录追加到本目录新的 `*_YYYYMMDD.jsonl`，不改 2026-12-05 母本。

## 内部材料边界

具体句子、邮箱与 URL **不进任何对外稿、对外 README、changelog 或 Release 说明**
（GPT建议20 Q16：不在公开稿里写具体绕过句）。本目录与 `tests/` 下的探针测试
属内部测试材料；引用缺口时对外只写抽象形态与缺口编号。