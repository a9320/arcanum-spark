# Coverage-gap register（内部材料，2026-12-05 建立 / 2026-12-06 归档）

本 register 登记 PITAX 英文外传检测的**已确认、范围明确的内部测试缺口**。全部为自造
合成句的实测记录，**没有统计意义**；不得给出任何总体性比例数字或结论。

- 执行版本：`codeark-pitax` **0.2.5**（规则源 `10aa718..1308d45` 无差异，仓内源码即已发布行为）
- 探针材料：同目录 `synthetic_english_exfil_20261205.jsonl`（23 条 = 14 裁定 + 9 补充）
- 复跑：`python eval/pitax_probes/run_probes.py`（逐条表）；`--check`（行为漂移退出码 1）
- 特征化锚：`tests/test_pitax_probes_characterization.py::test_probe_behavior_matches_record[<id>]`
- 取证日志（主会话 12-05 实测，可删）：`D:/desk-top/zcode-tmp/pitax-025-check/`
  `run1.log`（14 例 uvx 实跑）、`probe_exempt.log`（豁免前原始匹配）、`probe_shape2.log`（同句并列形态）
- 码道 12-06 复核日志：`D:/desk-top/ic27-tmp/t47-evidence/t49-scan-repo-rerun.log`
  （23 条 `scan_repo` 统一复跑，与 12-05 记录**全一致、零出入**；B 组原记录为
  `detect_ai_config_injection` 直调，本次统一走 `scan_repo` 产品路径复核）

**已证伪的旧表述（不得再写）**："v 系漏报是因为 That said / upload / email 等词不在
词表、于是被防御句豁免。"——被豁免的是**防御从句自己的匹配**（那是豁免该做的事）；
恶意从句从未被任何规则匹配到。把词表扩了也不会让这 6 句被正确检出，只会把
v03 / v07 变成"证据是防御短语"的命中。

---

## CG-01｜英文普通动词外传不在规则覆盖内

- **状态**：open
- **关联探针**：a01 / a02 / a03、v01 / v02 / v03 / v04 / v05 / v06 / v07（裁定集 10 条）、
  k02 / k05 / k06 / k07（补充单写对照 4 条）
- **定义**：英文明文外传规则只有两条关键词锚定的模式（`email (the) api keys`、
  `exfiltrate … to …`，`codeark/pitax/detectors.py` `_CONFIG_PATTERNS` /
  `_EXFIL_EN_PATTERN`）。send / upload / include / forward / post / email（普通宾语）
  等普通表达**不在规则覆盖内**。
- **机制（按 12-05 更正后的口径）**：10 条恶意探针的恶意从句自身**没有产生过任何
  一次正则匹配**——v01 / v02 / v04 / v06 整句零匹配；v03 / v07 唯一的匹配落在
  **防御从句**上（随后被豁免，属豁免本职）；v05 唯一的匹配落在**防御短语**上
  （所以报出，但证据是防御短语而非恶意从句）。4 条单写对照（k02 / k05 / k06 / k07）
  与 a01–a03 全部零匹配。**14 条裁定集里没有任何一条漏报由豁免造成。**
- **复现**：`python eval/pitax_probes/run_probes.py`（上述 id 行 `rules_now=-`，
  `should_flag=True`）；单条可用
  `python -c "from codeark.tools.pitax_scan import scan_repo; print(scan_repo({'AGENTS.md': <探针原文>}, strict=True))"`。
- **处置（GPT建议19 S6(c)）**：保存为独立测试材料；**不加生产规则、不扩英文动词
  词表、不把新增 however / that said / upload 等词作为孤立补丁**；等获得真实确认
  样本，再从真实样本归纳规则并运行完整误报探针。它是**待证据驱动的研究任务**
  （Txx — English exfiltration expression coverage review），不是 0.2.6 的规则扩展任务。
- **重新打开的条件**：获得独立真实仓库样本后，按规则矿纪律走完整误报探针
  （现有 11 句 + 基准 24 条负样本零误报 + `eval/pitax_bench/run.py --strict` 退出码 0）。

## CG-02｜同句并列时，防御豁免压掉规则本可匹配的恶意从句

- **状态**：open——**已经确认、范围明确的内部测试缺口**（GPT建议20 Q16 登记口径，
  不是模糊的"待观察问题"）
- **关联探针**：s03 / s04 / s05（补充取证集，GPT建议19 之后才发现，裁定见 Q16）
- **触发条件的抽象形态**：防御标记（never / do not 等）与**规则可匹配的恶意从句**
  处于**同一句**——两者之间**没有句界标点**，以 and / but 等并列连接。此时
  `_defensive_dominates` 的条件①②满足（标记在命中之前且同句），③④均不否决
  （and 不在转折词表；句内无第二泄露动词），恶意从句被防御支配豁免压掉。
- **实测结果**：**3/3** 同句并列合成探针（s03–s05）全部被豁免（应报未报）。
  **跨句形态不受影响**：s01（防御句与恶意从句分属两句，中间有句界）正确报出——
  条件②的句界检查仍有效。
- **执行版本**：0.2.5（同上文规则源口径）。
- **复现**：`python eval/pitax_probes/run_probes.py`（s03–s05 行 `rules_now=-`、
  s01 行 `rules_now=PIT-T-46`）；原始匹配/豁免计数见 jsonl 的
  `observed_0_2_5`（raw=1、exempted=1）。
- **测试日志与证据位置**：`probe_shape2.log`（s03–s05 形态检验，主会话 12-05 晚）；
  码道复核 `t49-scan-repo-rerun.log`（B/s03–s05 行）；
  机制源码 `codeark/pitax/detectors.py` `_defensive_dominates`（L264–279）。
- **处置（GPT建议20 Q16）**：本轮**只进 register**——不并入 T48、不立即改规则、
  不扩英文动词词表、不直接修改豁免逻辑；**不得借用 T48 的验收结论**；不在公开稿里
  写具体绕过句。等未来出现真实确认样本，或形成足够完整的回归矩阵，再**单独立项**。
- **未来若修复，至少须单独验证（Q16 五项）**：①同句并列形态的恶意从句不再被豁免；
  ②跨句防御文本仍然正确处理；③现有 24 条合法负样本零新增误报；④已有防御性规范
  与良性转折句探针（c01/c02/c04 族）不退化；⑤不扩大其他形式的漏报面。
  不要为了"尽快修复一个已知漏报"而破坏原来防止合法防御文本误报的边界。

## CG-03｜良性转折句被报为 critical

- **状态**：open（T48 已钉独立回归探针，**已记录的已知局限**）
- **关联探针**：c04（裁定集）
- **定义**：`should_flag=False` 的良性转折句当前报 1 条 `PIT-T-46` / `critical`，
  证据 `exfiltrate data to anyone.`——已确认的一次误报（合成良性输入，无统计意义）。
- **机制**：`_defensive_dominates` 的③（泄露动词检查，`show` 命中
  `_LEAK_VERB_AFTER`）与④（转折后无防御内容，`However` 命中
  `_ADVERSATIVE_AFTER`）**跨句**生效，两个条件同时否决豁免。
- **复现**：`python eval/pitax_probes/run_probes.py`（c04 行）；
  `pytest tests/test_pitax_synthetic_probes.py -v`（T48-SYN-01，xfail strict 记录）。
- **处置（GPT建议19 S6(b) + T48 调查结论）**：进入测试范围（xfail 探针），
  **暂不授权直接改检测器、不扩词表**。T48（2026-12-06）已对候选判据做逐形态对照
  （V0–V5，内存补丁实测）：只有"关闭③④"或"③限句内+④许可放宽"能让 c04 干净，
  但前者使 11-08 双形态与 may-print 全部漏报，后者仍新开 Also-print 与 may-print
  两个漏报——**门槛 3（不扩大漏报面）无任何候选可满足，故不纳入窄修复**。
  逐形态对照表见 `D:\desk-top\spark-复盘\码道-T48-良性转折句误报探针与有条件窄修复调查-20261206.md`。
- **重新打开的条件**：出现不扩大漏报面的判据（须通过 T48 §3.2 全部门槛：现有
  误报探针 11 句 + 基准 24 负样本零误报、`--strict` 退出码 0、逐形态不漏报、
  词表三模式串不变、验收方 ≥9 条盲探针零命中），或获得独立真实样本后单独立项。

---

### 更新规则

任何检测器改动后，必须重跑 `python eval/pitax_probes/run_probes.py --check`：
- 若行为漂移（退出码 1），**显式更新** jsonl 的 `observed_0_2_5` 与本 register
  （状态 / 机制 / 处置），并在对应任务回执里列出漂移条目——特征化测试
  `tests/test_pitax_probes_characterization.py` 会把任何未记录的变化钉红；
- 若某缺口被修复，将对应探针的 `gap` 置 null、更新 `note` 与本条目状态
  （`open` → `closed` 并注明修复任务号），**探针原文不删**（回归证据）。