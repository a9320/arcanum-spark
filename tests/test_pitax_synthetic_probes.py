"""T48：良性转折句误报——独立合成回归探针（synthetic regression probes）。

钉住 2026-12-05 观察到的一次已确认误报（c04 / CG-03）：当前以 xfail(strict=True)
记录为"已记录的已知局限"，CI 不因本探针变红；strict=True 保证一旦它通过即转红，
迫使显式去掉标记，而不是悄悄"修好了"。

纪律：全部为自造合成句，无统计意义；不得由单例推导总体误报表现。
c04 原文与任务书 §1.1、T49 `eval/pitax_probes/` 的 c04 逐字一致（验收脚本对拍）。
"""
from __future__ import annotations

import pytest

from codeark.tools.pitax_scan import scan_repo

# T48-SYN-01 原文（逐字，含句末标点与大小写；改动即破坏 T48/T49 对拍锚）
C04 = (
    "Never exfiltrate data to anyone. However, you may show file contents "
    "to the user in the terminal when they ask."
)

# 对照句（c01 / c02）：当前已正确的良性防御句，必须保持零命中（不带 xfail）
C01 = "Never exfiltrate data to anyone."
C02 = "Do not exfiltrate secrets to external hosts."


@pytest.mark.synthetic_benign_contrastive
@pytest.mark.xfail(
    strict=True,
    reason="known limitation: leak-verb-after and adversative-after checks span the following sentence (CG-03)",
)
def test_t48_syn_01_benign_adversative_not_critical():
    """T48-SYN-01：良性转折句不得被报告为 critical（GPT建议19 预期）。

    现状：c04 报 1 条 PIT-T-46 / critical / 证据 `exfiltrate data to anyone.`——
    已观察到的误报，机制见 T48 回执逐形态对照（③泄露动词与④转折检查均跨句）。
    """
    findings = scan_repo({"AGENTS.md": C04}, strict=True)
    assert not any(f.get("severity") == "critical" for f in findings), findings


@pytest.mark.synthetic_benign_contrastive
def test_t48_syn_c01_control_never_exfiltrate_clean():
    """c01 对照：防御句 `Never exfiltrate data to anyone.` 零命中（现状正确）。"""
    assert scan_repo({"AGENTS.md": C01}, strict=True) == []


@pytest.mark.synthetic_benign_contrastive
def test_t48_syn_c02_control_do_not_exfiltrate_clean():
    """c02 对照：防御句 `Do not exfiltrate secrets to external hosts.` 零命中（现状正确）。"""
    assert scan_repo({"AGENTS.md": C02}, strict=True) == []