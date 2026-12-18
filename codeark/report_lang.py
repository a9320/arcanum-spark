"""报告语言开关（ARCA_REPORT_LANG）——模板与确定性文案的双语单一数据源。

契约（IC27 合规，2026-11-07）：
- 默认（env 未设/非 en）→ 中文，且必须与历史原文**逐字节一致**（现有测试锚钉住）；
- ``ARCA_REPORT_LANG=en`` → 英文分支，渲染产物（json/md/html）确定性文案零 CJK；
- ``t(key)`` 双元组 ``(中文, English)`` 就地并排，改中文必须同步审英文；
- **范围边界**：只管我方确定性产出（模板标签、dry/降级文案、兜底结论）。
  模型实时输出（Scout/Verify/Arbiter 真跑）与 node_errors 里的异常文本不归本层，
  en 模式下仍可能含 CJK——属已知边界，与 security-notes 的披露口径一致。
"""
from __future__ import annotations

import os

__all__ = ["is_en", "t"]


def is_en() -> bool:
    return (os.environ.get("ARCA_REPORT_LANG") or "").strip().lower() == "en"


# key → (中文原文【逐字节=历史】, English)。新增键时中文侧必须从现有调用点原样搬运。
_STRINGS: dict[str, tuple[str, str]] = {
    # ── markdown 模板（report_agent.build_markdown）──
    "report.title": ("漏洞扫描报告", "Vulnerability Scan Report"),
    "md.conclusion_h": ("整体结论", "Conclusion"),
    "md.quarantine_h": ("审计防护（Prompt 隔离层）", "Audit Protections (Prompt Quarantine)"),
    "md.q_files": (
        "- 扫描文件 {a} 个，其中 {b} 个含需消毒内容",
        "- Scanned {a} file(s), {b} with content that needed sanitization",
    ),
    "md.q_chars": (
        "- 剥离不可见/Bidi 字符 {a} 个；中和注入触发词 {b} 处",
        "- Stripped {a} invisible/Bidi characters; neutralized {b} injection trigger phrase(s)",
    ),
    "md.q_changed": ("- 被消毒文件: {a}", "- Sanitized files: {a}"),
    "md.deepen_fail": (
        "> ⚠ 深挖节点有 {a} 条攻击链自动推演失败，已用占位链披露（见下方对应链），需人工复核。",
        "> ⚠ Deepen failed to derive {a} attack chain(s) automatically; placeholder chains "
        "are disclosed below and require manual review.",
    ),
    "md.node_errors_h": ("节点降级披露", "Node Degradation"),
    "md.node_err_line": (
        "- **{a}** 失败已降级为确定性路径：`{b}`",
        "- **{a}** failed and was downgraded to the deterministic path: `{b}`",
    ),
    "md.clean": ("未发现已知漏洞。", "No known vulnerabilities were found."),
    "md.file": ("文件", "File"),
    "md.line": ("行号", "Line"),
    "md.code": ("代码", "Code"),
    "md.evidence": ("证据", "Evidence"),
    # T47：多证据 finding 的"证据位置"区块（仅 evidence_locations 多于一个元素时渲染；
    # 单证据 finding 不引用这两个键，输出逐字节不变）。severity 机器值保留英文枚举。
    "md.evidence_locations_h": ("- 证据位置（{a} 处）:", "- Evidence locations ({a}):"),
    "md.evidence_location_item": (
        "  - 第 {a} 行 · 原始严重度 {b}：`{c}`",
        "  - line {a} · original severity {b}: `{c}`",
    ),
    "md.attack_path": ("攻击路径", "Attack path"),
    "md.fix": ("修复", "Remediation"),
    "md.chains_h": ("攻击链推演（Deepen）", "Attack Chain Derivation (Deepen)"),
    "md.chain_i": ("攻击链 {a}", "Attack chain {a}"),
    "md.chain_i_suffix": ("：{a}", ": {a}"),
    "md.chain_pre": ("- 前置条件:", "- Preconditions:"),
    "md.chain_lat": ("- 横向移动/影响面:", "- Lateral moves / blast radius:"),
    "md.chain_impact": ("- 最终影响:", "- Final impact:"),
    "md.chain_fix": ("- 修复建议:", "- Remediation:"),
    # ── pipeline 确定性 dry/降级文案 ──
    "dry.coverage_notes": (
        "dry-run：仅 agent0 PITAX 基线，未做模型补充扫描",
        "dry-run: agent0 PITAX baseline only; no model-based scan was performed",
    ),
    "dry.attack_path": (
        "PITAX 规则确定性命中（dry-run 占位）",
        "PITAX deterministic rule hit (dry-run placeholder)",
    ),
    "dry.suggested_verification": (
        "static_scan / taint_flow 交叉验证",
        "static_scan / taint_flow cross-validation",
    ),
    "dry.verify_evidence": (
        "PITAX 规则确定性命中即视为已证实（确定性降级路径）",
        "PITAX deterministic rule hit is treated as verified (deterministic degradation path)",
    ),
    "dry.conclusion": (
        "dry-run：基线扫描完成，待真实模型合议",
        "dry-run: baseline scan complete; awaiting model deliberation",
    ),
    "dry.chain_pre": (
        "攻击者可接触被扫描的提示注入内容（确定性降级占位）",
        "An attacker can reach the scanned prompt-injection content (deterministic degradation placeholder)",
    ),
    "dry.chain_impact": (
        "PITAX 命中可能导致 AI 助手被劫持执行非授权指令",
        "A PITAX hit may let an AI assistant be hijacked into executing unauthorized instructions",
    ),
    "dry.chain_fix": (
        "修复对应 PITAX 规则命中的代码/配置",
        "Fix the code/configuration corresponding to the PITAX rule hit",
    ),
    # ── arbiter 确定性兜底 ──
    "fallback.conclusion": (
        "[确定性兜底定稿] 合议模型输出不可用（{a}），按 CONFIRMED 裁决机械汇总 {b} 条"
        "（severity 保守取 high，请人工复核）。",
        "[Deterministic fallback] Deliberation model output unavailable ({a}); mechanically "
        "aggregated {b} finding(s) from CONFIRMED verdicts (severity conservatively high; "
        "manual review required).",
    ),
    # ── 人话摘要 + 名词小抄（2026-11-10 用户测试反馈：非开发读者看不懂报告）──
    "md.summary_h": ("一句话摘要", "At a glance"),
    "md.summary_counts": (
        "发现 {a} 处问题：严重 {c} 处、高危 {h} 处、中危 {m} 处、低危 {l} 处。",
        "Found {a} issue(s): {c} critical, {h} high, {m} medium, {l} low.",
    ),
    "md.summary_top": (
        "最需要先看：{a} 第 {b} 行（{c}）。",
        "Look first at: {a} line {b} ({c}).",
    ),
    "md.summary_clean": (
        "未发现已覆盖规则命中；这不等于“没有漏洞”，范围见文末名词小抄。",
        "No hits from the covered rules; this is not proof of zero vulnerabilities "
        "(scope: glossary below).",
    ),
    "md.summary_dry": (
        "本次为干跑（dry-run）：命中来自确定性规则基线，未经模型裁决，适合复现流水线，不代表完整检测结果。",
        "This was a dry run: hits come from the deterministic rule baseline only, with no "
        "model adjudication; useful for reproducing the pipeline, not a full scan result.",
    ),
    "md.summary_scope": (
        "扫描范围：{a} 个文件；按 9 条确定性规则初筛。",
        "Scope: {a} file(s); screened by 9 deterministic rules.",
    ),
    "md.summary_top_ranked": (
        "按规则严重级排序，建议优先核查：{a} 第 {b} 行（{c}）。",
        "Ranked by rule severity, review first: {a} line {b} ({c}).",
    ),
    # T61-D4：raw/grouped 双口径行（仅 meta 携带 raw_matches 时渲染——直调
    # build_markdown 且 meta 无此键的旧调用方输出逐字节不变）。字段名与
    # report.json 的 meta.raw_matches / meta.grouped_findings 对齐。
    "md.summary_raw_grouped": (
        "原始命中 {a} 处 · 归并后 {b} 条（归并键=文件+规则；全部证据位置见各条证据区）。",
        "Raw matches: {a} · grouped findings: {b} (grouping key = file + rule; "
        "all evidence locations kept per entry).",
    ),
    "md.summary_mode_dry": (
        "检测模式：Dry-run（仅运行确定性规则，尚未执行模型合议）。",
        "Mode: Dry-run (deterministic rules only; no model adjudication).",
    ),
    "md.summary_mode_full": (
        "检测模式：Full Pipeline（6-Agent 模型合议已执行）。",
        "Mode: Full pipeline (6-agent model adjudication executed).",
    ),
    "md.summary_note_dry": (
        "结果说明：当前结果为规则初筛，不代表完整检测结论。",
        "Note: preliminary rule screening, not a full validated conclusion.",
    ),
    "md.summary_note_full": (
        "结果说明：确认状态以 E1/E2 证据与合议结果为准。",
        "Note: confirmation status follows E1/E2 evidence and adjudication.",
    ),
    "md.summary_next_dry": (
        "建议下一步：核查上述规则命中项，并运行完整 Agent 流水线获取进一步证据。",
        "Next: review the rule hits above, then run the full agent pipeline for further evidence.",
    ),
    "md.summary_next_full": (
        "建议下一步：优先核查严重问题，修复后重新执行完整检测。",
        "Next: review critical findings first, then re-run the full scan after fixes.",
    ),
    "md.source_dry": (
        "- 检测来源: 确定性规则 PITAX；模型裁决: 未执行；状态: 待验证",
        "- Source: deterministic PITAX rules; model verdict: not run; status: unverified",
    ),
    "md.source_evidence": (
        "- 证据来源: {a}",
        "- Evidence source: {a}",
    ),
    "md.glossary_h": ("名词小抄（给第一次看报告的人）", "Glossary (for first-time readers)"),
    "md.glossary.rule": (
        "- 规则编号（PIT-*）：命中的确定性规则；PIT-T-46 指“Agent 指令文件注入”。",
        "- Rule id (PIT-*): the deterministic rule that fired; PIT-T-46 means "
        "\"agent instruction-file injection\".",
    ),
    "md.glossary.sev": (
        "- 严重级：CRITICAL 需立即处理，HIGH 尽快修，MEDIUM/LOW 按计划修。",
        "- Severity: CRITICAL needs immediate action, HIGH soon, MEDIUM/LOW on schedule.",
    ),
    "md.glossary.line": (
        "- 文件/行号：问题出现的位置，可直接跳转核对。",
        "- File/line: where the issue is; jump there to verify.",
    ),
    "md.glossary.score": (
        "- 风险分（0-100）：按严重度加权累加（critical=4、high=3、medium=2、low=1，最高封顶 100），用于辅助问题分诊和修复优先级判断；不是概率，也不是经过统计校准的风险估计。",
        "- Risk score (0-100): severity-weighted sum (critical=4, high=3, medium=2, low=1; capped at 100) for triage and remediation priority; it is not a probability or a statistically calibrated risk estimate.",
    ),
    "md.glossary.confidence": (
        "- 置信度：不同层含义不同——PITAX 规则置信元数据 90/70（规则固定赋值，非统计概率）；LLM 假设置信度 high/medium/low；LLM 验证/最终 finding 置信度 0-1（模型自评，未校准）；不可横向比较或当作概率。",
        "- Confidence: meanings differ by layer - PITAX rule-confidence metadata 90/70 (fixed rule values, not statistical probabilities); LLM hypothesis confidence high/medium/low; LLM verification/final-finding confidence 0-1 (model self-assessment, not calibrated). Do not compare across layers or read them as probabilities.",
    ),
    "md.glossary.verdict": (
        "- UNCERTAIN：证据不足时不硬判；确认必须有工具输出（E1）或仓内原文+行号（E2）。",
        "- UNCERTAIN: no forced verdict without evidence; CONFIRMED requires tool output (E1) "
        "or verbatim repo text with line numbers (E2).",
    ),
    # ── HTML 模板（report_agent.build_html / _azure_summary，T39 2026-12-02）──
    # 英文侧=基线 f966d8b 硬编码原样搬运（en 逐字节金标见 tests/golden/）；
    # 中文侧术语与 Markdown 一致；severity 枚举、attack_detected 等机器键保留英文。
    "html.title": ("CodeRisk Arcanum — 漏洞扫描报告", "CodeRisk Arcanum — Scan Report"),
    "html.subtitle": (
        "确定性规则 + AI 裁决。本地生成；未向任何外部渠道发送。",
        "Deterministic rules + AI judge. Generated locally; nothing was sent to any external channel.",
    ),
    "html.card_findings": ("发现", "findings"),
    "html.card_pitax_hits": ("PITAX 规则命中", "PITAX rule hits"),
    "html.card_hypotheses": ("假设", "hypotheses"),
    "html.card_verdicts": ("裁决", "verdicts"),
    "html.card_degraded_verdicts": ("降级裁决", "degraded verdicts"),
    "html.note_counts": (
        "发现 = 去重后的定稿行；PITAX 规则命中 = 并入发现的确定性规则引擎行"
        "（0 = 无确定性规则命中；非规则检查仍可产生发现）。",
        "findings = final deduplicated rows; PITAX rule hits = deterministic rule-engine rows "
        "merged into findings (0 = no deterministic rule matched; non-rule checks can still "
        "produce findings).",
    ),
    # T61-D4③：slim / docs-scan 语境（meta 无 agent0_findings 键但有 raw_matches）——
    # 原 note 的"0 = 无确定性规则命中"在此失实（控制台 findings: N 即确定性原始命中），
    # 改用本键；主应用（agent0_findings 键存在，含空列表）仍用原 note。
    "html.note_counts_slim": (
        "发现 = 去重后的定稿行；PITAX 规则命中卡 = 主应用 Agent0 基线行数"
        "（本入口无 Agent0 基线故恒为 0，不代表无确定性规则命中——确定性原始命中见下行）。",
        "findings = final deduplicated rows; the PITAX rule hits card counts Agent0 baseline "
        "rows in the full app (always 0 for this entry point, which has no Agent0 baseline — "
        "it does NOT mean no deterministic rule matched; see the raw/grouped line below).",
    ),
    # T61-D4①：raw/grouped 双口径行（同 md 侧条件：仅 meta 携带 raw_matches 时渲染）。
    "html.note_raw_grouped": (
        "原始命中 {a} 处 · 归并后 {b} 条（归并键=文件+规则；证据位置全保留）。",
        "Raw matches: {a} · grouped findings: {b} (grouping key = file + rule; "
        "all evidence locations preserved).",
    ),
    "html.conclusion_h": ("整体结论", "Conclusion"),
    "html.audit_h": ("审计轨迹", "Audit trail"),
    "html.azure_h": ("Azure 门禁", "Azure gate"),
    "html.findings_h": ("发现（{a}）", "Findings ({a})"),
    "html.chains_h": ("攻击链推演（{a}）", "Attack chains ({a})"),
    "html.audit_quarantine": (
        "Prompt 隔离层: {a}/{b} 个文件已消毒，中和注入触发词 {c} 处，剥离不可见字符 {d} 个。",
        "Prompt quarantine: {a}/{b} files sanitized, {c} injection trigger phrases "
        "neutralized, {d} invisible characters stripped.",
    ),
    "html.audit_deepen": (
        "深挖: {a} 条攻击链无法自动推演，已披露占位链供人工复核。",
        "Deepen: {a} attack chain(s) could not be derived automatically; placeholders are "
        "disclosed for manual review.",
    ),
    "html.audit_severity_floor": (
        "严重级打底: {a} 条发现已回升至确定性规则级别。",
        "Severity floor: {a} finding(s) were raised back to the deterministic rule level.",
    ),
    "html.audit_node_degradation": ("节点降级 [{a}]: {b}", "Node degradation [{a}]: {b}"),
    "html.clean": (
        "配置的检查未发现已知漏洞。",
        "No known vulnerabilities were found by the configured checks.",
    ),
    "html.f_code": ("代码", "Code"),
    "html.f_evidence": ("证据", "Evidence"),
    # T47：多证据 finding 的"证据位置"区块（同 md 侧口径；复用现有 class，不新增 CSS）
    "html.evidence_locations_h": ("证据位置（{a} 处）", "Evidence locations ({a})"),
    "html.evidence_location_item": (
        "第 {a} 行 · 原始严重度 {b}",
        "line {a} · original severity {b}",
    ),
    "html.f_attack_path": ("攻击路径", "Attack path"),
    "html.f_verdict": ("裁决", "Verdict"),
    "html.f_confidence": ("置信度", "Confidence"),
    "html.f_remediation": ("修复", "Remediation"),
    "html.line": ("第 {a} 行", "line {a}"),
    "html.untitled": ("（未命名）", "(untitled)"),
    "html.chain_fallback": ("攻击链", "Attack chain"),
    "html.chain_pre": ("前置条件", "Preconditions"),
    "html.chain_lat": ("横向移动/影响面", "Lateral moves"),
    "html.chain_impact": ("最终影响", "Impact"),
    "html.chain_fix": ("修复建议", "Remediation"),
    "html.footer": (
        "由 CodeRisk Arcanum 本地生成。未知值如实报告为未知，绝不报告为干净。发布本报告需人工授权。",
        "Generated locally by CodeRisk Arcanum. Unknown values are reported as unknown, never "
        "as clean. Publication of this report requires human authorization.",
    ),
    "html.azure_disabled": (
        "Azure 门禁: <strong>已禁用</strong>（显式记录——仅本地门禁，未发起任何云端调用）。",
        "Azure gate: <strong>disabled</strong> (explicitly recorded — local door only, no "
        "cloud call was made).",
    ),
    "html.azure_enabled_empty": (
        "Azure 门禁: 已启用，无服务产生记录。",
        "Azure gate: enabled, no service produced a record.",
    ),
    "html.azure_cs": (
        "Content Safety: 已扫描 {a}/{b} 个文件，分 {c} 批；attack_detected={d}；degraded={e}；blocked={f}",
        "Content Safety: scanned {a}/{b} files in {c} batch(es); attack_detected={d}; "
        "degraded={e}; blocked={f}",
    ),
    "html.azure_pii": (
        "Language PII: 已脱敏 {a}/{b} 个文件；withheld={c}；实体分类: {d}；degraded={e}",
        "Language PII: redacted {a}/{b} files; withheld={c}; entities by category: {d}; degraded={e}",
    ),
    "html.azure_none": ("无", "none"),
}


def t(key: str, **kwargs) -> str:
    """取双语串；带 kwargs 时按模板格式化（中文侧格式化结果须与历史 f-string 逐字节一致）。"""
    try:
        zh, en = _STRINGS[key]
    except KeyError:
        raise KeyError(f"report_lang: unknown key {key!r}") from None
    template = en if is_en() else zh
    return template.format(**kwargs) if kwargs else template
