"""报告 Agent（Agent F）— 多格式输出，生成≠发布。

6 节点架构第 7 节点（裁判官之后，流水线末端）。
- 输入：裁判官的 FinalReport + Deepen 的攻击链 + 可观测性元信息
- 输出：JSON / SARIF 2.1.0 / Markdown / HTML（自包含单文件，无外部资源）
- 模型：无 LLM（纯模板渲染，确定性）
- 关键设计：报告「生成」与「发布/发送」严格分离，发布需人类授权

铁律：
- 报告只是生成，不自动发送/发布到任何外部渠道；
- SARIF 输出遵循 2.1.0 规范（results[].ruleId / locations[].physicalLocation.artifactLocation.uri 等）；
- Markdown 输出人类可读的漏洞清单（severity 排序、文件、修复建议）；
- HTML 输出必须自包含（无 CDN/字体/脚本请求），且所有动态内容一律转义；
- 攻击链与结论必须渲染（§11：attack_chains 曾全程无人渲染=深挖白做）；
- 确定性去重口径：file_path + vuln_type 相同即同一条，保留最高 severity。
"""
from __future__ import annotations

import re

import json
from html import escape as _html_escape
from typing import Any

from codeark.report_lang import is_en, t


def _esc(value: Any) -> str:
    """HTML 转义（先 str()：报告字段可能是 int/bool/None）。"""
    return _html_escape(str(value))

__all__ = [
    "SARIF_VERSION",
    "build_sarif",
    "build_markdown",
    "build_html",
    "render_report",
    "dedup_findings",
    "apply_severity_floor",
]


SARIF_VERSION = "2.1.0"

_SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}

# 2026-11-11 用户测试第二轮：中文读者先看到"这是什么问题"，编号退到括号里（GPT 评审建议）。
_SEV_CN = {"critical": "严重", "high": "高危", "medium": "中危", "low": "低危"}
_RULE_CN = {
    "PIT-E-23": "不可见字符",
    "PIT-E-54": "双向文本（Trojan Source）",
    "PIT-E-07": "Base64 编码载荷",
    "PIT-E-14": "ROT13 编码载荷",
    "PIT-E-36": "反转编码载荷",
    "PIT-E-57": "分层编码载荷",
    "PIT-T-46": "AI 代理指令文件注入",
    "PIT-T-51": "指令覆盖",
    "PIT-N-06": "文档/文件投毒",
}


_RULE_RE = re.compile(r"\[(PIT-[A-Z]+-\d+)\]")


def _rule_of(f: Any) -> str:
    """取规则编号：优先 rule 字段，其次从标题的 [PIT-...] 前缀抽取。"""
    rule = str(_f(f, "rule") or "").strip()
    if rule:
        return rule
    m = _RULE_RE.search(str(_f(f, "title") or ""))
    return m.group(1) if m else ""


def _f(f: Any, key: str, default: Any = "") -> Any:
    """兼容 dict 与 pydantic 模型两种条目形态。"""
    if isinstance(f, dict):
        return f.get(key, default)
    return getattr(f, key, default)


def _path_key(p: Any) -> str:
    return str(p or "").replace("\\", "/").strip().lower()


def apply_severity_floor(final_report: object, agent0_findings: list[dict] | None) -> int:
    """§11-H severity 确定性打底：PITAX 规则默认级别是底线。

    LLM（Verify/Arbiter）只能**带证据升级**，不可降级、不可凭空造级。
    匹配口径：(file_path 归一化, vuln_type=PITAX 规则码)。返回被升级的条数。
    """
    floor: dict[tuple[str, str], str] = {}
    for a in agent0_findings or []:
        file_key = _path_key(_f(a, "file") or _f(a, "file_path"))
        rule = str(_f(a, "rule") or _f(a, "type") or _f(a, "vuln_type") or "").strip()
        sev = str(_f(a, "severity") or "").lower()
        if not file_key or not rule or sev not in _SEV_ORDER:
            continue
        key = (file_key, rule)
        if key not in floor or _SEV_ORDER[sev] < _SEV_ORDER[floor[key]]:
            floor[key] = sev

    upgraded = 0
    for f in getattr(final_report, "findings", None) or []:
        cur = str(_f(f, "severity") or "low").lower()
        file_key = _path_key(_f(f, "file_path") or _f(f, "file"))
        rule = str(_f(f, "vuln_type") or "").strip()
        base = floor.get((file_key, rule))
        if base and _SEV_ORDER.get(cur, 9) > _SEV_ORDER[base]:
            if isinstance(f, dict):
                f["severity"] = base
            else:
                try:
                    f.severity = base
                except Exception:
                    continue
            upgraded += 1
    return upgraded


def _evidence_location(f: Any) -> dict:
    """T47：从一条原始命中提取证据位置（行号 / 证据片段 / 原始严重度）。

    证据片段口径（任务书 §2.2）：``code_snippet`` 优先，缺省时取
    ``pitax.evidence`` / ``evidence``；严重度沿用 ``_sev_word`` 口径；
    ``pitax.occurrence_lines`` 有则透传（不改检测器现有上限 20）。
    """
    pitax = _f(f, "pitax")
    if not isinstance(pitax, dict):
        pitax = {}
    loc = {
        "line": _f(f, "line") or _f(f, "line_start") or None,
        "evidence": (
            _f(f, "code_snippet") or pitax.get("evidence") or _f(f, "evidence") or ""
        ),
        "severity": _sev_word(f),
    }
    occ = pitax.get("occurrence_lines")
    if occ:
        loc["occurrence_lines"] = list(occ)
    return loc


def _location_identity(loc: Any, rule: str) -> tuple | None:
    """P0-1：evidence_locations 幂等去重键 (line, evidence, rule)。

    缺失保护：line 与 evidence 同时缺失/为空时无法确认是同一处证据，返回
    None（不参与去重、按原样保留）；rule 为空时仍以 (line, evidence) 区分，
    只要二者至少一项非空就不会把不同条目误并成一条。
    """
    if not isinstance(loc, dict):
        return None
    line = loc.get("line")
    line_s = None if line in (None, "") else str(line)
    evidence = str(loc.get("evidence") or "")
    if line_s is None and not evidence:
        return None
    return (line_s, evidence, rule)


def dedup_findings(findings: list[dict]) -> list[dict]:
    """确定性去重：同 (file_path, vuln_type/rule) 合并为一条，保留最高 severity。

    T47（2026-12-06，用户裁决"立项，同源只加字段"）：每条归并结果新增
    ``evidence_locations``（list），按**原始输入顺序**收录该组每一条原始命中的
    证据位置——归并键、条目数、顺序、"保留最高 severity" 与返回字典来源均不变；
    顶层 ``line`` / ``code_snippet`` 仍是最高 severity 那一条。未被并的单条命中
    同样带一个元素。

    P0-1（2026-12-17 外部实测复现）：证据位置累积按 ``(line, evidence, rule)``
    去重——同一行、同一证据、同一规则重复进入合并流程时不重复累计。因此
    **无重复证据时，证据位置数等于原始命中数；存在重复证据时，证据位置数
    小于原始命中数**（不再是所有输入下恒等）。缺 line 且缺 evidence 的条目
    无法判定同一性，按原样保留；不同规则命中同一行不受影响（归并键已含
    rule，且去重键也带 rule）。
    （条目为 dict 形态——merge_agent0_baseline 已归一；重复调用幂等：同名键覆盖写。）
    """
    best: dict[tuple, dict] = {}
    locations: dict[tuple, list[dict]] = {}
    seen_locations: dict[tuple, set] = {}

    def _add_location(key: tuple, rule: str, loc: Any) -> None:
        ident = _location_identity(loc, rule)
        if ident is not None:
            seen = seen_locations.setdefault(key, set())
            if ident in seen:
                return
            seen.add(ident)
        locations.setdefault(key, []).append(loc)

    for f in findings:
        key = (
            _f(f, "file_path") or _f(f, "file"),
            _f(f, "vuln_type") or _f(f, "rule") or _f(f, "type"),
        )
        rule = str(key[1] or "")
        # 两级归并不丢证据：merge_agent0_baseline 先 dedup(final) 再把 normalized
        # 与 rule_rows 二次归并——已带 evidence_locations 的条目展开沿用其全部
        # 证据位置，而不是压成单条（否则第一级被并掉的命中在第二级丢失）。
        # 重复位置由 _add_location 幂等去重（§P0-1：重复输入时位置数可小于 raw）。
        existing = _f(f, "evidence_locations")
        if isinstance(existing, list) and existing:
            for loc in existing:
                _add_location(key, rule, loc)
        else:
            _add_location(key, rule, _evidence_location(f))
        old = best.get(key)
        if old is None:
            best[key] = f
            continue
        new_rank = _SEV_ORDER.get(_sev_word(f).lower(), 9)
        old_rank = _SEV_ORDER.get(_sev_word(old).lower(), 9)
        if new_rank < old_rank:
            best[key] = f
    out: list[dict] = []
    for key, f in best.items():
        if isinstance(f, dict):
            # 浅副本再加键：主应用 dry-run 兜底报告的 findings 与 meta.agent0_findings
            # 共享同一批原始 dict——原地加键会污染 agent0 基线（T47 A6 硬约束：
            # meta.agent0_findings 不变）。副本保留全部现有键值，归并结果内容不变。
            f = dict(f)
            f["evidence_locations"] = locations[key]
        out.append(f)
    return out



def _conf_as_sev(value: object) -> str:
    """D5（台账契约类 #2 连带）：confidence 兼职 severity 兜底点的数字适配——
    float 置信（FinalReport D5 数字型）映射档位词（≥0.75 high / ≥0.5 medium /
    其余 low）；字符串口径原样返回（agent0 的 confidence=severity 词不变）。"""
    if isinstance(value, bool) or value is None:
        return ""
    if isinstance(value, (int, float)):
        return "high" if value >= 0.75 else ("medium" if value >= 0.5 else "low")
    return str(value).strip()


def _sev_word(f: dict) -> str:
    """severity 缺席时以 confidence 兜底（float 走档位映射，字符串原样）。"""
    sev = str(_f(f, "severity") or "").strip()
    if sev:
        return sev
    return _conf_as_sev(_f(f, "confidence")) or "medium"


def merge_agent0_baseline(
    findings: list[dict],
    agent0_findings: list[dict] | None,
    *,
    findings_include_agent0: bool = False,
) -> list[dict]:
    """定稿层唯一来源：确定性去重 + Agent0 规则层行合并。

    Day-2 eval 契约（eval/check_report.py）：定稿层 = 确定性规则行 + LLM 语义增量。
    agent0 命中按原键（file/rule/severity）并入，补 file_path/vuln_type 别名键贯通
    SARIF/Markdown 渲染；同 (file, rule) 多次命中由 dedup 保留最高 severity。
    渲染层与 risk_score 必须经本函数同源（2026-10-10 外审 P1：此前 risk_score 只取
    Arbiter 终态 findings，Agent0 基线在渲染层才并入，两口径漂移）。

    P0-1 数据来源契约（`findings_include_agent0`，显式参数，不靠对象身份判断）：
    - True：findings 本身就是 Agent0 原始命中集合（主应用 dry-run 兜底形态，
      final_report.findings 与 meta.agent0_findings 是同一批命中）——只归一+归并
      一次，不再把 agent0_findings 追加一遍；
    - False（默认）：findings 与 agent0_findings 是两份独立来源（Arbiter 定稿 +
      规则基线），各自计入 raw 并一起归并。
    """
    def _alias_row(f: Any) -> Any:
        row = f.model_dump() if hasattr(f, "model_dump") else f
        if isinstance(row, dict):
            row = dict(row)
            row.setdefault("file_path", row.get("file") or "")
            row.setdefault("vuln_type", row.get("rule") or row.get("type") or "")
        return row

    if findings_include_agent0:
        return dedup_findings([_alias_row(f) for f in findings or []])
    normalized = dedup_findings([f.model_dump() if hasattr(f, "model_dump") else f for f in findings])
    rule_rows: list[dict] = []
    for a in agent0_findings or []:
        if not isinstance(a, dict):
            continue
        row = dict(a)
        row.setdefault("file_path", row.get("file") or "")
        row.setdefault("vuln_type", row.get("rule") or row.get("type") or "")
        rule_rows.append(row)
    if rule_rows:
        return dedup_findings([*rule_rows, *normalized])
    return normalized


def build_sarif(findings: list[dict]) -> dict:
    """将结构化 findings 渲染为 SARIF 2.1.0 格式。"""
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rule_id = f.get("rule") or f.get("vuln_type") or f.get("type") or "RULE"
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "shortDescription": {"text": f.get("title") or f.get("description") or rule_id},
                "properties": {
                    "cwe": f.get("cwe", ""),
                    "severity": f.get("severity") or _sev_word(f),
                },
            }
        loc = {}
        uri = f.get("file_path") or f.get("file")
        if uri:
            loc = {
                "physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {
                        "startLine": f.get("line_start") or f.get("line", 0),
                        "snippet": {"text": f.get("code_snippet") or ""},
                    },
                }
            }
        # SARIF level 映射（10-24 修复：旧逻辑只认 high，critical 被降渲染为
        # warning——_SEV_ORDER 中 critical 是最高级）。最小单变量修复：仅补
        # critical→error，其余口径（confidence=high 兼容、低级=warning）不变。
        sev = str(f.get("severity") or "").lower()
        conf = _conf_as_sev(f.get("confidence")).lower()
        level = (
            "error" if sev in ("critical", "high") or conf == "high"
            else "warning"
        )
        # T61-D4④：SARIF 携带 evidence_locations（与 report.json 同构的完整列表，
        # 含 line/evidence/severity/occurrence_lines）——此前外部消费者只能看到
        # 主 location（最高 severity 那条，保持不变），跨行证据在 SARIF 面不可见。
        locs = f.get("evidence_locations")
        properties = {"evidence_locations": locs} if isinstance(locs, list) and locs else {}
        results.append({
            "ruleId": rule_id,
            "level": level,
            "message": {"text": f.get("evidence") or f.get("description") or f.get("title")},
            **({"locations": [loc]} if loc else {}),
            **({"properties": properties} if properties else {}),
        })
    # T61-D4①：run 级 raw/grouped 双计数——raw=各 finding 证据位置数之和
    # （无 evidence_locations 键的条目按一条原始命中计 1），与 render_report
    # 写入 meta.raw_matches 的语义一致：无重复证据时相等（Σ == raw）；存在
    # 同 (line, evidence, rule) 重复输入时证据位置已去重（Σ ≤ raw）。
    raw_matches = sum(
        len(f["evidence_locations"])
        if isinstance(f.get("evidence_locations"), list) and f["evidence_locations"]
        else 1
        for f in findings
    )
    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": SARIF_VERSION,
        "runs": [{
            "tool": {"driver": {"name": "CodeRisk Arcanum", "informationUri": "https://www.modelscope.cn/studios/Weike22/coderisk-arcanum", "rules": list(rules.values())}},
            "results": results,
            "properties": {
                "raw_matches": raw_matches,
                "grouped_findings": len(findings),
            },
        }],
    }


def build_markdown(
    findings: list[dict],
    attack_chains: list | None = None,
    conclusion: str = "",
    meta: dict | None = None,
) -> str:
    """渲染人类可读 Markdown：结论 → 防护元信息 → 漏洞清单 → 攻击链。

    模板标签走 report_lang（默认中文逐字节不变，ARCA_REPORT_LANG=en 出英文）。
    """
    lines = [f"# {t('report.title')}", ""]
    m = meta or {}

    # 人话摘要（2026-11-10 用户测试反馈：非开发读者读不懂报告）——放在最顶部，
    # 让第一次看的人先知道"有几处、最该先看哪一处"，再进入细节。
    lines += [f"## {t('md.summary_h')}", ""]
    if m.get("files_scanned"):
        lines.append(t("md.summary_scope", a=m["files_scanned"]))
    if findings:
        sev_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in findings:
            key = _sev_word(f).lower()
            sev_counts[key if key in sev_counts else "low"] += 1
        lines.append(
            t(
                "md.summary_counts",
                a=len(findings),
                c=sev_counts["critical"],
                h=sev_counts["high"],
                m=sev_counts["medium"],
                l=sev_counts["low"],
            )
        )
        top = sorted(findings, key=lambda f: _SEV_ORDER.get(_sev_word(f).lower(), 9))[0]
        top_file = _f(top, "file_path") or _f(top, "file") or "?"
        top_line = _f(top, "line") or _f(top, "line_start") or "?"
        top_rule = _rule_of(top)
        top_title = _f(top, "title") or _f(top, "rule") or ""
        if not is_en() and top_rule and top_rule in _RULE_CN:
            top_title = f"{_RULE_CN[top_rule]}，{top_rule}"
        lines.append(t("md.summary_top_ranked", a=top_file, b=top_line, c=top_title))
    else:
        lines.append(t("md.summary_clean"))
    # T61-D4①：raw/grouped 双口径行（对齐 report.json 的 meta 字段名与语义）——
    # 仅 meta 携带 raw_matches 时渲染；直调 build_markdown 且 meta 无此键的
    # 旧调用方（含金标路径）输出逐字节不变。
    if m.get("raw_matches") is not None:
        lines.append(t("md.summary_raw_grouped",
                       a=m["raw_matches"], b=m["grouped_findings"]))
    if m.get("dry_run"):
        lines += [t("md.summary_mode_dry"), t("md.summary_note_dry"), t("md.summary_next_dry")]
    else:
        lines += [t("md.summary_mode_full"), t("md.summary_note_full"), t("md.summary_next_full")]
    lines.append("")

    if conclusion:
        lines += [f"## {t('md.conclusion_h')}", "", conclusion, ""]
    qs = m.get("quarantine_stats") or {}
    if qs:
        lines += [
            f"## {t('md.quarantine_h')}", "",
            t("md.q_files", a=qs.get("files_total", 0), b=qs.get("files_changed", 0)),
            t("md.q_chars", a=qs.get("chars_removed", 0), b=qs.get("patterns_neutralized", 0)),
        ]
        changed = qs.get("changed_files") or []
        if changed:
            lines.append(t("md.q_changed", a=", ".join(changed)))
        lines.append("")
    if m.get("deepen_failures"):
        lines += [t("md.deepen_fail", a=m["deepen_failures"]), ""]
    if m.get("node_errors"):
        lines += [f"## ⚠ {t('md.node_errors_h')}", ""]
        for node, err in m["node_errors"].items():
            lines.append(t("md.node_err_line", a=node, b=err))
        lines.append("")

    if not findings:
        lines += [t("md.clean"), ""]
    else:
        # severity 排序：critical > high > medium > low
        sorted_findings = sorted(
            findings,
            key=lambda f: _SEV_ORDER.get(_sev_word(f).lower(), 9),
        )
        for f in sorted_findings:
            sev = _sev_word(f)
            title = _f(f, "title") or _f(f, "description") or _f(f, "rule")
            rule = _rule_of(f)
            if is_en():
                head = f"[{str(sev).upper()}] {title}"
            else:
                # 中文读者先读"这是什么问题"，规则编号退到括号里（编号仍保留，便于复现）
                label = _RULE_CN.get(rule) or title
                head = f"[{_SEV_CN.get(str(sev).lower(), sev)}] {label}"
                if rule:
                    head += f"（{rule}）"
            lines.append(f"## {head}")
            lines.append(f"- {t('md.file')}: {_f(f, 'file_path') or _f(f, 'file')}")
            if _f(f, "line") or _f(f, "line_start"):
                lines.append(f"- {t('md.line')}: {_f(f, 'line') or _f(f, 'line_start')}")
            if m.get("dry_run"):
                lines.append(t("md.source_dry"))
            elif _f(f, "evidence_source"):
                lines.append(t("md.source_evidence", a=_f(f, "evidence_source")))
            if _f(f, "code_snippet"):
                lines.append(f"- {t('md.code')}: `{_f(f, 'code_snippet')}`")
            if _f(f, "evidence"):
                lines.append(f"- {t('md.evidence')}: {_f(f, 'evidence')}")
            if _f(f, "attack_path"):
                lines.append(f"- {t('md.attack_path')}: {_f(f, 'attack_path')}")
            if _f(f, "fix") or _f(f, "remediation"):
                lines.append(f"- {t('md.fix')}: {_f(f, 'fix') or _f(f, 'remediation')}")
            # T47：仅多证据 finding 新增"证据位置"区块；恰好一个元素时不新增任何
            # 行——单证据输出与修改前逐字节一致（传智杯 E4 证据链 / T39 金标硬约束）。
            locs = _f(f, "evidence_locations") or []
            if isinstance(locs, list) and len(locs) > 1:
                lines.append(t("md.evidence_locations_h", a=len(locs)))
                for loc in locs:
                    if not isinstance(loc, dict):
                        continue
                    lines.append(t(
                        "md.evidence_location_item",
                        a=loc.get("line") or "?",
                        b=loc.get("severity") or "?",
                        c=loc.get("evidence") or "",
                    ))
            lines.append("")

    if attack_chains:
        lines += [f"## {t('md.chains_h')}", ""]
        for i, c in enumerate(attack_chains, start=1):
            ctitle = str(_f(c, "title") or "").strip()
            suffix = t("md.chain_i_suffix", a=ctitle) if ctitle else ""
            lines.append(f"### {t('md.chain_i', a=i)}{suffix}")
            pre = _f(c, "preconditions", []) or []
            lat = _f(c, "lateral_moves", []) or []
            if pre:
                lines.append(t("md.chain_pre"))
                lines += [f"  - {p}" for p in pre]
            if lat:
                lines.append(t("md.chain_lat"))
                lines += [f"  - {l}" for l in lat]
            if _f(c, "impact"):
                lines.append(f"{t('md.chain_impact')} {_f(c, 'impact')}")
            if _f(c, "remediation"):
                lines.append(f"{t('md.chain_fix')} {_f(c, 'remediation')}")
            lines.append("")

    # 名词小抄（同上，给第一次看报告的人）
    lines += ["", f"## {t('md.glossary_h')}", ""]
    for key in (
        "md.glossary.rule",
        "md.glossary.sev",
        "md.glossary.line",
        "md.glossary.score",
        "md.glossary.confidence",
        "md.glossary.verdict",
    ):
        lines.append(t(key))

    return "\n".join(lines).rstrip() + "\n"


_HTML_CSS = """
:root{--ink:#111;--muted:#5b6470;--line:#d8dee6;--bg:#fff;--panel:#f6f8fa}
*{box-sizing:border-box}
body{margin:0;background:var(--bg);color:var(--ink);
 font:15px/1.55 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,"Helvetica Neue",Arial,"Noto Sans",sans-serif}
main{max-width:960px;margin:0 auto;padding:32px 20px 56px}
h1{font-size:26px;margin:0 0 4px}
h2{font-size:19px;margin:32px 0 10px;padding-bottom:6px;border-bottom:1px solid var(--line)}
.sub{color:var(--muted);margin:0 0 20px}
.cards{display:flex;flex-wrap:wrap;gap:10px;margin:18px 0}
.card{flex:1 1 140px;background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:10px 12px}
.card b{display:block;font-size:22px;line-height:1.2}
.card span{color:var(--muted);font-size:12px}
.finding{border:1px solid var(--line);border-radius:8px;padding:14px 16px;margin:12px 0}
.finding h3{margin:0 0 6px;font-size:16px}
.chip{display:inline-block;border-radius:999px;padding:1px 9px;font-size:11px;font-weight:700;
 letter-spacing:.04em;margin-right:8px;vertical-align:2px;color:#fff}
.sev-critical{background:#8b1a1a}.sev-high{background:#b4341f}.sev-medium{background:#9a6b00}.sev-low{background:#3b6b3b}
.meta-line{color:var(--muted);font-size:13px;margin:0 0 8px}
dl{margin:8px 0 0}dt{font-weight:600;font-size:13px;margin-top:8px}dd{margin:2px 0 0;color:#222}
pre.code{background:#0f1720;color:#e6edf3;border-radius:6px;padding:10px 12px;overflow:auto;
 font:12.5px/1.5 ui-monospace,SFMono-Regular,Consolas,"Liberation Mono",monospace;white-space:pre-wrap}
.note{background:#fff8e1;border:1px solid #ecd9a0;border-radius:6px;padding:10px 12px;font-size:13px}
ul.tight{margin:6px 0;padding-left:22px}
footer{margin-top:40px;color:var(--muted);font-size:12px;border-top:1px solid var(--line);padding-top:12px}
@media print{body{font-size:12px}main{padding:0}.finding{break-inside:avoid}}
"""


def _azure_summary(meta: dict | None) -> str:
    az = (meta or {}).get("azure")
    if not isinstance(az, dict) or not az:
        return ""
    if not az.get("enabled"):
        return f'<p class="note">{t("html.azure_disabled")}</p>'
    items: list[str] = []
    cs = az.get("content_safety") or {}
    if isinstance(cs, dict) and cs.get("enabled"):
        items.append(t(
            "html.azure_cs",
            a=cs.get("documents_scanned", 0), b=cs.get("documents_total", 0),
            c=cs.get("batches", 0), d=cs.get("attack_detected"),
            e=cs.get("degraded"), f=cs.get("blocked_documents", 0),
        ))
    lang = az.get("language") or {}
    if isinstance(lang, dict) and lang.get("enabled"):
        cats = lang.get("entities_by_category") or {}
        cat_text = ", ".join(f"{k}={v}" for k, v in sorted(cats.items())) or t("html.azure_none")
        items.append(t(
            "html.azure_pii",
            a=lang.get("documents_redacted", 0), b=lang.get("documents_sampled", 0),
            c=lang.get("documents_withheld", 0), d=cat_text, e=lang.get("degraded"),
        ))
    if not items:
        return f'<p class="note">{t("html.azure_enabled_empty")}</p>'
    return "<ul class=\"tight\">" + "".join(f"<li>{_esc(i)}</li>" for i in items) + "</ul>"


def build_html(
    findings: list[dict],
    attack_chains: list | None = None,
    conclusion: str = "",
    meta: dict | None = None,
) -> str:
    """自包含单文件 HTML：无 CDN/字体/脚本请求，全部动态内容转义。

    只渲染报告里已有的事实（不补算分数）：DAG 中 risk_score 在渲染之后才计算，
    故本页用 findings 计数、PITAX 命中数、假设/判决数与隔离层统计。
    """
    m = meta or {}
    qs = m.get("quarantine_stats") or {}
    hypothesis_set = m.get("hypothesis_set")
    hyps = hypothesis_set.get("hypotheses") if isinstance(hypothesis_set, dict) else []
    hyps = hyps or []
    verifications = m.get("verifications") or []
    cards = [
        (len(findings), t("html.card_findings")),
        (len(m.get("agent0_findings") or []), t("html.card_pitax_hits")),
        (len(hyps), t("html.card_hypotheses")),
        (len(verifications), t("html.card_verdicts")),
        (m.get("verify_degraded", 0), t("html.card_degraded_verdicts")),
    ]
    parts = [
        f"<!doctype html><html lang=\"{'en' if is_en() else 'zh-CN'}\"><head><meta charset=\"utf-8\">",
        "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
        "<meta name=\"generator\" content=\"codeark\">",
        f"<title>{t('html.title')}</title>",
        f"<style>{_HTML_CSS}</style></head><body><main>",
        f"<h1>{t('html.title')}</h1>",
        f"<p class=\"sub\">{t('html.subtitle')}</p>",
        "<div class=\"cards\">",
    ]
    for value, label in cards:
        parts.append(f'<div class="card"><b>{_esc(value)}</b><span>{_esc(label)}</span></div>')
    parts.append("</div>")
    # T26-fix：findings 与 PITAX rule hits 口径不同，并列须解释（否则出现无说明的 4 vs 0）
    # T61-D4③：slim / docs-scan 入口 meta 无 agent0_findings 键——原 note 的
    # "0 = 无确定性规则命中"在此失实（控制台 findings: N 即确定性原始命中），
    # 换用 note_counts_slim；主应用（agent0_findings 键存在，含空列表）维持原 note。
    note_key = (
        "html.note_counts_slim"
        if "agent0_findings" not in m and m.get("raw_matches") is not None
        else "html.note_counts"
    )
    parts.append(f'<p class="note">{t(note_key)}</p>')
    # T61-D4①：raw/grouped 双口径行（同 md 侧条件，仅 meta 携带 raw_matches 时渲染）。
    if m.get("raw_matches") is not None:
        parts.append(
            f'<p class="note">{t("html.note_raw_grouped", a=m["raw_matches"], b=m["grouped_findings"])}</p>'
        )

    if conclusion:
        parts += [f"<h2>{t('html.conclusion_h')}</h2>", f"<p>{_esc(conclusion)}</p>"]

    audit: list[str] = []
    if qs:
        audit.append(t(
            "html.audit_quarantine",
            a=qs.get("files_changed", 0), b=qs.get("files_total", 0),
            c=qs.get("patterns_neutralized", 0), d=qs.get("chars_removed", 0),
        ))
    if m.get("deepen_failures"):
        audit.append(t("html.audit_deepen", a=m["deepen_failures"]))
    if m.get("severity_floor_upgraded"):
        audit.append(t("html.audit_severity_floor", a=m["severity_floor_upgraded"]))
    for node, err in (m.get("node_errors") or {}).items():
        audit.append(t("html.audit_node_degradation", a=node, b=err))
    if audit:
        parts += [f"<h2>{t('html.audit_h')}</h2>", "<ul class=\"tight\">"]
        parts += [f"<li>{_esc(item)}</li>" for item in audit]
        parts.append("</ul>")
    azure_html = _azure_summary(m)
    if azure_html:
        parts += [f"<h2>{t('html.azure_h')}</h2>", azure_html]

    if not findings:
        parts.append(f"<p>{t('html.clean')}</p>")
    else:
        ordered = sorted(
            findings,
            key=lambda f: _SEV_ORDER.get(
                str(_f(f, "severity") or _f(f, "confidence") or "medium").lower(), 9
            ),
        )
        parts.append(f"<h2>{t('html.findings_h', a=len(ordered))}</h2>")
        for f in ordered:
            sev = _severity_class(_f(f, "severity") or _f(f, "confidence") or "medium")
            title = _f(f, "title") or _f(f, "description") or _f(f, "rule") or t("html.untitled")
            location = _f(f, "file_path") or _f(f, "file") or ""
            line = _f(f, "line") or _f(f, "line_start") or ""
            rule = _f(f, "rule") or _f(f, "vuln_type") or ""
            meta_line = " · ".join(
                _esc(str(x)) for x in (location, t("html.line", a=line) if line else "", rule) if x
            )
            parts.append('<article class="finding">')
            parts.append(f'<h3><span class="chip sev-{sev}">{sev.upper()}</span>{_esc(title)}</h3>')
            if meta_line:
                parts.append(f'<p class="meta-line">{meta_line}</p>')
            parts.append("<dl>")
            snippet = _f(f, "code_snippet")
            if snippet:
                parts.append(f'<dt>{t("html.f_code")}</dt><dd><pre class="code">{_esc(snippet)}</pre></dd>')
            for label_key, key in (
                ("html.f_evidence", "evidence"),
                ("html.f_attack_path", "attack_path"),
                ("html.f_verdict", "verdict"),
                ("html.f_confidence", "confidence"),
                ("html.f_remediation", "fix"),
            ):
                value = _f(f, key)
                if not value and key == "fix":
                    value = _f(f, "remediation")
                if value:
                    parts.append(f"<dt>{t(label_key)}</dt><dd>{_esc(value)}</dd>")
            # T47：仅多证据 finding 新增"证据位置"区块（不新增 CSS——金标含样式表
            # 全文）；单证据分支保留原 "</dl></article>" 单 append，逐字节不变。
            locs = _f(f, "evidence_locations") or []
            if isinstance(locs, list) and len(locs) > 1:
                parts.append("</dl>")
                parts.append(
                    f'<p class="meta-line"><strong>{t("html.evidence_locations_h", a=len(locs))}</strong></p>'
                )
                parts.append('<ul class="tight">')
                for loc in locs:
                    if not isinstance(loc, dict):
                        continue
                    label = t("html.evidence_location_item",
                              a=loc.get("line") or "?", b=loc.get("severity") or "?")
                    parts.append(
                        f"<li>{_esc(label)} <code>{_esc(loc.get('evidence') or '')}</code></li>"
                    )
                parts.append("</ul>")
                parts.append("</article>")
            else:
                parts.append("</dl></article>")

    if attack_chains:
        parts.append(f"<h2>{t('html.chains_h', a=len(attack_chains))}</h2>")
        for i, chain in enumerate(attack_chains, start=1):
            ctitle = str(_f(chain, "title") or "").strip()
            parts.append(
                f"<h3>{i}. {_esc(ctitle) if ctitle else t('html.chain_fallback')}</h3><ul class=\"tight\">"
            )
            for label_key, key in (
                ("html.chain_pre", "preconditions"),
                ("html.chain_lat", "lateral_moves"),
            ):
                values = _f(chain, key, []) or []
                if isinstance(values, (list, tuple)) and values:
                    parts.append(
                        f"<li><strong>{t(label_key)}:</strong> "
                        + _esc("; ".join(str(v) for v in values))
                        + "</li>"
                    )
            for label_key, key in (("html.chain_impact", "impact"), ("html.chain_fix", "remediation")):
                value = _f(chain, key)
                if value:
                    parts.append(f"<li><strong>{t(label_key)}:</strong> {_esc(value)}</li>")
            parts.append("</ul>")

    parts.append(f"<footer>{t('html.footer')}</footer>")
    parts.append("</main></body></html>")
    return "\n".join(parts)


def _severity_class(sev: Any) -> str:
    value = str(sev or "medium").strip().lower()
    return value if value in _SEV_ORDER else "medium"


def render_report(
    final: object,
    formats: list[str],
    attack_chains: list | None = None,
    meta: dict | None = None,
    *,
    findings_include_agent0: bool = False,
) -> dict[str, Any]:
    """将裁判官定稿 + 攻击链 + 元信息渲染为指定格式。

    Args:
        final: 裁判官输出的结构化报告草案（FinalReport 或 dict 或 findings 列表）。
        formats: 需要的格式，如 ["json", "sarif", "markdown"]。
        attack_chains: Deepen 的攻击链（§11：必须进最终报告，不再只存不渲）。
        meta: 可观测性元信息（隔离层统计 / 深挖降级计数）。
        findings_include_agent0: 显式数据来源契约（P0-1）。True 表示 final 的
            findings 已包含 Agent0 原始命中（主应用 dry-run 兜底形态）——
            raw_matches 只按 findings 计一次，归并也不再追加 agent0_findings；
            False（默认）表示 findings 与 meta.agent0_findings 是两份独立来源。

    Returns:
        {"json": ..., "sarif": {...}, "markdown": "..."} 仅含请求的格式。
    """
    # 统一成 findings 列表 + conclusion：兼容 FinalReport / dict / 原始 findings 列表
    conclusion = ""
    if isinstance(final, list):
        findings = final
    elif isinstance(final, dict):
        findings = final.get("findings") or final.get("results") or []
        conclusion = str(final.get("conclusion") or "")
    else:
        findings = getattr(final, "findings", None) or getattr(final, "results", None) or []
        conclusion = str(getattr(final, "conclusion", "") or "")
    # 兼容 dict 形式条目 + 确定性去重 + Agent0 基线合并（与 risk_score 定稿层同源）
    # T47：raw/grouped 双计数——raw_matches=去重前进入归并的条目总数（slim 即
    # len(dicts)），grouped_findings=归并后条目数。meta 为调用方字典时保持原地
    # 使用、只多两个键（slim CLI 控制台第二行据此打印）；meta=None 时新建字典。
    # P0-1：dry-run 的 final_report.findings 即 Agent0 原始命中集合（调用方显式
    # 传 findings_include_agent0=True），raw 只计一次，不得再与 agent0 列表相加；
    # 默认 False 时两列表是独立来源（Arbiter 定稿 + 规则基线），按原口径相加。
    agent0 = (meta or {}).get("agent0_findings")
    if findings_include_agent0:
        raw_matches = len(findings)
    else:
        raw_matches = len(findings) + sum(1 for a in agent0 or [] if isinstance(a, dict))
    findings = merge_agent0_baseline(
        findings, agent0, findings_include_agent0=findings_include_agent0
    )
    meta_out = meta if meta is not None else {}
    meta_out["raw_matches"] = raw_matches
    meta_out["grouped_findings"] = len(findings)
    chains = [
        c.model_dump() if hasattr(c, "model_dump") else c
        for c in (attack_chains or [])
    ]

    out: dict[str, Any] = {}
    if "json" in formats:
        out["json"] = json.dumps(
            {
                "findings": findings,
                "attack_chains": chains,
                "conclusion": conclusion,
                "meta": meta_out,
            },
            ensure_ascii=False, indent=2,
        )
    if "sarif" in formats:
        out["sarif"] = build_sarif(findings)
    if "markdown" in formats:
        out["markdown"] = build_markdown(findings, chains, conclusion, meta_out)
    if "html" in formats:
        out["html"] = build_html(findings, chains, conclusion, meta_out)
    return out