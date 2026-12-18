"""Graph 编排 — 6 节点流水线串联（无卡阶段骨架）。

把 6 个节点按蓝图顺序串成确定性流水线：
    agent0(PITAX规则) → scout(侦察) → verify(验证) → deepen(深挖)
        → arbiter(裁判合议) → report(报告渲染)

设计原则（对照蓝图 §5 工程机制）：
- **权威计算确定性**：风险评分/汇总值由代码算（compute_risk_score），不让 LLM 算；
- **证据可追溯**：每个阶段的结果都保留原始证据字段，传递的是结构化数据而非闲聊；
- **生成≠发布**：report 只产出格式文件，不发送任何外部渠道；
- **可验证性**：每节点可单独跑/可注入 mock，端到端可在离线数据上重演。

当前无卡阶段：默认用免费模型（DeepSeek）驱动 LLM 节点；
卡批后仅需替换 make_model("bedrock") 即可切 Claude，Graph 编排本身不动。
"""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Callable

from codeark.agents.agent0_pitax import run_agent0
from codeark.agents.scout_agent import run_scout
from codeark.agents.verify_agent import run_verify_split
from codeark.agents.deepen_agent import run_deepen
from codeark.agents.arbiter_agent import run_arbiter
from codeark.agents.report_agent import render_report, apply_severity_floor, merge_agent0_baseline
from codeark.graph.quarantine import quarantine_files
from codeark.models.factory import make_stage_tuning_from_env
from codeark.models.routing import StageModels, StageTuning, redact_error
from codeark.provenance import collect_provenance
from codeark.report_lang import is_en, t as _t

__all__ = [
    "GraphResult",
    "compute_risk_score",
    "CodeRiskGraph",
    "run_pipeline",
]


# ────────────────────────── 权威计算（确定性）─────────────────────────
_SEV_WEIGHT = {"critical": 4, "high": 3, "medium": 2, "low": 1}
# 注：之前缺少 "critical" 键，导致 rules.py 中 severity=critical 的规则
# （PIT-T-46 / PIT-E-57）被 .get(sev, 1) 静默当成 low 计 1 分（2026-09-11 修复）。


def _field(f: Any, key: str, default: str = "") -> str:
    """兼容 dict 与 pydantic 模型两种 finding 形态(实弹修复)"""
    if isinstance(f, dict):
        return str(f.get(key) or default)
    return str(getattr(f, key, None) or default)


def _jsonable(x: Any) -> Any:
    """pydantic 模型→dict / list 递归——供 meta 落盘 JSON。"""
    if hasattr(x, "model_dump"):
        return x.model_dump()
    if isinstance(x, list):
        return [_jsonable(i) for i in x]
    return x


def compute_risk_score(findings: list[Any]) -> int:
    """由确定性代码计算风险总分，绝不让 LLM 算分（蓝图 §5.2）。

    规则：每个高危 +3 / 中危 +2 / 低危 +1，取总和（封顶 100）。
    """
    total = 0
    for f in findings:
        sev = _field(f, "severity", "") or _field(f, "confidence", "") or "low"
        total += _SEV_WEIGHT.get(sev.lower(), 1)
    return min(total, 100)


# ────────────────────────── 图执行结果 ──────────────────────────
class GraphResult:
    """整条流水线的可追溯结果（含每节点输出 + 汇总）。"""

    def __init__(self) -> None:
        self.agent0_findings: list[dict] = []
        self.hypothesis_set: Any = None
        self.gated_hypothesis_set: Any = None
        self.verifications: list[Any] = []
        self.attack_chains: list[Any] = []
        self.final_report: Any = None
        self.reports: dict[str, Any] = {}
        self.risk_score: int = 0
        # 隔离层统计（§11-B）：多少文件被消毒、中和了多少注入触发词
        self.quarantine_stats: dict[str, Any] = {}
        # Deepen 解析降级计数（治本可观测性：坏链不再静默消失）
        self.deepen_failures: int = 0
        # 节点级故障披露（invoke 级容错：失败节点降级为确定性路径并记录）
        self.node_errors: dict[str, str] = {}
        # 假设集来源（gate v1.2 钉假设集：三臂验收共用同一批假设时为 "pinned"）
        self.hypothesis_source: str = "scout"
        # severity 确定性打底（§11-H）：LLM 试图降级规则级别时被抬回的条数
        self.severity_floor_upgraded: int = 0
        # Scout→Verify gate：默认关闭；启用时只记录并重排，不删除原始假设。
        self.gate: dict[str, Any] = {"enabled": False, "reason": "disabled"}
        # Azure 基线 gate（IC27 v1）：默认关；开启时记录两个云服务的覆盖率与降级
        # （dry-run 不跑云服务，但报告 schema 与启用路径同形）
        self.azure: dict[str, Any] = {
            "enabled": False,
            "content_safety": {"enabled": False, "reason": "disabled"},
            "language": {"enabled": False, "reason": "disabled"},
        }

    def to_dict(self) -> dict:
        def _dump(x: Any) -> Any:
            if hasattr(x, "model_dump"):
                return x.model_dump()
            if isinstance(x, list):
                return [_dump(i) for i in x]
            return x

        return {
            "agent0_findings": self.agent0_findings,
            "hypothesis_source": self.hypothesis_source,
            "hypothesis_set": _dump(self.hypothesis_set),
            "gated_hypothesis_set": _dump(self.gated_hypothesis_set),
            "verifications": _dump(self.verifications),
            "attack_chains": _dump(self.attack_chains),
            "final_report": _dump(self.final_report),
            "reports": self.reports,
            "risk_score": self.risk_score,
            "quarantine_stats": self.quarantine_stats,
            "deepen_failures": self.deepen_failures,
            "node_errors": self.node_errors,
            "severity_floor_upgraded": self.severity_floor_upgraded,
            "gate": self.gate,
            "azure": self.azure,
        }


# ────────────────────────── 图（6 节点串联）──────────────────────────
class CodeRiskGraph:
    """6 节点流水线编排器。

    用法：
        g = CodeRiskGraph()
        result = await g.run(files)          # 真实 LLM 跑通
        result = await g.run(files, dry=True)  # 离线 dry-run，不烧模型
    """

    def __init__(
        self,
        model=None,
        dry: bool = False,
        *,
        stage_models: StageModels | None = None,
        tuning: StageTuning | None = None,
        hypothesis_gate: Callable[[Any, list[dict]], Any] | None = None,
        memory_service: Any | None = None,
    ) -> None:
        self.model = model  # None → 各节点用默认免费模型
        self.stage_models = stage_models
        # verify/deepen 循环调用调优：缺省从 ARCA_*_MAX_CONCURRENCY 等环境变量读取
        self.tuning = tuning if tuning is not None else make_stage_tuning_from_env()
        self.hypothesis_gate = hypothesis_gate
        self.memory_service = memory_service
        self.dry = dry

    def _model_for(self, stage: str):
        if self.stage_models is None:
            return self.model
        return self.stage_models.resolve(stage, self.model)

    # ── dry-run：离线确定性路径（用 agent0 + 简单结构化占位，不调 LLM）──
    def _dry_scout(self, files: dict[str, str], baseline: list[dict]) -> Any:
        from codeark.models.schemas import HypothesisSet, VulnHypothesis
        hyps = []
        for f in baseline:
            hyps.append(VulnHypothesis(
                title=f.get("title", f.get("type", "PITAX finding")),
                vuln_type=f.get("type", "PITAX"),
                file_path=f.get("file", ""),
                line_start=int(f.get("line", 0)),
                line_end=int(f.get("line", 0)),
                code_snippet=f.get("code_snippet", ""),
                attack_path=_t("dry.attack_path"),
                confidence="high",
                suggested_verification=_t("dry.suggested_verification"),
            ))
        return HypothesisSet(hypotheses=hyps, coverage_notes=_t("dry.coverage_notes"))

    # ── dry/降级共用：规则基线验证（CONFIRMED=规则命中即证实，dry 语义）──
    @staticmethod
    def _dry_verify(hypothesis_set: Any) -> list:
        from codeark.models.schemas import VerificationResult
        out = []
        for h in hypothesis_set.hypotheses:
            out.append(VerificationResult(
                hypothesis_id=getattr(h, "id", ""),
                hypothesis_title=h.title,
                verdict="CONFIRMED",
                confidence=0.9,
                evidence=_t("dry.verify_evidence"),
                verification_method="pitax_scan(deterministic)",
            ))
        return out

    @staticmethod
    def _dry_chains(confirmed: list) -> list:
        from codeark.models.schemas import AttackChain
        return [AttackChain(
            preconditions=[_t("dry.chain_pre")],
            lateral_moves=[],
            impact=_t("dry.chain_impact"),
            remediation=_t("dry.chain_fix"),
        ) for _ in confirmed]

    # ── gate v2 不变量防御：I1 子集性 / I2 保护优先（违反即抛错，由调用点收口 fallback）──
    @staticmethod
    def _check_gate_invariants(original: Any, gated: Any, gate_meta: dict[str, Any]) -> None:
        original_ids = [getattr(h, "id", "") for h in getattr(original, "hypotheses", [])]
        kept_ids = [getattr(h, "id", "") for h in getattr(gated, "hypotheses", [])]
        pruned_ids = [str(pid) for pid in (gate_meta.get("pruned_ids") or [])]
        if len(kept_ids) != len(set(kept_ids)):
            raise ValueError("gate invariant I1 violated: kept contains duplicate ids" if is_en() else "gate 不变量 I1 违反：kept 含重复 id")
        if not set(kept_ids) <= set(original_ids):
            raise ValueError("gate invariant I1 violated: kept contains ids outside the original set" if is_en() else "gate 不变量 I1 违反：kept 含原集外 id")
        if set(kept_ids) & set(pruned_ids):
            raise ValueError("gate invariant I1 violated: kept ∩ pruned is not empty" if is_en() else "gate 不变量 I1 违反：kept ∩ pruned 非空")
        if set(kept_ids) | set(pruned_ids) != set(original_ids):
            raise ValueError("gate invariant I1 violated: kept ∪ pruned != original" if is_en() else "gate 不变量 I1 违反：kept ∪ pruned != original")
        protected_ids = {str(pid) for pid in (gate_meta.get("protected_ids") or [])}
        if protected_ids & set(pruned_ids):
            raise ValueError("gate invariant I2 violated: protected hypotheses were pruned" if is_en() else "gate 不变量 I2 违反：protected 假设被剪")

    # ── 主入口 ──
    async def run(
        self, files: dict[str, str], *, pinned_hypothesis_set: Any = None
    ) -> GraphResult:
        res = GraphResult()
        started_at = datetime.now(timezone.utc)

        # 1. Agent0：PITAX 规则层（无 LLM，确定性基线）——永远跑**原始**文件
        res.agent0_findings = run_agent0(files)

        # 1.5 隔离层（§11-B）：LLM prompt 只看消毒版；工具/Agent0 看原始版。
        safe_files = files
        if not self.dry:
            # 1.45 Azure 基线 gate（IC27 v1）：默认关。开启时在确定性隔离之前过云服务
            # ——Prompt Shields 看原始文件，PII 脱敏作用于之后要进模型的文本。
            try:
                from codeark.azure.preflight import run_azure_gate

                gate = run_azure_gate(files)
                safe_files = gate.files
                res.azure = gate.meta
            except Exception as exc:  # 云服务故障不得让整条流水线失败
                res.azure = {
                    "enabled": True,
                    "degraded": True,
                    "reason": f"{type(exc).__name__}: {redact_error(exc)}",
                }
                res.node_errors["azure_gate"] = res.azure["reason"]
            safe_files, res.quarantine_stats = quarantine_files(safe_files)

        # 2. 侦察：基线之外的**语义增量**发现（失败 → 降级为规则基线假设，不中断流水线）
        if pinned_hypothesis_set is not None:
            # gate v1.2 钉假设集：三臂验收共用同一批假设（跳过 Scout，防假设集漂移污染对照）。
            res.hypothesis_source = "pinned"
            if isinstance(pinned_hypothesis_set, dict):
                from codeark.models.schemas import HypothesisSet

                pinned_hypothesis_set = HypothesisSet.model_validate(pinned_hypothesis_set)
            res.hypothesis_set = pinned_hypothesis_set
        elif self.dry:
            res.hypothesis_set = self._dry_scout(files, res.agent0_findings)
        else:
            try:
                memory_prompt = ""
                if self.memory_service is not None:
                    try:
                        memory_prompt = self.memory_service.build_insight_prompt()
                    except Exception as memory_exc:
                        res.node_errors["memory"] = f"{type(memory_exc).__name__}: {redact_error(memory_exc)}"
                scout_kwargs = {
                    "prompt_files": safe_files,
                    "agent0_findings": res.agent0_findings,
                    "fallback_model": (
                        self.stage_models.fallback("scout") if self.stage_models else None
                    ),
                }
                if self.memory_service is not None:
                    scout_kwargs["memory_prompt"] = memory_prompt
                res.hypothesis_set = await run_scout(
                    files, self._model_for("scout"), **scout_kwargs
                )
            except Exception as exc:
                res.node_errors["scout"] = f"{type(exc).__name__}: {redact_error(exc)}"
                print(f"[Pipeline] ⚠ Scout failed, degrading to rule-baseline hypotheses: {redact_error(exc)}" if is_en() else f"[Pipeline] ⚠ Scout 失败，降级为规则基线假设: {redact_error(exc)}")
                res.hypothesis_set = self._dry_scout(files, res.agent0_findings)
        # 假设编号 H1..Hn（确定性，验证/报告按 id 结构化对齐，替代 title 字符串匹配）
        from codeark.models.schemas import assign_hypothesis_ids
        assign_hypothesis_ids(res.hypothesis_set)

        # 2.5 可选 gate：默认关闭；只把重排副本交给后续节点，原始 Scout 集永存。
        verify_hypothesis_set = res.hypothesis_set
        if self.hypothesis_gate is not None and not self.dry:
            try:
                decision = self.hypothesis_gate(res.hypothesis_set, res.agent0_findings)
                if hasattr(decision, "hypothesis_set") and hasattr(decision, "metadata"):
                    verify_hypothesis_set = decision.hypothesis_set
                    res.gate = dict(decision.metadata)
                elif isinstance(decision, tuple) and len(decision) == 2:
                    verify_hypothesis_set, metadata = decision
                    res.gate = dict(metadata)
                else:
                    raise TypeError("hypothesis_gate must return GateResult or (HypothesisSet, metadata)")
                if not hasattr(verify_hypothesis_set, "hypotheses"):
                    raise TypeError("hypothesis_gate returned no HypothesisSet")
                # I1/I2 防御校验：gate 声称的剪枝必须自洽，越界即走 fallback（fail-open）
                self._check_gate_invariants(res.hypothesis_set, verify_hypothesis_set, res.gate)
            except Exception as exc:
                res.gate = {
                    "enabled": True,
                    "backend": getattr(self.hypothesis_gate, "__name__", "custom"),
                    "fallback": True,
                    "reason": f"{type(exc).__name__}: {redact_error(exc)}",
                    "ordered_ids": [getattr(h, "id", "") for h in res.hypothesis_set.hypotheses],
                    "selected_ids": [getattr(h, "id", "") for h in res.hypothesis_set.hypotheses],
                    "pruned_ids": [],
                }
                print(f"[Pipeline] ⚠ gate failed, falling back to original hypothesis order: {redact_error(exc)}" if is_en() else f"[Pipeline] ⚠ gate 失败，回退原始假设顺序: {redact_error(exc)}")
                verify_hypothesis_set = res.hypothesis_set
        res.gated_hypothesis_set = verify_hypothesis_set if self.hypothesis_gate is not None and not self.dry else None

        # 3. 验证：**逐假设拆分**裁决（每条独立小调用，REFUTED/UNCERTAIN 有出现空间；
        #    失败 → 降级为规则证实口径）
        if self.dry:
            res.verifications = self._dry_verify(res.hypothesis_set)
        else:
            try:
                res.verifications = await run_verify_split(
                    verify_hypothesis_set, files, self._model_for("verify"), prompt_files=safe_files,
                    inter_call_delay=self.tuning.verify_delay,
                    max_concurrency=self.tuning.verify_concurrency,
                    per_invoke_timeout=self.tuning.verify_timeout,
                )
            except Exception as exc:
                res.node_errors["verify"] = f"{type(exc).__name__}: {redact_error(exc)}"
                print(f"[Pipeline] ⚠ Verify failed, degrading to rule-verified verdicts: {redact_error(exc)}" if is_en() else f"[Pipeline] ⚠ Verify 失败，降级为规则证实口径: {redact_error(exc)}")
                res.verifications = self._dry_verify(verify_hypothesis_set)

        # 3.5 可选跨 run 记忆：只写稳定类型/路径键，不持久化原文证据。
        if self.memory_service is not None and not self.dry:
            by_id = {str(getattr(h, "id", "")): h for h in verify_hypothesis_set.hypotheses}
            for verdict in res.verifications:
                try:
                    hyp = by_id.get(str(getattr(verdict, "hypothesis_id", "")))
                    if hyp is None:
                        continue
                    key = (
                        f"{str(getattr(hyp, 'vuln_type', '') or 'UNKNOWN').strip().upper()}"
                        f"@{str(getattr(hyp, 'file_path', '') or '').replace(chr(92), '/').strip().lower()}"
                    )
                    self.memory_service.record_verdict(
                        key,
                        str(getattr(verdict, "verdict", "") or ""),
                    )
                except Exception as memory_exc:
                    res.node_errors["memory"] = f"{type(memory_exc).__name__}: {redact_error(memory_exc)}"
                    break

        # 4. 深挖：对 CONFIRMED 推演攻击链（失败 → 占位链 + 降级计数披露）
        confirmed = [v for v in res.verifications if getattr(v, "verdict", "") == "CONFIRMED"]
        if self.dry:
            res.attack_chains = self._dry_chains(confirmed)
        else:
            try:
                res.attack_chains = await run_deepen(
                    confirmed, files, self._model_for("deepen"), prompt_files=safe_files,
                    inter_call_delay=self.tuning.deepen_delay,
                    max_concurrency=self.tuning.deepen_concurrency,
                    per_invoke_timeout=self.tuning.deepen_timeout,
                )
            except Exception as exc:
                res.node_errors["deepen"] = f"{type(exc).__name__}: {redact_error(exc)}"
                print(f"[Pipeline] ⚠ Deepen failed, emitting placeholder chains and recording degradation: {redact_error(exc)}" if is_en() else f"[Pipeline] ⚠ Deepen 失败，输出占位链并记降级: {redact_error(exc)}")
                res.attack_chains = self._dry_chains(confirmed)
                res.deepen_failures = len(confirmed)
            else:
                res.deepen_failures = getattr(res.attack_chains, "failures", 0)

        # 5. 裁判官：多源合议定稿（内部已含重试+确定性兜底；此处再保一层不崩）
        if self.dry:
            res.final_report = {
                "findings": res.agent0_findings,
                "conclusion": _t("dry.conclusion"),
            }
        else:
            try:
                res.final_report = await run_arbiter(
                    verify_hypothesis_set, res.verifications, res.attack_chains,
                    self._model_for("arbiter"),
                )
            except Exception as exc:
                res.node_errors["arbiter"] = f"{type(exc).__name__}: {redact_error(exc)}"
                print(f"[Pipeline] ⚠ Arbiter error, switching to deterministic fallback report: {redact_error(exc)}" if is_en() else f"[Pipeline] ⚠ Arbiter 异常，切换确定性兜底定稿: {redact_error(exc)}")
                from codeark.agents.arbiter_agent import _deterministic_fallback_report
                res.final_report = _deterministic_fallback_report(
                    res.verifications, res.attack_chains, verify_hypothesis_set,
                    reason=f"arbiter error {type(exc).__name__}: {redact_error(exc)}" if is_en() else f"arbiter 异常 {type(exc).__name__}: {redact_error(exc)}",
                )

        # 5.5 severity 确定性打底（§11-H）：规则级别是底线，LLM 只能带证据升级
        res.severity_floor_upgraded = apply_severity_floor(
            res.final_report, res.agent0_findings
        )
        if res.severity_floor_upgraded:
            print(f"[Pipeline] severity floor: {res.severity_floor_upgraded} finding(s) downgraded by LLM were raised back to the rule floor" if is_en()
              else f"[Pipeline] severity 打底: {res.severity_floor_upgraded} 条被 LLM 降级，已抬回规则底线")

        # 6. 报告：确定性渲染（JSON/SARIF/Markdown），生成≠发布
        # 攻击链与隔离层统计一并进报告（§11：链曾只存不渲）
        # meta 携带 agent0 基线摘要（eval/check_report.py 的确定性校验输入）
        # meta 同时归档 hypothesis_set/verifications（gate 数据底座：此前假设层
        # 在渲染边界被丢弃，只活在内存与流式日志里，重跑即销毁——eval/replay.py 依赖）
        res.reports = render_report(
            res.final_report,
            ["json", "sarif", "markdown", "html"],
            attack_chains=res.attack_chains,
            meta={
                "quarantine_stats": res.quarantine_stats,
                "deepen_failures": res.deepen_failures,
                "node_errors": res.node_errors,
                "severity_floor_upgraded": res.severity_floor_upgraded,
                "agent0_findings": res.agent0_findings,
                "hypothesis_source": res.hypothesis_source,
                "hypothesis_set": _jsonable(res.hypothesis_set),
                "gated_hypothesis_set": _jsonable(res.gated_hypothesis_set),
                "gate": res.gate,
                "verifications": _jsonable(res.verifications),
                # 10-18 T3：降级记录显式计数（degraded=True 的裁决不得当真实 UNCERTAIN 采信）
                "verify_degraded": sum(
                    1 for v in res.verifications if getattr(v, "degraded", False)
                ),
                # Azure 基线 gate 的覆盖率与降级（默认关时显式记 enabled=false）
                "azure": res.azure,
                # 11-09 provenance：模型/端点（脱敏）/tuning/commit，观测用不参与判分
                "provenance": collect_provenance(started_at=started_at),
                # 11-10 用户测试：报告顶部摘要需要区分干跑与真实跑批
                "dry_run": bool(self.dry),
                # 11-11 摘要补"查了什么"：扫描文件数
                "files_scanned": len(files),
            },
            # P0-1 显式数据来源契约：dry-run 的 final_report.findings 就是
            # res.agent0_findings（同一批 Agent0 命中），raw 只计一次 / 只归并一次。
            findings_include_agent0=bool(self.dry),
        )

        # 权威计算：风险分（确定性代码）
        # 优先级：合议定稿 findings（LLM 层产出）→ Agent0 规则层兜底。
        # 修复 §11-A：原写法 `res.agent0_findings or ...` 因 or 短路，
        # 导致 LLM 层产出对风险分零影响（两次端到端均恒为 22）。
        # 修复 2026-10-10 外审 P1：风险分与渲染报告同源——定稿层在渲染层
        # 合并 Agent0 规则行，风险分改经同一 merge_agent0_baseline 计算，
        # 不再只取 Arbiter findings（规则层有命中时此前会低估）。
        final_findings = None
        if isinstance(res.final_report, dict):
            final_findings = res.final_report.get("findings")
        elif res.final_report is not None:
            final_findings = getattr(res.final_report, "findings", None)
        res.risk_score = compute_risk_score(
            merge_agent0_baseline(
                final_findings if final_findings else [],
                res.agent0_findings,
                findings_include_agent0=bool(self.dry),
            )
        )
        return res


# ── 便捷入口 ──
async def run_pipeline(
    files: dict[str, str],
    model=None,
    dry: bool = False,
    *,
    stage_models: StageModels | None = None,
    hypothesis_gate: Callable[[Any, list[dict]], Any] | None = None,
    memory_service: Any | None = None,
    pinned_hypothesis_set: Any = None,
) -> GraphResult:
    """一次性跑完整 6 节点流水线。"""
    graph = CodeRiskGraph(
        model=model,
        dry=dry,
        stage_models=stage_models,
        hypothesis_gate=hypothesis_gate,
        memory_service=memory_service,
    )
    return await graph.run(files, pinned_hypothesis_set=pinned_hypothesis_set)
