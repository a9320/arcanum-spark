"""CodeRisk Arcanum — 命令行入口。

用法：
    python -m codeark.cli <repo_dir> [--dry] [--out OUT] [--formats json,sarif,markdown,html]
    python -m codeark.cli scan <repo_dir> [同上去掉 scan 的选项]
    python -m codeark.cli docs-scan <docx/xlsx/pptx 或目录> [--out OUT] [--formats json,html]

- <repo_dir>：待扫描的仓库目录（本地路径）
- scan：子命令别名，与直接给目录同义（保留旧用法的向后兼容）
- docs-scan：Office 文档注入体检（docx/xlsx/pptx 抽文本 → PITAX 规则；零依赖抽取）
- --dry：离线 dry-run（不调用 LLM，用 agent0 PITAX 基线跑通全链路；默认不启用）
- --out：报告输出目录（默认 ./reports）
- --formats：逗号分隔的格式（默认 json,sarif,markdown；html=自包含单页）

流程：读取仓库代码文件 → 6 节点 Graph → 落盘报告 + 打印风险分/命中摘要。
报告只生成到本地，不发送任何外部渠道（生成≠发布）。
"""
from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Callable

# 让 codeark 可被直接运行（python codeark/cli.py）
ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Windows 兼容：stdout/stderr 重定向到文件或经 WSL→Windows interop 启动时，编码会退回
# 系统 ANSI 码页（GBK 等），emoji print 直接 UnicodeEncodeError → 退出码 1。
# 入口统一钉死 UTF-8；个别历史无法编码字符降级 replace，保证验证链路跨 shell 行为一致。
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8", errors="replace")
    except (AttributeError, ValueError):
        pass

from codeark.graph.gate_factory import build_gate_from_env
from codeark.graph.pipeline import run_pipeline
from codeark.models.factory import make_stage_models_from_env
from codeark.pitax.detectors import is_ai_config_path
from codeark.report_lang import is_en

# 要读的代码文件扩展名
_SOURCE_EXTS = {
    ".py", ".js", ".ts", ".jsx", ".tsx", ".java", ".go", ".rs",
    ".c", ".cpp", ".h", ".rb", ".php", ".sh", ".bash", ".sql",
    ".html", ".htm", ".vue", ".json", ".yaml", ".yml", ".toml",
    ".ini", ".cfg", ".txt", ".md",
}
# 跳过的目录
_SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".pytest_cache"}


def _est_tokens(text: str) -> int:
    """粗估 token 数：ASCII ~4 字符/token，非 ASCII（CJK 等）按 ~1 字符/token 计。"""
    nonascii = sum(1 for ch in text if ord(ch) > 127)
    return (len(text) - nonascii) // 4 + nonascii


def _read_repo(repo_dir: Path, limit_kb: int = 512) -> dict[str, str]:
    """递归读取仓库代码文件到 {相对路径: 内容}。跳过大文件与二进制。

    总量预算 ARCA_SCOUT_MAX_TOTAL_TOKENS（默认 60000，0=不设限）：真实仓 446 文件
    全量注入曾以 ~908K tokens 撑爆 98K ctx（2026-10-07 axios 实证），故按
    AI 配置文件优先、小文件优先的确定性顺序贪心装填，装不下的整文件跳过并披露。
    """
    budget = int(os.getenv("ARCA_SCOUT_MAX_TOTAL_TOKENS", "60000"))
    candidates: list[tuple[int, int, str, str]] = []
    for p in sorted(repo_dir.rglob("*")):
        if not p.is_file():
            continue
        rel = str(p.relative_to(repo_dir)).replace("\\", "/")
        if any(part in _SKIP_DIRS for part in p.parts):
            continue
        # 无扩展名文件（如 .cursor/rules）是 AI 助手加载的高危注入面，必须纳入扫描；
        # 二进制基本都有扩展名，且下方 utf-8+strip 兜底可再滤一层
        if p.suffix and p.suffix.lower() not in _SOURCE_EXTS:
            continue
        try:
            if p.stat().st_size > limit_kb * 1024:
                continue  # 跳过超大文件
            content = p.read_text(encoding="utf-8", errors="replace")
        except Exception:
            continue
        if content.strip():
            rank = 0 if is_ai_config_path(rel) else 1
            candidates.append((rank, _est_tokens(content), rel, content))

    files: dict[str, str] = {}
    total = 0
    skipped: list[str] = []
    for _rank, est, rel, content in sorted(candidates, key=lambda c: (c[0], c[1], c[2])):
        if budget and total + est > budget:
            skipped.append(rel)
            continue
        files[rel] = content
        total += est
    if budget:
        print(f"   Scout input budget: {len(files)} files / ~{total} est. tokens "
              f"(cap {budget}); {len(skipped)} files skipped over budget")
    else:
        print("   Scout input budget: disabled (ARCA_SCOUT_MAX_TOTAL_TOKENS=0)")
    return files


def _build_gate(dry: bool) -> tuple[Callable | None, str]:
    """gate 装配（与 eval/run_gate_e2e 同一工厂=单一数据源）：dry-run 不装配。

    生产挂载策略见 gate_factory.build_gate_from_env：模型缺失/配置非法返回
    (None, reason)，调用方告警后无 gate 继续扫（v1.2 FP 标定发现的接线缺口，
    2026-10-07 补齐）。
    """
    if dry:
        return None, "dry-run"
    return build_gate_from_env()


async def _main(args: argparse.Namespace) -> int:
    repo_dir = Path(args.repo).resolve()
    if not repo_dir.is_dir():
        print(f"❌ Repo directory not found: {repo_dir}")
        return 1

    print(f"📂 Reading repo: {repo_dir}")
    files = _read_repo(repo_dir)
    print(f"   Read {len(files)} code files")
    if not files:
        print("   No code files read, exiting.")
        return 1

    print(f"{'🧪' if args.dry else '🤖'} Running the 6-node pipeline ({'dry-run' if args.dry else 'configured LLMs'})...")
    stage_models = None if args.dry else make_stage_models_from_env()
    gate_callable, gate_meta = _build_gate(args.dry)
    print(f"   Gate: {'armed' if gate_callable else 'disabled'} ({gate_meta})")
    result = await run_pipeline(files, dry=args.dry, stage_models=stage_models,
                                hypothesis_gate=gate_callable)

    # 打印摘要
    print(f"\n⚖️  Risk score: {result.risk_score}/100")
    if is_en():
        print(
            "   Severity-weighted sum (critical=4, high=3, medium=2, low=1; capped at 100). "
            "This is a triage aid, not a probability or statistically calibrated risk estimate. "
            "Review severity counts and individual findings when prioritizing remediation."
        )
    else:
        print(
            "   风险分按严重度加权累加（critical=4、high=3、medium=2、low=1，最高封顶 100），"
            "用于辅助问题分诊和修复优先级判断；它不是概率，也不是经过统计校准的风险估计。"
            "实际处置应结合各严重度数量和具体 finding 判断。"
        )
    print(f"   Agent0 PITAX hits: {len(result.agent0_findings)}")
    hyps = getattr(result.hypothesis_set, "hypotheses", [])
    print(f"   Scout hypotheses: {len(hyps)}")
    print(f"   Verify verdicts: {len(result.verifications)} (CONFIRMED={sum(1 for v in result.verifications if getattr(v,'verdict','')=='CONFIRMED')})")
    print(f"   Attack chains: {len(result.attack_chains)}")
    qs = getattr(result, "quarantine_stats", {}) or {}
    if qs:
        print(
            f"   🛡️ Prompt quarantine: {qs.get('files_changed', 0)}/{qs.get('files_total', 0)} files sanitized, "
            f"{qs.get('patterns_neutralized', 0)} injection trigger phrases neutralized, "
            f"{qs.get('chars_removed', 0)} invisible characters stripped"
        )
    if getattr(result, "deepen_failures", 0):
        print(f"   ⚠️ Deepen degradation: {result.deepen_failures} chains failed auto-derivation (disclosed as placeholders; manual review required)")
    for node, err in (getattr(result, "node_errors", {}) or {}).items():
        print(f"   ⚠️ Node degradation [{node}]: {err}")

    # 落盘报告
    out_dir = Path(args.out).resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    formats = [f.strip() for f in args.formats.split(",")]
    written: list[Path] = []
    for name in formats:
        if name not in result.reports:
            print(f"   ⚠️ Format not produced: {name}")
            continue
        data = result.reports[name]
        if name == "json":
            fp = out_dir / "report.json"
            fp.write_text(data, encoding="utf-8")
        elif name == "sarif":
            fp = out_dir / "report.sarif"
            fp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
        elif name == "markdown":
            fp = out_dir / "report.md"
            fp.write_text(data, encoding="utf-8")
        elif name == "html":
            fp = out_dir / "report.html"
            fp.write_text(data, encoding="utf-8")
        else:
            continue
        written.append(fp)

    print(f"\n📄 Reports written (generation ≠ publication; nothing sent externally):")
    for fp in written:
        print(f"   - {fp} ({fp.stat().st_size} B)")

    # 风险分与命中数落盘为 summary.json
    # 口径（11-26 T26 Qoder 发现）：confirmed_verifications=CONFIRMED 判决数，
    # confirmed_findings=最终报告 findings 数（两者可不等：多条判决可收敛到同一条
    # finding，或证据不足的判决不产 finding）。原字段名 confirmed 语义含糊，已拆分。
    try:
        _final_findings = len(json.loads(result.reports.get("json") or "{}").get("findings", []))
    except (ValueError, TypeError, AttributeError):
        _final_findings = -1  # 未请求 json 格式时无法计数（-1=未知，非 0）
    (out_dir / "summary.json").write_text(
        json.dumps({
            "risk_score": result.risk_score,
            "agent0_findings": len(result.agent0_findings),
            "hypotheses": len(hyps),
            "verifications": len(result.verifications),
            "confirmed_verifications": sum(1 for v in result.verifications if getattr(v, "verdict", "") == "CONFIRMED"),
            "confirmed_findings": _final_findings,
            "attack_chains": len(result.attack_chains),
            "deepen_failures": getattr(result, "deepen_failures", 0),
            "quarantine_stats": getattr(result, "quarantine_stats", {}),
            "node_errors": getattr(result, "node_errors", {}),
            "dry_run": args.dry,
        }, ensure_ascii=False, indent=2),
        encoding="utf-8",
    )
    return 0


def main(argv: list[str] | None = None) -> int:
    args_list = list(sys.argv[1:] if argv is None else argv)
    # 子命令别名：`codeark docs-scan` 走 Office 文档体检（独立参数面）
    if args_list and args_list[0] == "docs-scan":
        from codeark.office_scan import run_cli

        return run_cli(args_list[1:])
    # 子命令别名：`codeark scan <repo>` 与 `codeark <repo>` 同义（旧脚本零改动）
    if args_list and args_list[0] == "scan":
        args_list = args_list[1:]
    parser = argparse.ArgumentParser(
        description="CodeRisk Arcanum — 6-agent AI vulnerability scan pipeline",
        epilog="examples:  python -m codeark.cli demo/vuln-demo-repo --dry --formats json,html --out reports/quickstart\n"
               "            ARCA_REPORT_LANG=en python -m codeark.cli scan demo/vuln-demo-repo --dry --formats json,html\n"
               "            python -m codeark.cli docs-scan demo/poisoned-doc --formats json,html\n"
               "            note: reports are Chinese by default; set ARCA_REPORT_LANG=en for English\n"
               "            note: 'scan' is a compatibility alias — `codeark scan <repo>` is the same as `codeark <repo>`",
        formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("repo", help="repository directory to scan")
    parser.add_argument("--dry", action="store_true", help="offline dry-run (no LLM calls)")
    parser.add_argument("--out", default="./reports", help="report output directory (default ./reports)")
    parser.add_argument("--formats", default="json,sarif,markdown", help="output formats, comma-separated (json,sarif,markdown,html)")
    args = parser.parse_args(args_list)
    # 11-10 用户测试：非法格式此前只打一行 ⚠️ 且退出码 0，用户不知道合法值是什么。
    # 改为启动前显式报错并列出可选值（exit 2），避免"看起来成功了其实没输出"。
    _valid = {"json", "sarif", "markdown", "html"}
    _requested = [f.strip() for f in args.formats.split(",") if f.strip()]
    _unknown = [f for f in _requested if f not in _valid]
    if _unknown or not _requested:
        print(f"❌ 未知输出格式: {', '.join(_unknown) or '(空)'}")
        print(f"   可选: {', '.join(sorted(_valid))}（逗号分隔，例如 --formats json,markdown）")
        return 2
    return asyncio.run(_main(args))


if __name__ == "__main__":
    sys.exit(main())