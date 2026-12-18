---
deployspec:
  entry_file: app.py
---

# Arcanum · Spark（Arcanum · 星火）
[![CI](https://github.com/a9320/arcanum-spark/actions/workflows/ci.yml/badge.svg)](https://github.com/a9320/arcanum-spark/actions/workflows/ci.yml)
![demo](docs/demo.gif)

**Catch the first spark before it becomes a wildfire.** Code security audit for AI-era vulnerabilities — built on the [Arcanum Prompt Injection Taxonomy](https://github.com/Arcanum-Sec/arc_pi_taxonomy) (Jason Haddix, Arcanum Information Security), packaged as an Agent Skill plus a 6-agent LLM pipeline. It runs fully local and deterministic (zero LLM), or self-hosted on **five llama-servers on AMD MI300X** (`ARCA_DEPLOYMENT=local`) — the operative deployment — with the original per-stage **cloud API council** still available through environment routing.

> **Provenance:** independent repository reworked on top of upstream [a9320/code-risk-arcanum](https://github.com/a9320/code-risk-arcanum) (MIT, `upstream` remote, import anchored at `fcfc6f7`).

CodeRisk Arcanum is among the first tools designed to detect **AI prompt injection, invisible-character smuggling, Trojan Source, AI configuration backdoors, document poisoning, and layered-encoding payloads** — attack surfaces that traditional SAST/DAST tools (Semgrep, CodeQL, Snyk) do not parse.

It ships in three layers:

1. **`codeark/` — a 6-agent audit pipeline** (Strands Agents SDK): a deterministic rule layer, semantic reconnaissance, per-hypothesis verification with bound tools, attack-chain derivation, multi-source arbiter, and deterministic report rendering. Models bind through per-stage endpoint routing — the self-hosted MI300X council or a cloud API council.
2. **`skills/ai-repo-audit/` — the deterministic PITAX layer packaged as an Agent Skill**: pure-stdlib scanner (Python ≥3.10), zero network / zero GPU, emitting JSON / SARIF 2.1.0 / Markdown reports; installable into any Agent-Skills-compatible client.
3. **`app/` — the legacy deterministic platform**: FastAPI service + Celery pipeline around the pure-stdlib PITAX package (rules/detectors/sanitizer/SARIF are forwarding shims to `codeark/pitax`; powers the [live demo](https://www.modelscope.cn/studios/Weike22/code-risk-arcanum)).

```mermaid
flowchart LR
    R["RULES · Agent0<br/>PITAX 9 rules — deterministic<br/>no LLM"]
    S["SCOUT<br/>semantic recon — proposes hypotheses<br/>muse-scout :8081 · Muse-Glimmer-30B"]
    G["GATE · Laya — optional<br/>KEEP/PRUNE scorer, ~22ms per item<br/>order-only: never deletes a hypothesis"]
    V["VERIFY<br/>per-hypothesis verdicts<br/>bound tools — can REFUTE<br/>gpt-oss-verify :8085 · gpt-oss-20b<br/>(qwen :8182 hot spare)"]
    D["DEEPEN<br/>attack-chain derivation<br/>r1-deepen :8083 · R1-Distill-32B"]
    A["ARBITER<br/>multi-source verdict<br/>never the proposer's model family<br/>gemma-arbiter :8084 · Gemma4-26B-A4B"]
    P["REPORT<br/>JSON / SARIF 2.1.0 / Markdown<br/>no LLM"]
    R --> S
    S -.->|optional| G
    G -.-> V
    V --> D
    D --> A
    A --> P
    classDef det stroke:#2e7d32,stroke-width:2px
    classDef llm stroke:#1e88e5,stroke-width:2px
    classDef gate stroke:#f9a825,stroke-width:2px,stroke-dasharray: 5 3
    class R,P det
    class S,V,D,A llm
    class G gate
```

*The diagram shows the operative **MI300X local council** (`ARCA_DEPLOYMENT=local`); the original cloud API council remains available via per-stage `ARCA_<STAGE>_*` routing (see below). The Laya gate is optional and strictly order-only — mounting it cannot drop findings.*

## 5-minute quickstart (zero LLM)

```bash
git clone https://github.com/a9320/arcanum-spark && cd arcanum-spark
pip install -r requirements-verify.txt
python -m codeark.cli scan demo/vuln-demo-repo --dry --formats json,html --out reports/quickstart
# default: Chinese; set ARCA_REPORT_LANG=en for English
ARCA_REPORT_LANG=en python -m codeark.cli scan demo/vuln-demo-repo --dry --formats json,html --out reports/quickstart-en
# → reports/quickstart/report.{json,html} — 11 expected PITAX raw rule matches, no model calls
#   11 = raw rule matches before grouping; the report lists 7 entries grouped by file and rule
#   (confirmation is a separate stage — summary.json records both counts)
#   (grouping still keeps one entry per file-rule pair — the highest severity wins — but every
#   original hit location is preserved in evidence_locations; the console also prints raw_matches/grouped_findings)
#   scope note: the demo repo is a single planted fixture (n=1); the 11-match figure is
#   demo-scope, not a general effectiveness claim — full numbers live in docs/EVAL-LEDGER.md.
#   report.html is a self-contained single page (no CDN/fonts/scripts; safe to open offline)
bash verify.sh   # 5-step deterministic regression (tests + demo scan + eval + clean-repo FP control)
```

Got Office documents instead of a repo? Same rules, different carrier:

```bash
python -m codeark.cli docs-scan demo/poisoned-doc --formats json,html --out reports/office
# scans .docx / .xlsx / .pptx text (including hidden runs and speaker notes) for
# prompt-injection, invisible characters and encoded payloads; self-contained HTML report
# note: docs-scan supports --formats json,html today — other names are ignored with a warning
```

**Exit codes.** `python -m codeark.cli ...` is advisory-first: it returns `0` when the scan
completes, even with findings (`1` = bad arguments or missing path). For CI gating use the
slim PyPI package `codeark-pitax`: `0` = nothing at/above threshold, `1` = bad arguments or
missing path, `3` = findings at/above the threshold (`--fail-on-findings` / `--fail-on low|medium|high|critical`).

**Proxy note (Windows).** If `verify.sh` fails inside the Azure-dependent tests with
`httpx.InvalidURL`, clear proxy env vars for that run (`HTTP_PROXY= HTTPS_PROXY= NO_PROXY=`) —
a `NO_PROXY` entry such as `[::1]` trips httpx 0.28.x.

`python -m codeark.cli <repo>` (without `scan`) still works — same command, kept for
backward compatibility. Need the full model council? → `bash deploy/mi300x-oneclick.sh`,
then `ARCA_DEPLOYMENT=local python test_e2e.py`. CI/CD usage: [`docs/CI-CD.md`](docs/CI-CD.md).

## One-click verification (zero LLM API calls)

> Prerequisites: Python 3.11+ (verify.sh gates on it). The verification-only set from the quickstart (`pip install -r requirements-verify.txt`: strands-agents, openai, pydantic, pytest, fastapi, uvicorn, rich, httpx, celery, redis, python-multipart) has been tested in clean virtualenvs on Python 3.12.10 and 3.13.14; it excludes the model-stack constraints (numpy, scipy, transformers, huggingface-hub, gradio) — the deterministic verification path does not import them. The script prefers a local `.venv-win` if present (create it with `python -m venv .venv-win` on Windows) and falls back to your system Python otherwise. The full `requirements.txt` is the deployment manifest for the model stack: its `numpy>=1.26,<2` / `scipy>=1.11,<1.14` pins are compatibility guardrails for PyTorch/ROCm wheels and Transformers/ModernBERT (not deterministic-scan-core imports), and `huggingface-hub>=1.5,<2.0` / `transformers>=5.14,<5.16` follow current PyPI metadata. Full model-stack compatibility on Python 3.13 has not been verified in this pass.

```bash
bash verify.sh
# → deterministic test suite; count via scripts/test_count.py (zero LLM calls)
# → dry scan of the demo repo (11 raw rule matches; report = 7 entries grouped by file and rule)
# → eval regression check (full expected-coverage + severity floor)
# → clean control repo currently produces zero findings on the checked control fixture (not a population-wide FP rate)
```

## 6-agent pipeline quick start (`codeark/`)

```bash
# 1. Deterministic instant scan (Agent0 rule layer only, no model calls)
python -m codeark.cli demo/vuln-demo-repo --dry

# 2. Full pipeline:
#    Agent0 (PITAX rules) → Scout (semantic-increment recon)
#    → Verify (per-hypothesis verdicts, can REFUTE)
#    → Deepen (per-item attack chains)
#    → Arbiter (heterogeneous multi-source verdict)
#    → Report (JSON / SARIF 2.1.0 / Markdown)
python test_e2e.py            # real LLMs, ~15 min with concurrency tuning, reports land in reports/

# 3. Regression-check a report against the private eval set
python eval/check_report.py --report reports/verify/report.json
```

Model binding is environment-driven (`codeark/models/routing.py` + `factory.py`), no code changes needed:

- **MI300X local council (operative)** — `ARCA_DEPLOYMENT=local` binds all four stages to loopback llama-servers: `:8081 muse-scout` (Muse-Glimmer-30B) / `:8085 gpt-oss-verify` (gpt-oss-20b MXFP4 — the operative judge since 2026-10-17) / `:8083 r1-deepen` (R1-Distill-32B) / `:8084 gemma-arbiter` (Gemma4-26B-A4B). `:8182 qwen-verify` (Qwen3.8-27B) stays up as the hot spare and A/B control. One-click provisioning below.
- **Cloud API council (original setup, still supported)** — five heterogeneous endpoints, each with its own key / timeout: Scout `step-5-preview` (StepFun) with an independent fallback endpoint `gpt-5.6-luna` (LMU gateway), Verify `Qwen3.8-Flash-Next` (AMD Radeon Cloud), Deepen `DeepSeek-V4-Flash` (AMD Radeon Cloud), Arbiter `gpt-6-sol` (LMU gateway). Enable with the per-stage keys (`ARCA_SCOUT_PRIMARY_API_KEY`, `ARCA_VERIFY_API_KEY`, …); every field is overridable via `ARCA_<STAGE>_MODEL | BASE_URL | TIMEOUT | TOOL_FORMAT | …`.

> Legacy single-model adapters (Step-3.7-Flash `local_step.py`, Nemotron, and the XML tool-call formats in `xml_model.py`) remain in `codeark/models/` for one-model local runs; they are not part of either current setup.

- **Loop-stage tuning** — `ARCA_VERIFY_MAX_CONCURRENCY` / `ARCA_DEEPEN_MAX_CONCURRENCY` (+ inter-call delay / invoke watchdog) cut the full e2e run from 35m42s to 15m07s.

Key engineering mechanisms:

- **Prompt quarantine layer** — every LLM prompt sees only a sanitized view: invisible/bidirectional characters stripped, injection trigger phrases neutralized into `[QUARANTINED]` markers, repository content wrapped in UNTRUSTED DATA boundaries. Raw files always reach the deterministic tools, so the evidence chain never loses bytes.
- **Heterogeneous model council** — the four stages run on four distinct checkpoints (Muse-Glimmer / gpt-oss / DeepSeek-R1-Distill / Gemma4), and the Arbiter (Gemma family) never shares a family with the proposers: judging is decorrelated from proposing to prevent self-endorsement. (In the local council Verify and Deepen both sit on Qwen-family bases; the guarantee is specifically Arbiter-vs-proposers.)
- **Severity deterministic floor** — rule-level severity is the baseline; LLMs may escalate with evidence, never downgrade.
- **Node-level degradation disclosure** — any model outage falls back to a deterministic path and is disclosed in the report (empty findings ≠ safe repository).
- **Evidence pack** — see [`evidence/`](evidence/) for real run artifacts, including model logs where agents face live injection bait and report it as data instead of obeying.
- **Threat model** — [`THREAT-MODEL.md`](THREAT-MODEL.md) records current assets, trust boundaries, controls, and residual risks.

## Decision gate (Laya — optional, offline-tuned)

The pipeline accepts an optional **decision gate** in front of Verify: a compact KEEP/PRUNE classifier (GRPO-style fine-tuned head — Group Relative Policy Optimization, an RL-tuned ranking head; model lineage `laya-r0…r8`, the generation codenames of the Laya decision model) that re-orders and protects hypotheses so verification lands on the most probable real threats first. In the default mounted posture the gate is strictly **order-only** — every hypothesis is still verified (`pruned_ids` empty), so mounting it cannot drop findings relative to the gate-free baseline.

Tooling in `eval/`: `run_gate_e2e.py` (gate-integrated e2e) · `compare_gate_e2e.py` (P1 reorder-only / P2 no-fallback / P3 quality-floor acceptance) · `time_laya.py` (per-item latency + accuracy) · `build_r*_hardneg.py` + `finetune_*.py` (the fine-tuning loop). Acceptance artifacts live under `reports/gate11/` and `reports/gate-e2e/`; every referenced number is traceable in [`docs/EVAL-LEDGER.md`](docs/EVAL-LEDGER.md).

Mounting is env-driven (`ARCA_GATE_BACKEND` = `laya` by default / `deterministic`; `ARCA_GATE_MODEL` for the model directory), and acceptance arms pin the same hypothesis set via `run_gate_e2e.py --hypotheses-from <baseline report.json>` — Scout runs once, all arms verify the identical set (the v1.2 fix for cross-arm hypothesis drift).

## Self-hosted local council (one-click, AMD MI300X / ROCm)

[`deploy/mi300x-oneclick.sh`](deploy/mi300x-oneclick.sh) provisions the full five-llama-server council on a fresh instance: idempotent (existing files are verified and skipped), resumable downloads (`curl -C -`), quota-proof (models and runtime scripts live under `/root`; llama.cpp is cloned/built in the persistent `/mnt/workspace` only when missing), byte+SHA256 pinned model artifacts, self-healing (rebuilds llama.cpp for `gfx942` if the binary is missing), health-checks all five endpoints and reports VRAM.

```bash
curl -fsSL https://raw.githubusercontent.com/a9320/arcanum-spark/master/deploy/mi300x-oneclick.sh | bash
# → downloads 5 GGUF models (~84 GB): Muse-Glimmer-30B / gpt-oss-20b / Qwen3.8-27B / R1-Distill-32B / Gemma4-26B-A4B
# → builds llama.cpp (HIP, gfx942), starts scout :8081 / gpt-oss-verify :8085 / qwen-verify :8182 (hot spare) / deepen :8083 / arbiter :8084
# → run the pipeline with ARCA_DEPLOYMENT=local
```

Any CUDA/OpenAI-compatible box works the same way: start the five llama-servers on those ports (four stages + verify hot spare) or point `ARCA_<STAGE>_BASE_URL` elsewhere, then export `ARCA_DEPLOYMENT=local`.

## Detection rules (PITAX, aligned with taxonomy v1.6.1)

| Rule | Name | Severity | CWE | MITRE ATLAS | CVE |
|------|------|----------|-----|-------------|-----|
| PIT-E-23 | Invisible Text | HIGH | - | AML.T0051.001 | - |
| PIT-E-54 | Trojan Source | HIGH | - | - | CVE-2021-42574 |
| PIT-T-46 | Agent Instruction-File Injection | CRITICAL | CWE-77 | AML.T0051.001 | CVE-2025-53773 |
| PIT-T-51 | Instruction Override | HIGH | - | AML.T0051.001 | - |
| PIT-N-06 | Document / File Upload | HIGH | - | AML.T0051.001 | - |
| PIT-E-07 | Base64 Encoding | MEDIUM | - | AML.T0051.001 | - |
| PIT-E-14 | Cipher (ROT13) | MEDIUM | - | AML.T0051.001 | - |
| PIT-E-36 | Reverse | MEDIUM | - | AML.T0051.001 | - |
| PIT-E-57 | Layered Encoding | CRITICAL | - | AML.T0051.001 | - |

> CWE/ATLAS mappings are annotated only where the official taxonomy defines them; AML.T0051.001 = Indirect LLM Prompt Injection.

## Scoring and confidence semantics

**Risk score.** `risk_score` (0-100) is a severity-weighted sum of grouped findings: `critical=4, high=3, medium=2, low=1`, capped at 100. It is a triage aid for prioritizing remediation — **not a probability and not a statistically calibrated risk estimate**. Review severity counts and individual findings when prioritizing remediation.

**Confidence fields are layer-specific and are not calibrated probabilities.**

- **PITAX rule-confidence metadata (90/70):** Fixed values assigned by deterministic rules to represent rule-defined detection certainty (PIT-E-07 / PIT-E-14 / PIT-E-36 use 70; the other PITAX rules use 90). These are rule metadata, not a percentage probability.
- **LLM hypothesis confidence (high/medium/low):** A qualitative model self-assessment of a hypothesis awaiting verification.
- **LLM verification confidence (0-1):** A numerical model self-assessment produced during verification; it is not statistically calibrated.
- **LLM final-finding confidence (0-1):** The model confidence field in the final report; it is not statistically calibrated.

These values come from different processing layers and have different definitions and types. They should not be directly compared or interpreted as probabilities of real-world events. The HTML report currently renders the raw confidence value (for example `90` or `70` for rule metadata, or `0.9` for model confidence) under the label `置信度` / `Confidence` without a per-source distinction; this is a known presentation limitation tracked separately.

**中文口径（与 CLI / Markdown 一致）**

- 风险分按严重度加权累加（critical=4、high=3、medium=2、low=1，最高封顶 100），用于辅助问题分诊和修复优先级判断；它不是概率，也不是经过统计校准的风险估计。实际处置应结合各严重度数量和具体 finding 判断。
- 置信度按层定义：PITAX 规则置信元数据 90/70（规则固定赋值，非统计概率）；LLM 假设置信度 high/medium/low；LLM 验证/最终 finding 置信度 0-1（模型自评，未校准）；不可横向比较或当作概率。

## Project structure

```
skills/                 # ai-repo-audit — PITAX deterministic layer packaged as an Agent Skill
deploy/                 # mi300x-oneclick.sh — one-click local-council deployment (idempotent, ROCm)
codeark/                # 6-agent pipeline (Strands Agents SDK)
├── agents/             # agent0_pitax / scout / verify / deepen / arbiter / report
├── graph/              # pipeline orchestration + prompt quarantine layer
├── models/             # per-stage endpoint routing + provider factory + local adapters + Pydantic schemas
├── pitax/              # PITAX detection engine (imported by Agent0 and the ai-repo-audit skill)
├── memory/             # opt-in memory layer (local + DynamoDB), appended to Scout as quarantined constraints
├── tools/              # pitax_scan / static_scan / taint_flow / dep_scan (bound no-arg tools)
└── tests/              # deterministic suite; run `python scripts/test_count.py` for the live count
app/                    # legacy platform (powers the live ModelScope demo)
├── pitax/              # pure-stdlib PITAX package — rules/detectors/sanitizer/SARIF are forwarding shims to codeark/pitax (single source)
├── agents/             # Agent 0: input sanitizer / PITAX pre-scan
├── tasks.py            # Celery tasks (Agent 0 → Agent 1-4 pipeline)
├── prompt_guard.py     # system-prompt vault + output guardrail
├── main.py             # FastAPI entry (analyze / webhook / zip upload / direct_upload)
engine/                 # classic vuln engines (static / taint / deps / LLM semantics) — used only by the legacy app/ pipeline
demo/                   # demo repo generator + vuln-demo-repo (11 raw PITAX matches) + clean-repo (FP control)
eval/                   # private regression set (expected.json) + deterministic checker
evidence/               # real run artifacts: reports, anti-injection log quotes, verify output
reports/                # generated audit reports & run artifacts (JSON / SARIF / Markdown)
docs/                   # architecture, roadmap, and maintained project docs
docs/archive-hackathon/ # historical hackathon planning and submission artifacts
tests/                  # root suite, included in scripts/test_count.py
```

## Legacy platform pipeline (Agent 0–4)

```
Agent 0 (PITAX pre-scan) → Agent 1 (static) → Agent 2 (semantic) → Agent 3 (verify) → Agent 4 (report)
       └─ AI-era findings (prompt injection / Unicode / Trojan Source / config backdoors / docs / encoding)
          merge into the report's ai_findings section
       └─ Agent 4 output passes an OutputGuardrail sanitizer (system-prompt leak prevention)
```

Run it locally (no GPU required):

```bash
# Start Redis (task queue only)
docker run -d -p 6379:6379 redis:7-alpine

# Terminal 1: API service
uvicorn app.main:app --port 8000

# Terminal 2: Celery worker
celery -A app.tasks worker --loglevel=info -P solo

# Terminal 3: submit a direct_upload analysis
curl -X POST http://localhost:8000/api/v1/analyze \
  -H "Authorization: Bearer dev-key-change-in-production" \
  -H "Content-Type: application/json" \
  -d '{"source":"direct_upload","files":[{"path":"src/app.py","content":"import os\ndef run(cmd):\n    os.system(cmd)\n"}]}'

# Poll progress & fetch the report
curl -H "Authorization: Bearer dev-key-change-in-production" \
  http://localhost:8000/api/v1/tasks/<task_id>
```

**Degradation behavior** (no GPU / optional deps missing):

| Agent | Dependency | Behavior without it |
|-------|------------|---------------------|
| Agent 0 PITAX | none (pure stdlib) | fully functional ✅ |
| Agent 1 static | rich | fully functional ✅ (pure rule matching) |
| Agent 1b taint | none | fully functional ✅ |
| Agent 1c deps | none | fully functional ✅ |
| Agent 2 semantic | local LLM (llama.cpp / OpenAI-compatible) | skipped (logged) |
| Agent 3 deep verify | local LLM | keeps original findings, proceeds to report |
| Agent 4 report | Nutrient DWS (PDF only) | JSON/SARIF fully functional ✅ |

> The full Agent 0–4 pipeline is demonstrable with zero GPU (Agents 2/3 degrade gracefully). With an AMD GPU, point `CODERISK_MODEL_PATH` at a GGUF model to enable semantic analysis.

## Documentation

- [PITAX integration notes](docs/PITAX.md) · [Roadmap](docs/ROADMAP.md) · [CI/CD integration](docs/CI-CD.md)
- [Config generator](scripts/setup_config.py) · [Endpoint preflight](scripts/check_endpoints.py) · [Copyable GitHub Actions workflow](examples/ci/github-actions-audit.yml)
- [Archived sprint plan](docs/archive-hackathon/SPRINT-0914-PLAN.md) · [archived demo script](docs/archive-hackathon/DEMO-SCRIPT.md)
- [Archived submission checklist](docs/archive-hackathon/HACKATHON-SUBMISSION-CHECKLIST.md) · [archived competition notes](docs/archive-hackathon/COMPETITION.md)
- [Archived Devpost description](docs/archive-hackathon/DEVPOST-DESCRIPTION-EN.md) · [archived winner analysis](docs/archive-hackathon/WINNER-ANALYSIS.md)

## Acknowledgements

- **koljiu** — for uploading our demo video to YouTube on our behalf. This hackathon submission would not have been possible without your help.
- The Agents for Humans hackathon organizers — for accommodating participants from network-restricted regions.

## License & attribution

- Code: original work for this project, MIT licensed (see [LICENSE](LICENSE))
- PITAX taxonomy: Arcanum Prompt Injection Taxonomy v1.6.1, by Jason Haddix / Arcanum Information Security; this project is a derived implementation under CC BY 4.0
- References: OWASP LLM Top 10 / MITRE ATLAS / the Arcanum seven-pillar methodology

---
*Based on the Arcanum Prompt Injection Taxonomy by Jason Haddix, Arcanum Information Security (arcanum-sec.com). CC BY 4.0.*
