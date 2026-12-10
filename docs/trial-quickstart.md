# Quick Start: run the scanner on your repository

A 10-minute local trial. Nothing is uploaded and no model is called — the scanner is a
deterministic, rule-based pass over repository text.

## Requirements

- Python 3.11+ and [uv](https://docs.astral.sh/uv/) (or plain pip)
- A repository you own or are authorized to scan

## Run it

```bash
# pinned version; no install needed
uvx --from codeark-pitax==0.2.6 codeark-pitax /path/to/your/repo \
  --formats json,html --out ./pitax-out
```

Output:
- `./pitax-out/report.json` — findings with rule ID, severity, file:line, evidence
- `./pitax-out/report.html` — human-readable report

Exit codes: `0` = scan completed, `1` = error; for CI, add `--fail-on-findings` to exit `3` when findings are present.

## What it checks (and what it does not)

Checks: prompt-injection patterns, invisible/zero-width characters, encoded payloads
(base64/URL/hex), suspicious instruction values in config files — in README, agent rules
(`.cursor/rules`, `copilot-instructions`), comments and docs.

Does not check: code vulnerabilities, dependency CVEs, or whether a tool call is
authorized. A rule match is a **suspicious pattern**, not a confirmed attack.

## If you want to report back

Use the template at `docs/trial-report-template.md` (or just paste the essentials):
version, OS, command, findings count, and one or two examples you believe are wrong in
either direction (false positive or missed). A clean run is also useful — say so.
