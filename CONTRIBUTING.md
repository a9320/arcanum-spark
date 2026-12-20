# Contributing to CodeRisk Arcanum

Thanks for your interest. This repository is maintained best-effort by a single
maintainer; here is how to contribute effectively.

## Reporting issues / asking questions

- **Bugs, feature requests, false positives**: open an issue using the templates
  in [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/) (bug report /
  feature request / false positive).
- **Usage questions and discussion**: use
  [GitHub Discussions](https://github.com/a9320/arcanum-spark/discussions) —
  issue templates are only for the three categories above
  (see [`config.yml`](.github/ISSUE_TEMPLATE/config.yml)).

## Pull requests

1. Fork and create a focused branch.
2. Fill in the four sections of the
   [PR template](.github/PULL_REQUEST_TEMPLATE.md) (purpose / scope / tests / risk).
3. Keep the change focused — one concern per PR.
4. Changes to agent-facing policy files or the detection core are subject to the
   ownership rules in [`.github/CODEOWNERS`](.github/CODEOWNERS) (enforced by
   `scripts/policy_ownership_gate.py` in CI). No review timelines are promised.

**Frozen baseline note**: `eval/pitax_bench/cases.jsonl` is a frozen baseline
guarded by `tests/test_bench_cases_sync.py` — do not regenerate or edit it;
rotating the baseline is a separate, explicitly authorized step.

## Development environment

- Python **3.11+** (CI runs 3.11; the verification path has been tested on
  3.12.10 and 3.13.14).
- `pip install -r requirements-verify.txt` — the minimal verification
  dependency set. The full `requirements.txt` is the model-stack deployment
  manifest; verification does not need it.
- All commands below run from the **repository root**. `bash` commands work on
  Linux/macOS/Git Bash; on Windows, `verify.sh` prefers a local `.venv-win`
  when present (`python -m venv .venv-win`) and falls back to system Python.

## Tests

1. **Recommended verification entry point (run this first):**

   ```bash
   bash verify.sh
   ```

   5-step deterministic regression (test count / pytest / demo scan /
   eval check / clean-repo FP control) — zero LLM API calls.

2. **Full deterministic pytest suite directly** (what `verify.sh` step 2 runs):

   ```bash
   python -m pytest -c codeark/pyproject.toml codeark/tests tests -q --ignore=tests/test_engine_integration.py
   ```

   (engine integration needs redis+celery and is explicitly excluded from
   `verify.sh`).

3. **Additional checks used in CI** (see [`.github/workflows/ci.yml`](.github/workflows/ci.yml)):

   ```bash
   python scripts/test_count.py
   bash verify.sh
   python scripts/self_scan_gate.py
   python scripts/policy_ownership_gate.py
   python eval/pitax_bench/run.py --strict
   ```

   These are the CI steps, not a per-contributor checklist — the recommended
   entry point is `bash verify.sh`.
