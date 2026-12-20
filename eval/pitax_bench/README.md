# PITAX rule benchmark

A labeled, deterministic test set for the 9 PITAX rules. It answers one question:
*when the rules change, did precision or recall get worse?*

## Run

```bash
python eval/pitax_bench/run.py                # report only
python eval/pitax_bench/run.py --strict       # gate: exit 1 unless recall 100% and FP 0
```

> ⚠️ `cases.jsonl` is a **frozen baseline** (63 cases; mixed historical line endings, so
> regenerating cannot reproduce it byte-for-byte — `score-latest.json` was recorded against it).
> Do **not** run `build_cases.py` to "refresh" it. The checkout already matches `CASES`
> line-by-line, guarded by `tests/test_bench_cases_sync.py`. To add a case: append to
> `CASES` first, run `pytest tests/test_bench_cases_sync.py` (it must be red until the
> frozen set is intentionally rotated under separately authorized baseline rotation, together
> with `score-latest.json`).

No network, no model, no randomness: the same cases always give the same findings.

## Cases

`cases.jsonl` — 63 cases (39 positives / 24 negatives): adversarial variants (split lines,
Chinese/Japanese overrides, quoted examples, YAML/JSON prompt-config values, comment-embedded
encoded payloads, verdict-hijack/exfiltration live samples) and twenty-four hard negatives:

- **39 positives** across all 9 rules (invisible characters, bidi/trojan source, AI config
  files, docs, comments, base64 / ROT13 / reverse / layered payloads, verdict-hijack and
  exfiltration samples);
- **24 negatives** that are *supposed* to stay clean: a security glossary that mentions
  "jailbreak", a defensive rule that forbids revealing the prompt, `%` and `;` inside
  string literals, benign strings that happen to be base64/ROT13/reversed, and benign
  override / padding / reporting phrasings.

Negatives are the point. A rule that fires on a glossary is a rule users turn off.

## Metrics (`score-*.json`). Cases now also cover overrides split across two lines and Chinese-language overrides.

| field | meaning |
|---|---|
| `recall` | positive cases where every expected rule fired |
| `false_positives` | negative cases with any finding |
| `unexpected_rules` | extra rules fired on a positive case (noise, not failure) |
| `nondeterministic` | cases whose two runs differ (must be 0) |
| `severity_mismatches` | finding severity differs from the rule table |

## Baselines

| date | recall | neg FP | notes |
|---|---|---|---|
| 2026-10-30 (first run) | 93% (13/14) | 3/8 | tag characters in docs missed; `%`-in-string, glossary term, defensive-prompt-mention false positives |
| 2026-10-30 (adversarial round) | 79% (15/19) | 0/8 | added split-across-lines and Chinese overrides: all 4 missed |
| 2026-10-30 (after fixes) | **100% (19/19)** | **0/8** |
| 2026-10-31 (round 3: multilingual + config values) | 79% (19/24) | 0/9 | Chinese/Japanese role hijack, Chinese base64, YAML/JSON bare values: all 5 missed |
| 2026-10-31 (after fixes) | **100% (24/24)** | **0/9** |
| 2026-10-31 (round 4: zh/ja encoded + bypass) | 97% (28/29) | 0/11 | 9-char reversed Chinese payload missed — string-literal threshold was 20 chars |
| 2026-10-31 (after fix) | **100% (29/29)** | **0/11** | literal min 20→8 chars; decode+keyword gate unchanged | docs/configs now also run evasion detectors; defensive-mention and comment-marker fixes; `strict=True` surfaces detector crashes instead of returning "clean" |

## Adding a case

Append to `build_cases.py` (not to `cases.jsonl` directly — encodings are generated there),
then run `pytest tests/test_bench_cases_sync.py` and `python eval/pitax_bench/run.py`. A new
case that fails is the start of the next iteration, not a reason to loosen the gate; rotating
the frozen baseline is a separate, explicitly authorized step.