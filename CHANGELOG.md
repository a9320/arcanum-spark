# Changelog

0.2.4 and earlier shipped no changelog file; see release commits/PyPI description.

## 0.2.7 — 2026-12-14

- Security/Privacy (D5): scan reports no longer embed absolute paths of the
  scanned directory — findings file keys are scan-root-relative (single-file
  scans use the file name) across JSON/Markdown/HTML/SARIF, and docs-scan
  reports use a `<scan-root>` placeholder for `meta.office_scan.target` with
  scan-root-relative error keys; a console-only `scan root:` line keeps
  locate-ability.
- Report (D4): Markdown/HTML print a raw/grouped dual-count line and SARIF
  carries run-level `raw_matches`/`grouped_findings` properties plus per-result
  `properties.evidence_locations` (identical to report.json); docs-scan reports
  go through the same grouping/evidence pipeline as the main path; the slim
  HTML note no longer mis-states "0 = no deterministic rule matched".
- Tests (D3): five c04-family benign probes recorded as xfail(strict) known
  limitations plus two same-shape malicious controls (detector behavior
  unchanged); three-layer no-local-paths regression guards added.
- Docs (D1/D2): coverage-gap register updated (wordlist-gap falsification
  records and an R2 candidate archived pending real samples) — no behavior
  change.
- Version bump 0.2.6 → 0.2.7.
- README CI example lower bound raised to `codeark-pitax>=0.2.7`.

## 0.2.6 — 2026-12-06

- Grouped findings now keep every original hit location in `evidence_locations`
  (line, evidence snippet, original severity; plus `occurrence_lines` when present):
  no evidence is dropped during grouping — entry count, order and the
  highest-severity-wins rule are unchanged, and findings with a single location
  render byte-identical output to 0.2.5.
- The console prints a new `raw_matches: N  grouped_findings: M` line right after
  the existing `findings:` summary line (preserved byte-for-byte); both counts are
  also recorded in `report.json` as `meta.raw_matches` / `meta.grouped_findings`.
- Version bump 0.2.5 → 0.2.6.
- README CI example lower bound raised to `codeark-pitax>=0.2.6`.

## 0.2.5 — 2026-12-05

- Localize deterministic docs-scan/report HTML copy via `report_lang.t()` (T39):
  Chinese by default; English output under `ARCA_REPORT_LANG=en` is byte-stable;
  Markdown/JSON outputs unchanged.
- Version bump 0.2.4 → 0.2.5.
- README CI example lower bound raised to `codeark-pitax>=0.2.5`.
---
*Mirrors the release notes embedded in `scripts/build_slim_pitax.py` (`CHANGELOG_MD`); this line is a source note, not a release record. Release tags: `v0.2.5` / `v0.2.6` / `v0.2.7`.*
