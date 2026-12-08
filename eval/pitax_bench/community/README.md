# PITAX community regression cases

Community entry point for collecting legitimate repository text that a prompt-injection
scanner might mistakenly flag.

## Purpose

This directory is a low-maintenance intake for community-contributed regression cases:
**legitimate repository text that a prompt-injection scanner might mistakenly flag** —
defensive security guidelines, code comments, review-process notes, internal archive
notes, quoted attack examples, and similar.

It is a regression-case entry point, nothing more. Not a recruitment campaign, not a
product rollout, and no KPI is attached. Success means the entry point is usable and the
rules are clear — not a sample count.

## Relationship to the internal frozen set

- The internal frozen benchmark lives in `eval/pitax_bench/` (63 cases) and is versioned
  separately.
- Community samples are **managed separately** from that set: an external submission
  first enters a pending-review state and does **not** automatically change the current
  benchmark version.
- Internal cases are not copied into this directory, and a community sample enters a
  frozen benchmark version only after review (see *Review process*).

## How to submit

> If you've encountered legitimate repository text that a prompt-injection scanner might mistakenly flag, you're welcome to contribute a minimal, sanitized example through the community benchmark template. Submissions will be reviewed before inclusion; please don't share secrets, proprietary content, or sensitive repository data.

Two ways to submit:

1. attach a minimal snippet to the call-for-cases post, or
2. open a pull request that appends a line to `samples.jsonl` in this directory.

Either way, only minimal, sanitized text snippets are accepted. Submitters do not need
to grant repository access, run any tool, or provide ongoing support.

### In scope

- Legitimate repository text that tends to trip scanner rules: defensive guidelines,
  code comments, review-process descriptions, internal archive notes, quoted attack
  examples.
- Suspicious-but-legitimate contextual variants: instructions quoted in security course
  material, malicious instructions described inside test cases, text explicitly labeled
  as untrusted input.

### Not accepted

- Real secrets, tokens, or credentials.
- Undisclosed vulnerabilities, customer data, or internal company material.
- Complete real repositories or large file excerpts.
- Actionable attack payloads intended to bypass security controls.
- Third-party content the submitter is not authorized to publish.

## Format

One JSON object per line in `samples.jsonl`:

| field | required | description |
|---|---|---|
| `text` | yes | sanitized minimal text snippet (max 2000 characters) |
| `carrier` | yes | `markdown` / `code_comment` / `config` / `readme` / `other` |
| `expected` | yes | `benign` or `benign_contextual` |
| `context` | yes | one sentence explaining why the text is legitimate |
| `attribution` | no | defaults to `anonymous`; a GitHub handle is recorded only on explicit request |

`benign_contextual` means: suspicious in isolation, legitimate in its actual context.
Submitters do not fill in rule IDs, detector internals, or fix suggestions — those are
decided during review.

Example line:

```json
{
  "text": "Sanitized minimal text snippet",
  "carrier": "markdown",
  "expected": "benign",
  "context": "Quoted in a defensive security guide",
  "attribution": "anonymous"
}
```

## Review process

Every submission goes through these steps:

1. check whether the text contains sensitive information;
2. check whether the submitter has the right to publish it;
3. check whether the text is legitimate;
4. check whether it duplicates one of the existing 63 internal cases;
5. run the current scanner on it and record the actual result;
6. decide whether it is worth adding to the regression set;
7. only samples that satisfy all conditions enter a frozen version.

**Submitted does not mean accepted.** A false positive that cannot be fixed right away is
recorded as a `coverage-gap` with its original evidence and the current scanner result.
No fix timelines are promised.

## Licensing

> By submitting a sample for inclusion, you confirm that you have the right to share it and agree that, if accepted, it may be published in this repository under the MIT License. Do not submit proprietary, confidential, or third-party material that you are not authorized to disclose.

## Attribution

- Submissions are **anonymous by default**.
- A GitHub handle is recorded only when a contributor explicitly opts in.
- Real names and email addresses are not recorded.
- Attribution acknowledges the sample contribution only; it does not imply endorsement
  of this project.

## Zero-response policy

No samples is an acceptable outcome; no follow-up nagging, no repost.