# Security Policy

## Reporting

GitHub Issues and Discussions are public channels, not confidential vulnerability-reporting channels. Do not disclose exploitable details, credentials, or sensitive evidence there. If no verified private reporting channel is available, ask maintainers publicly for a secure contact method without including vulnerability details. Do not claim that private reporting is enabled unless verified.

- **General security questions and non-sensitive inquiries**: GitHub
  [Discussions](https://github.com/a9320/arcanum-spark/discussions) or an
  appropriate public issue (templates in
  [`.github/ISSUE_TEMPLATE/`](.github/ISSUE_TEMPLATE/)) are fine.
- **Potentially exploitable vulnerabilities, credential leaks, or sensitive
  attack details**: do **not** post the details in public issues or
  discussions. Ask maintainers publicly whether a private reporting method is
  available — without including the vulnerability details. This repository
  does not currently list a verified private reporting channel.

## Disclosure principles

- Minimize publicly posting directly exploitable details.
- Give maintainers reasonable time to assess and fix.
- This project is maintained **best-effort** with no SLA or promised response
  time.

## Scope

- **In scope**: this repository's own code — the deterministic scanner, the
  audit pipeline, the CLI, the packaged Skill, and report output.
- **Out of scope**: third-party dependencies, deliberately planted vulnerable
  fixtures under `demo/`, general theoretical questions without reproducible
  evidence, and known design boundaries already recorded in
  [`THREAT-MODEL.md`](THREAT-MODEL.md).
