# Changelog

All notable changes to `depfend` will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [1.0.0] - 2026-12-11

### Added

- Pre-install CLI gate (`depfend add`, `depfend check`, `depfend init`) with human-readable and `--json` output.
- Real-time npm registry forensics detecting brand-new packages, near-zero download counts, sudden maintainer handoffs, mismatched or missing GitHub repositories, and typosquatting/slopsquatting similarity.
- Zero-dependency in-memory `.tgz` (gzip + USTAR/PAX/GNU tar) extractor and static scanner flagging malicious lifecycle scripts, secret-to-network exfiltration combos, webhook endpoints, and obfuscated execution.
- Node.js runtime shield (`node --import depfend/shield app.js`) sandboxing `node_modules/` calls across `fs`, `fs/promises`, `fetch`, `http`, `https`, `dns`, `net`, and `child_process` with `depfend.json` allowlisting and `audit` / `enforce` modes.
- Full TypeScript definitions (`types/index.d.ts`) and `node --test` integration test suite.
