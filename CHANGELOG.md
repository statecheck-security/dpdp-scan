# Changelog

All notable changes to dpdp-scan. Dates are UTC. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [0.2.0] - 2026-11-30

Model parsers. The schema classifier now reads Python, TypeScript and Sanity models, not
only SQL, Prisma and OpenAPI, so a TypeScript-first codebase gets a real data map. Also a
pre-commit hook, an opt-in `test-data` preset, Hinglish field names, and Semgrep Registry
metadata on the rule pack. Free-text NER moved to v0.3.

### Added

- Model parsers feeding the schema classifier, each with its own detector id:
  - `schema_python`: read with `ast`. Covers Django and other `*Field(...)` assignments,
    SQLAlchemy `Column` / `mapped_column` / `Mapped[...]` and Core `Table(...)`,
    Pydantic and SQLModel models, dataclasses, attrs, TypedDict and NamedTuple.
  - `schema_ts`: read with a small tokenizer, not a TypeScript compiler. Covers TypeORM
    and other decorated classes (`@Column`, `@Prop`, `@ApiProperty`, `@Is*`), Mongoose
    `new Schema({...})` and Zod `z.object({...})` with nested objects. Interfaces and
    `type X = {...}` are read only in files named like models, DTOs, entities, schemas
    or types, where they declare data rather than component props.
  - `schema_sanity`: `defineType` / `defineField` fields, nested objects included.
- A pre-commit hook (`.pre-commit-hooks.yaml`, id `dpdp-scan`) that scans the files being
  committed and blocks the commit on a finding at MEDIUM or above.
- `--files PATH...` scans only the named files; `--staged` scans only the files staged
  for commit. The usual skips, `ignore.paths` and the baseline still apply.
  `--write-baseline` is refused in both modes, since a partial baseline would drop every
  finding outside it.
- `presets:` in `.dpdp-scan.yml`, with one opt-in preset, `test-data`. It skips test and
  fixture directories (`fixtures`, `tests`, `__tests__`, `testdata`, `spec` and similar, at
  any depth, matched as whole path components) and test files (`test_*.py`, `*_test.py`,
  `conftest.py`, `*_test.go`, `*.test.*`, `*.spec.*`). An unknown preset name is a config
  error. The README documents it, and documents `allow.domains` for an organisation's own
  mailboxes.
- Hinglish field names in the lexicon: `naam` (in a person table or model), `pura_naam`,
  `pita_ka_naam` and the other parent and spouse names, `pata`, `janm_tithi` /
  `janam_tithi`, `janam_din`, `umar`, `ling`, `dharm`, `jaati`, `vetan`, and person
  containers such as `grahak` and `sadasya`. A bare `tithi` (a calendar date) is not
  classified.
- The benchmark scores the schema classifier per parser (`schema_python`, `schema_ts`,
  `schema_sanity`) and for Hinglish names, on generated model files. Two false positives
  found on a real codebase stay in it and are reported: a wallet `address` and a
  Sign-In with Ethereum `signature`.

### Changed

- The rule pack carries Semgrep Registry metadata: `category`, `subcategory`, `cwe`,
  `owasp`, `vulnerability_class`, `likelihood`, `impact`, `technology` and `references`,
  with confidence in capitals. Every rule now passes the registry's metadata schema and
  rule lints. The inventory category moved from `category` to `dpdp_category`, and
  findings are filed exactly as before. Rule messages are folded onto one line (`>-`).
- `src/dpdp_scan/rules/README.md` documents each rule, its metadata and its fixtures.

## [0.1.1] - 2026-11-06

### Fixed

- The email detector no longer matches version references such as
  `owner/repo@v0.1.0` or `react@18.3.1` (a top-level label must be letters), nor the
  userinfo of a URL such as `ssh://git@host`. Service accounts (`git@`, `deploy@`, `ci@`)
  are capped at LOW like other role mailboxes. Found by the DVDPA demo's own workflow file.

## [0.1.0] - 2026-11-06

First usable release.

### Added

- Value detectors with validation for Aadhaar (Verhoeff), PAN (holder type), GSTIN
  (mod-36 check character, state code, embedded PAN), IFSC, UPI (known PSP handles),
  Indian mobile numbers, voter EPIC, passport, driving licence and email, with a
  context window that raises or lowers confidence from nearby field names.
- A built-in allowlist of UIDAI test UIDs, documented PANs and trivial digit runs.
- Schema classifier for SQL DDL and migrations, Prisma and OpenAPI/JSON Schema, with a
  field-name lexicon that knows Indian abbreviations and misspellings; declared fields
  carry a `table.column` locator.
- Semgrep rule pack (Python, JS/TS): personal data in log calls, personal data sent to
  analytics SDKs, date of birth read with no age gate (S.9 signal). Runs through a
  hardened runner and degrades to a note when Semgrep is absent.
- Outputs: SARIF 2.1.0 for GitHub code scanning, a JSON inventory with a data map, a
  Markdown summary and a text report. Every finding masks its value.
- `.dpdp-scan.yml` with ignore paths, detector toggles, domain and hashed-value
  allowlists; a baseline file; `--fail-on` and documented exit codes.
- A composite GitHub Action that uploads SARIF, a Docker image with Semgrep, and a
  synthetic benchmark (`python -m dpdp_scan.bench`) whose numbers the README carries.

### Not in this release

Cross-service data-flow mapping, free-text NER, database or live-system scanning,
ORM and TypeScript model parsing, and any compliance score or verdict.

[0.2.0]: https://github.com/statecheck-security/dpdp-scan/releases/tag/v0.2.0
[0.1.1]: https://github.com/statecheck-security/dpdp-scan/releases/tag/v0.1.1
[0.1.0]: https://github.com/statecheck-security/dpdp-scan/releases/tag/v0.1.0
