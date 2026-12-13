# Changelog

## [0.3.0] - 2026-12-13

### Added

- Comparison modifiers `gt`, `gte`, `lt`, `lte`: translated to an Elastic `range` query.
  In Wazuh and Suricata they cannot be expressed, so the clause is dropped with a warning
  (never silently).

## [0.2.0] - 2026-12-13


### Added

- `explain` command with clause-by-clause output.
- Per-target summary in `lint`.
- Robustness for empty detection, unbalanced parentheses, null values and YAML aliases.
- Release workflow.

## [0.1.0] - 2026-12-13

- Initial release.
