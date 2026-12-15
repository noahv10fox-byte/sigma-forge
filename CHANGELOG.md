# Changelog

## [0.10.0] - 2026-12-15

### Added
- Soporte de los modificadores `wide`, `utf16`, `utf16le` y `utf16be`: codifican el valor en UTF-16 (`utf16be` en big-endian, el resto en little-endian) antes de aplicarlo con `base64` o `base64offset`. Se combinan con `contains`, `startswith`, `endswith`, `re` y `eq`. Si se usan sin `base64`/`base64offset`, o junto a `windash`, la cláusula se omite con aviso.

## [0.9.0] - 2026-12-15

### Added
- Soporte del modificador `windash`: genera las cinco variantes de guion (`-`, `/`, `–`, `—`, `―`) en cada guion del valor y expande la cláusula a un OR de variantes. Se combina con `contains`, `startswith`, `endswith`, `re` y `eq`. Útil para detectar flags de Windows escritos con cualquier guion.

## [0.8.0] - 2026-12-15

### Added
- Soporte de los modificadores `base64` y `base64offset`: transforman el valor a Base64 antes de traducirlo, son independientes del destino y se pueden combinar con `contains`, `startswith`, `endswith`, `re` y `eq`. `base64offset` expande cada valor a las tres variantes de desplazamiento.

## [0.7.0] - 2026-12-14

### Added
- Soporte del modificador `neq` (desigualdad): niega la cláusula entera. En Wazuh se traduce a `negate="yes"`, en Elastic a `must_not` y en Suricata a contenido negado. Se puede combinar con `contains`, `startswith`, `endswith`, `re` y `cidr`.

## [0.6.0] - 2026-12-14

### Added
- Soporte del modificador `cidr` en Elastic (`range` sobre la red IP, incluidos rangos y host único). En Wazuh y Suricata no se puede expresar y la cláusula se omite con aviso.

## [0.5.0] - 2026-12-14

### Added
- Soporte del modificador `exists` en Elastic (`exists` query, incluida la negación).

## [0.4.0] - 2026-12-13

### Added

- Detects tautological (`selection or not selection`) and contradictory (`selection and not selection`) detection conditions and reports them as errors before translation.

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
