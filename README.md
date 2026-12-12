# sigma-forge

Traduce reglas [Sigma](https://github.com/SigmaHQ/sigma) a consultas de **Wazuh**, **Suricata** y
**Elastic**, valida la regla de entrada y avisa de lo que no se puede traducir de forma exacta.

- Valida la regla antes de tocar nada: campos obligatorios, `condition`, selecciones y operadores.
- Traduce a texto (XML de Wazuh, firma de Suricata, JSON DSL de Elastic) o a un objeto JSON estable.
- Nunca traduce en silencio algo que no entiende: cada aproximación sale en `avisos`, y `--strict`
  convierte cualquier aviso en un fallo con código 1.
- Solo necesita `PyYAML` y la librería estándar. Sin red, sin motor de correlación.

## Instalación

```bash
git clone https://github.com/noahv10fox-byte/sigma-forge.git
cd sigma-forge
python -m pip install -e .
sigma-forge --version
```

Para desarrollo (tests, lint y tipos):

```bash
python -m pip install -e ".[dev]"
ruff check . && ruff format --check . && mypy src && pytest --cov
```

## Uso

```bash
sigma-forge validate  regla.yml
sigma-forge convert   regla.yml --target wazuh|suricata|elastic
sigma-forge convert   regla.yml --target elastic --format json
sigma-forge convert   regla.yml --target wazuh --strict
```

Salida de `convert` en texto: cabecera `regla`, `objetivo`, `consulta` y la lista de `avisos`.
Salida con `--format json`: un objeto con las claves `regla` (`titulo`, `id`), `objetivo`,
`consulta` y `avisos`. Las cuatro claves están siempre, también cuando no hay avisos.

### Códigos de salida

| Código | Cuándo |
| --- | --- |
| `0` | Todo correcto (puede haber avisos si no usas `--strict`). |
| `1` | `--strict` y la conversión no es exacta. También error interno inesperado. |
| `2` | La regla no es válida, el fichero no existe o los argumentos son incorrectos. |

### Ejemplo de entrada

`tests/rules/win_failed_logon.yml`:

```yaml
title: Failed Logon With Network Logon Type
id: 8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01
logsource:
  product: windows
  service: security
detection:
  selection:
    EventID: 4625
    LogonType: 3
  condition: selection
level: high
```

### Salida para Wazuh

```console
$ sigma-forge convert tests/rules/win_failed_logon.yml --target wazuh
regla: Failed Logon With Network Logon Type (8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01)
objetivo: wazuh
consulta:
<group name="sigma,">
  <rule id="108977" level="10">
    <field name="win.eventdata.EventID" type="pcre2">^4625$</field>
    <field name="win.eventdata.LogonType" type="pcre2">^3$</field>
    <description>Sigma: Failed Logon With Network Logon Type</description>
  </rule>
</group>

avisos: ninguno
```

Con `--strict` este caso sale con código 0: la conjunción de igualdades se traduce exacta.

### Salida para Suricata

```console
$ sigma-forge convert tests/rules/win_failed_logon.yml --target suricata
regla: Failed Logon With Network Logon Type (8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01)
objetivo: suricata
consulta:
alert tcp any any -> any any (msg:"Sigma: Failed Logon With Network Logon Type" content:"4625"; content:"3"; sid:1528977; rev:1;)

avisos:
  - Suricata inspecciona tráfico de red, no eventos de log: la firma es aproximada
  - el campo `EventID` no tiene equivalente en Suricata: se busca el valor en el payload, sin comprobar el nombre del campo
  - `EventID` se compara como bytes en el flujo; la igualdad de Sigma no se conserva al cien por cien
  - el campo `LogonType` no tiene equivalente en Suricata: se busca el valor en el payload, sin comprobar el nombre del campo
  - `LogonType` se compara como bytes en el flujo; la igualdad de Sigma no se conserva al cien por cien
```

Suricata inspecciona paquetes, no eventos de log, así que **toda** conversión a Suricata lleva el
primer aviso y `--strict` siempre falla con ella.

### Salida para Elastic

```console
$ sigma-forge convert tests/rules/win_failed_logon.yml --target elastic --format json
{
  "regla": {
    "titulo": "Failed Logon With Network Logon Type",
    "id": "8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01"
  },
  "objetivo": "elastic",
  "consulta": "{\n  \"query\": {\n    \"bool\": {\n      \"filter\": [\n        {\n          \"term\": {\n            \"EventID\": 4625\n          }\n        },\n        {\n          \"term\": {\n            \"LogonType\": 3\n          }\n        }\n      ]\n    }\n  }\n}",
  "avisos": []
}
```

La `consulta` es siempre una cadena; con `--format text` se imprime con sangría y legible.

### Ejemplo de aviso y de regla desactivada

Cuando el objetivo no puede expresar la regla, la salida no se inventa una equivalencia: se marca
como desactivada y se explica el motivo.

```console
$ sigma-forge convert tests/rules/win_scheduled_task_one_of.yml --target wazuh
...
consulta:
<group name="sigma,">
  <!-- sigma-forge: sin condiciones traducibles; regla desactivada
  <rule id="118094" level="8">
    <description>Sigma: Suspicious Scheduled Task Creation</description>
  </rule>
  -->
</group>

avisos:
  - cláusula no traducible a Wazuh: OR entre campos distintos: una regla Wazuh solo combina sus campos con AND
  - la regla queda desactivada (comentada) porque no tiene condiciones traducibles; escríbela a mano
```

En Suricata el mismo caso sale como una firma comentada (`# alert ...`).

## Qué se traduce exacto y qué solo aproximado

`1 of` y `all of` aceptan un nombre exacto, un patrón con `*`/`?` o `them`. Las listas de valores
son OR y `|all` las convierte en AND.

| Elemento Sigma | Wazuh | Suricata | Elastic |
| --- | --- | --- | --- |
| `campo: valor` (AND) | exacto (`<field>` pcre2 anclado) | aproximado (bytes en el flujo) | exacto si el campo es `keyword` (`term`) |
| lista de valores (OR, mismo campo) | exacto (alternancia pcre2) | aproximado (una firma por valor) | exacto (`bool.should` + `minimum_should_match`) |
| OR entre campos distintos | **no traducible** (aviso) | **no traducible** (aviso) | exacto |
| `contains` | exacto (regex sin anclar) | aproximado (payload o buffer del campo) | aproximado (`wildcard`, analizador en `text`) |
| `startswith` | exacto (`^`) | aproximado (`offset:0`) | aproximado (`wildcard`) |
| `endswith` | exacto (`$`) | aproximado (no se puede anclar al final) | aproximado (`wildcard`) |
| `re` | exacto (pcre2) | aproximado (pcre sobre el flujo) | aproximado (`regexp`, coste alto) |
| `all` | exacto | aproximado | exacto |
| `not` de un campo | exacto en Wazuh ≥ 4.3 (`negate="yes"`) | aproximado (`content:!`) | exacto (`bool.must_not`) |
| `1 of ...` | **no traducible** (aviso) | **no traducible** (aviso) | exacto |
| `all of ...` | exacto | aproximado | exacto |
| `1 of them` / `all of them` | igual que arriba | igual que arriba | exacto |

Los identificadores son deterministas: el `id` de la regla Wazuh (rango 100000–119999) y el `sid`
de Suricata (≥ 1000000) salen de un hash de `id` y `title`, así que la misma regla siempre produce
el mismo identificador.

### Modificadores, campos y condiciones

| Elemento | Exacto en | Solo aproximado en | Se rechaza u omite |
| --- | --- | --- | --- |
| `campo: valor` | Wazuh, Elastic (`term`) | Suricata | — |
| lista de valores (OR, mismo campo) | Wazuh, Elastic | Suricata | — |
| `contains` | Wazuh | Suricata, Elastic | — |
| `startswith` | Wazuh | Suricata, Elastic | — |
| `endswith` | Wazuh | Suricata, Elastic | — |
| `re` | Wazuh | Suricata, Elastic | — |
| `all` | Wazuh, Elastic | Suricata | — |
| `contains\|all`, `endswith\|all`, cualquier operador con `all` | Wazuh, Elastic | Suricata | — |
| dos operadores en un campo (`contains\|startswith`) | — | — | todos (aviso) |
| `not` de un campo | Wazuh ≥ 4.3, Elastic | Suricata | — |
| `not` de un grupo con paréntesis | Elastic | — | Wazuh, Suricata (aviso) |
| `1 of ...`, `1 of them` | Elastic | — | Wazuh, Suricata (aviso) |
| `all of ...`, `all of them` | Wazuh, Elastic | Suricata | — |
| `keywords` | — | — | todos (aviso) |
| `base64`, `base64offset` | — | — | todos (aviso) |
| `exists`, `cidr`, `gt`/`gte`/`lt`/`lte`, `fieldref`, `expand`, `wide`, `windash`, `utf16*` | — | — | todos (aviso) |
| selección sin campo (`selection: mimikatz`) | — | — | todos (aviso) |

La última columna mezcla dos cosas distintas:

- **Se rechaza** (código 2): lo que no es Sigma válido, como un operador desconocido (`EventID|fuzzy`),
  una `condition` que no se puede leer o un valor de tipo no válido.
- **Se omite** (aviso, y `--strict` falla con código 1): Sigma lo permite, pero este traductor no lo
  expresa. La consulta sale sin esa cláusula y el aviso dice cuál es.

## Límites, sin adornos

- **Wazuh**: una regla Wazuh combina sus `<field>` con AND. Un OR entre campos distintos no cabe en
  una regla; se avisa y la regla sale comentada. Si un campo aparece en varias condiciones, se emite
  un aviso porque puede que tengas que fusionarlas a mano.
- **Wazuh y los nombres de campo**: con `product: windows` se antepone `win.eventdata.`; en el resto
  de logsource el campo se copia tal cual. El árbol real depende de tu decodificador, y este
  traductor no lo conoce: revísalo siempre.
- **Wazuh y la negación**: `negate="yes"` necesita Wazuh 4.3 o superior. La negación de un grupo no
  se expresa y se avisa.
- **Suricata**: es una firma de red, no una regla de log. La igualdad no se conserva (se compara
  bytes), `endswith` no se puede anclar y `1 of` / OR no caben en una firma. Los campos sin buffer
  conocido se buscan en el payload. Por eso `--strict` con `--target suricata` siempre falla.
- **Elastic**: `term` es exacto solo en campos `keyword`; en campos `text` el analizador cambia el
  resultado. `wildcard` y `regexp` no son PCRE completo y son más caros. El traductor no conoce tu
  mapeo, así que no puede comprobar el tipo del campo.
- **Modificadores no soportados**: `exists`, `cidr`, `base64`, `base64offset`, `windash`,
  `fieldref`, `wide`, `utf16*`, `expand`, `gt`, `gte`, `lt`, `lte`. Pasan la validación (son Sigma
  válido) pero la cláusula se omite con un aviso; `--strict` lo convierte en fallo.
- **Condiciones**: se aceptan `and`, `or`, `not`, paréntesis, `1 of`, `all of`, `them` y patrones con
  comodines. Cualquier otra forma (`| count() > 10`, `near`, `0 of`) se rechaza en la validación.
- **Selecciones sin campo** (búsqueda por palabra clave, por ejemplo `selection: mimikatz`): se
  validan con un aviso y no se traducen.
- **Entrada**: se rechazan las reglas de más de 1 MiB (1 048 576 bytes) y los ficheros vacíos o que
  no sean un mapa YAML. Cada caso da su mensaje y código 2.
- **No es un linter completo de Sigma**: no comprueba atributos opcionales, ni el catálogo de campos,
  ni la taxonomía de `logsource` más allá de que exista.
- El corpus de `tests/rules/` son reglas de ejemplo escritas para este proyecto, no reglas del
  repositorio oficial de SigmaHQ. Las salidas del corpus son golden: los tests comparan byte a byte.

## Cómo añadir un objetivo nuevo

Pasos reales, con los ficheros que hay que tocar:

1. Crea `src/sigma_forge/targets/<objetivo>.py` con esta firma, que es la que espera el registro:

   ```python
   def render(root: Node | None, rule: dict[str, Any], warn: list[str]) -> str: ...
   ```

   `root` es el árbol de la regla (`Clause`, `AllOf`, `AnyOf`, `Not`) que construye
   `sigma_forge.tree.build_tree`. Añade un texto a `warn` por cada parte que no puedas expresar y
   devuelve el texto de la consulta. `sigma_forge.tree.conjuncts(root)` te da las partes unidas
   con AND, que es lo que necesitas si el destino no sabe hacer OR.
2. Regístralo en `src/sigma_forge/targets/__init__.py`: importa el módulo y añádelo a `TARGETS` y a
   `RENDERERS`. El CLI toma de `TARGETS` las opciones de `--target`.
3. Añade al corpus dos reglas en `tests/rules/`: una que se traduzca exacta y otra con una parte no
   traducible, para fijar los avisos.
4. Genera los golden con `sigma-forge convert tests/rules/<regla>.yml --target <objetivo>` y guarda
   la salida exacta en `tests/rules/<regla>.<objetivo>.txt` (y la de `--format json` en `.json`).
   Revisa el contenido a mano antes de guardarlo: el test compara byte a byte.
5. Añade la fila del nuevo objetivo a las tablas de este README y a la lista de límites.
6. Pasa `ruff check .`, `ruff format --check .`, `mypy src` (estricto) y
   `pytest --cov --cov-fail-under=85`.

## Tests y CI

```bash
pytest --cov --cov-fail-under=85
```

- `tests/rules/` tiene 15 reglas válidas con su salida esperada al lado
  (`*.wazuh.txt`, `*.suricata.txt`, `*.elastic.txt`, `*.wazuh.json`, ...) y 7 casos negativos.
- Los tests comparan la salida exacta y los códigos de salida, no solo que el programa no pete.
- Propiedades con `hypothesis`: condiciones aleatorias, reglas aleatorias y ficheros aleatorios no
  lanzan excepciones sin capturar. El CLI solo devuelve códigos controlados y nunca una traza.
- Robustez cubierta: fichero que no existe, fichero vacío, YAML que no es un mapa, regla de más de
  1 MiB y fichero sin permisos, cada uno con su mensaje y su exit code.
- `mypy src` corre en modo `strict`; no hay `# type: ignore` ni códigos desactivados en `src/`.
- GitHub Actions: Python 3.10, 3.11 y 3.12 en `ubuntu-22.04` y `ubuntu-24.04`, con `ruff check .`,
  `ruff format --check .`, `mypy src` y `pytest --cov`.

## Licencia

MIT. Ver [LICENSE](LICENSE).
