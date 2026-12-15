# sigma-forge

Traduce reglas [Sigma](https://github.com/SigmaHQ/sigma) a consultas de **Wazuh**, **Suricata** y
**Elastic**, valida la regla de entrada y avisa de lo que no se puede traducir de forma exacta.

- Valida la regla antes de tocar nada: campos obligatorios, `condition`, selecciones y operadores.
- Detecta condiciones que son siempre verdaderas (tautología) o siempre falsas (contradicción) antes de traducir.
- Traduce a texto (XML de Wazuh, firma de Suricata, JSON DSL de Elastic) o a un objeto JSON estable.
- Nunca traduce en silencio algo que no entiende: cada aproximación sale en `avisos`, y `--strict`
  convierte cualquier aviso en un fallo con código 1.
- Avisa si la regla usa un campo que no existe en el destino (`src/sigma_forge/fieldmap.yml`).
- `--target all` traduce a los tres destinos en una pasada y `lint <dir>` resume un directorio entero.
- Solo necesita `PyYAML` y la librería estándar. Sin red, sin motor de correlación.

Versión actual: `0.10.0`.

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
sigma-forge convert   regla.yml --target all
sigma-forge lint      reglas/ --strict
sigma-forge explain   regla.yml --target wazuh|suricata|elastic
```

Salida de `convert` en texto: cabecera `regla`, `objetivo`, `consulta` y la lista de `avisos`.
Salida con `--format json`: un objeto con las claves `regla` (`titulo`, `id`), `objetivo`,
`consulta` y `avisos`. Las cuatro claves están siempre, también cuando no hay avisos.

### Códigos de salida

| Código | Cuándo |
| --- | --- |
| `0` | Todo correcto (puede haber avisos si no usas `--strict`). |
| `1` | `--strict` y la conversión no es exacta. También error interno inesperado. En `lint --strict`, todas las reglas son válidas pero alguna tiene avisos. |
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

### Los tres destinos en una pasada: `--target all`

`--target all` traduce la regla a Wazuh, Suricata y Elastic con una sola lectura del fichero. En
texto sale una sección por destino, en el orden `wazuh`, `suricata`, `elastic`:

```console
$ sigma-forge convert tests/rules/win_failed_logon.yml --target all
regla: Failed Logon With Network Logon Type (8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01)
objetivos: wazuh, suricata, elastic

=== wazuh ===
consulta:
<group name="sigma,">
  <rule id="108977" level="10">
    <field name="win.eventdata.EventID" type="pcre2">^4625$</field>
    <field name="win.eventdata.LogonType" type="pcre2">^3$</field>
    <description>Sigma: Failed Logon With Network Logon Type</description>
  </rule>
</group>

avisos: ninguno

=== suricata ===
consulta:
alert tcp any any -> any any (msg:"Sigma: Failed Logon With Network Logon Type" content:"4625"; content:"3"; sid:1528977; rev:1;)

avisos:
  - Suricata inspecciona tráfico de red, no eventos de log: la firma es aproximada
  - el campo `EventID` no tiene equivalente en Suricata: se busca el valor en el payload, sin comprobar el nombre del campo
  - `EventID` se compara como bytes en el flujo; la igualdad de Sigma no se conserva al cien por cien
  - el campo `LogonType` no tiene equivalente en Suricata: se busca el valor en el payload, sin comprobar el nombre del campo
  - `LogonType` se compara como bytes en el flujo; la igualdad de Sigma no se conserva al cien por cien

=== elastic ===
consulta:
{ ... }

avisos: ninguno
```

(La consulta de Elastic va completa en la salida real; aquí está recortada.)

Con `--format json` la salida es un objeto con la clave `regla` y una clave por destino:

```console
$ sigma-forge convert tests/rules/win_failed_logon.yml --target all --format json
{
  "regla": {
    "titulo": "Failed Logon With Network Logon Type",
    "id": "8f2b1c1e-4b7a-4f0d-9a3f-0d2e6f5b1a01"
  },
  "wazuh": {
    "objetivo": "wazuh",
    "consulta": "<group name=\"sigma,\">\n  <rule id=\"108977\" level=\"10\"> ... </group>",
    "avisos": []
  },
  "suricata": {
    "objetivo": "suricata",
    "consulta": "alert tcp any any -> any any (msg:\"Sigma: Failed Logon...",
    "avisos": [ ... ]
  },
  "elastic": {
    "objetivo": "elastic",
    "consulta": "{\n  \"query\": { ... }",
    "avisos": []
  }
}
```

Cada destino lleva `objetivo`, `consulta` y `avisos`, igual que en la salida de un solo destino. Con
`--strict`, `convert --target all` termina con código 1 si **algún** destino tiene avisos, y cada
aviso sale etiquetado con su destino (`[suricata] - ...`).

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

## Resumen de un directorio: `lint`

`lint` recorre un directorio (también sus subdirectorios), busca los ficheros `.yml` y `.yaml`, y saca
un bloque por regla y un total al final:

```console
$ sigma-forge lint reglas/
Regla: reglas/neg_no_title.yml
  válida: no
  problemas:
    - error: falta el campo obligatorio `title`
  destinos que fallan: todos (regla no válida)

Regla: reglas/win_failed_logon.yml
  válida: sí
  avisos:
    - suricata: Suricata inspecciona tráfico de red, no eventos de log: la firma es aproximada
    - suricata: el campo `EventID` no tiene equivalente en Suricata: ...
  destinos que fallan: suricata

Total: 2 reglas, 1 válida, 1 no válida, 1 con avisos
```

Un destino "falla" cuando su traducción deja algún aviso, es decir, cuando
`convert ... --target <destino> --strict` fallaría. Como toda firma de Suricata es aproximada, Suricata
aparece en casi todas las reglas.

Códigos de salida de `lint`: `0` si todas las reglas son válidas, `2` si alguna no lo es (o si el
directorio no existe, es un fichero o no tiene reglas) y `1` con `--strict` cuando todas son válidas
pero alguna tiene avisos.

## Explicar una traducción: `explain`

`explain` muestra cláusula por cláusula de dónde sale cada trozo de la consulta: campo Sigma,
operador, valor y si la traducción es exacta o aproximada. Acepta `--format json` con la misma
estructura por cláusula.

```console
$ sigma-forge explain tests/rules/linux_ssh_failed_password.yml --target elastic
regla: SSH Failed Password From Remote Host (9e4b6d03-5c27-4f91-8a2d-3b7c0e5f9a06)
objetivo: elastic
cláusulas:
  1. campo: message, operador: contains, valor: Failed password, aproximada
  2. campo: srcip, operador: eq, valor: 127.0.0.1, exacta
```

## Tabla de campos por destino


`src/sigma_forge/fieldmap.yml` dice qué campos existen en cada destino. Si la regla usa un campo que
no está en la sección del destino, `convert` da un aviso con el nombre del campo y el destino, y
`--strict` termina con código 1:

```console
$ sigma-forge convert regla.yml --target wazuh
...
avisos:
  - el campo `process.executable` no existe en la tabla de campos de `wazuh` (fieldmap.yml); revísalo antes de usar la consulta
```

La tabla admite los dos nombres: el Sigma (`Image`) y el del destino (`process.executable`).

| Campo de la regla | Wazuh | Suricata | Elastic |
| --- | --- | --- | --- |
| `EventID` | `win.eventdata.EventID` | — | `event.code` |
| `LogonType` | `win.eventdata.LogonType` | — | `winlog.event_data.LogonType` |
| `Image` | `win.eventdata.Image` | — | `process.executable` |
| `CommandLine` | `win.eventdata.CommandLine` | — | `process.command_line` |
| `ParentImage` | `win.eventdata.ParentImage` | — | `process.parent.executable` |
| `ScriptBlockText` | `win.eventdata.ScriptBlockText` | — | `powershell.file.script_block_text` |
| `ServiceName` | `win.eventdata.ServiceName` | — | `winlog.event_data.ServiceName` |
| `TaskName` | `win.eventdata.TaskName` | — | `winlog.event_data.TaskName` |
| `TicketEncryptionType` | `win.eventdata.TicketEncryptionType` | — | `winlog.event_data.TicketEncryptionType` |
| `TargetUserName` | `win.eventdata.TargetUserName` | — | `winlog.event_data.TargetUserName` |
| `TargetImage` | `win.eventdata.TargetImage` | — | `process.executable` |
| `message` | `message` | — | `message` |
| `srcip` | `srcip` | — | `source.ip` |
| `query` | `query` | `dns.query` | `dns.question.name` |
| `c-uri` | `c-uri` | `http.uri` | `url.original` |
| `c-useragent` | `c-useragent` | `http.user_agent` | `user_agent.original` |
| `hostname` | — | `http.host` | `url.domain` |
| `http.host` | — | `http.host` | `http.host` |
| `url` | — | `http.uri` | `url.full` |
| `method` | — | `http.method` | `http.request.method` |

Un guion significa que el campo no existe en ese destino. La tabla **solo comprueba** nombres: no
renombra los campos de la consulta. Wazuh y Elastic reciben el campo que escribe la regla (Wazuh le
antepone `win.eventdata.` si el logsource es de Windows) y Suricata usa sus buffers.

- Suricata no usa esta tabla: su traductor ya da un aviso por cada campo sin buffer conocido, que es
  más preciso.
- La lista es corta a propósito. Si tu entorno tiene otros campos, añádelos a `campos` en
  `fieldmap.yml` con esta forma:

  ```yaml
  campos:
    MiCampo:
      wazuh: mi.decoder.campo
      elastic: mi.campo
      suricata: ~
  ```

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
| `gt`, `gte`, `lt`, `lte` | Elastic | — | Wazuh, Suricata (aviso) |
| `neq` | Wazuh, Elastic | Suricata | — |
| `base64`, `base64offset` | Wazuh, Suricata, Elastic (transforman el valor) | — | — |
| `windash` | Wazuh, Suricata, Elastic (transforman el valor) | — | — |
| `wide`, `utf16`, `utf16le`, `utf16be` | Wazuh, Suricata, Elastic (UTF-16 + Base64, transforman el valor) | — | — |
| `exists` | Elastic (`exists`) | — | Wazuh, Suricata (aviso) |
| `cidr` | Elastic (`range` sobre la red) | — | Wazuh, Suricata (aviso) |
| `neq` | Wazuh, Elastic | Suricata | — |
| `all` | Wazuh, Elastic | Suricata | — |
| `contains\|all`, `endswith\|all`, cualquier operador con `all` | Wazuh, Elastic | Suricata | — |
| dos operadores en un campo (`contains\|startswith`) | — | — | todos (aviso) |
| `not` de un campo | Wazuh ≥ 4.3, Elastic | Suricata | — |
| `not` de un grupo con paréntesis | Elastic | — | Wazuh, Suricata (aviso) |
| `1 of ...`, `1 of them` | Elastic | — | Wazuh, Suricata (aviso) |
| `all of ...`, `all of them` | Wazuh, Elastic | Suricata | — |
| `keywords` | — | — | todos (aviso) |
| `fieldref`, `expand` | — | — | todos (aviso) |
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
- **Modificadores de codificación soportados**: `base64` y `base64offset` transforman el valor a
  Base64 antes de traducirlo; son independientes del destino y se pueden combinar con `contains`,
  `startswith`, `endswith`, `re` y `eq`. `base64offset` expande cada valor a las tres variantes
  de desplazamiento.
- **Modificadores `wide` / `utf16`**: `wide`, `utf16` y `utf16le` codifican el valor en UTF-16
  little-endian; `utf16be` usa big-endian. Deben combinarse con `base64` o `base64offset`, y
  aceptan los mismos operadores de texto. Si se usan solos o junto a `windash`, la cláusula se
  omite con un aviso porque la codificación UTF-16 solo se busca codificada en Base64.
- **Modificador `windash`**: genera las cinco variantes de guion (`-`, `/`, `–`, `—`, `―`) en
  cada guion del valor y expande la cláusula a un OR de variantes; se combina con `contains`,
  `startswith`, `endswith`, `re` y `eq`. Útil para detectar flags de Windows escritos con
  cualquier guion.
- **Modificadores no soportados**: `fieldref`, `expand`. Pasan la
  validación (son Sigma válido) pero la cláusula se omite con un aviso; `--strict` lo convierte
  en fallo.
- **Comparaciones** (`gt`, `gte`, `lt`, `lte`): se traducen a `range` en Elastic; en Wazuh y
  Suricata no se pueden expresar y la cláusula se omite con aviso.
- **Condiciones**: se aceptan `and`, `or`, `not`, paréntesis, `1 of`, `all of`, `them` y patrones con
  comodines. Cualquier otra forma (`| count() > 10`, `near`, `0 of`) se rechaza en la validación.
- **CIDR** (`campo|cidr`): se traduce a un `range` sobre la red en Elastic (asume campo `ip`);
  en Wazuh y Suricata no se puede expresar y la cláusula se omite con aviso.
- **Selecciones sin campo** (búsqueda por palabra clave, por ejemplo `selection: mimikatz`): se
  validan con un aviso y no se traducen.
- **Entrada**: se rechazan las reglas de más de 1 MiB (1 048 576 bytes) y los ficheros vacíos o que
  no sean un mapa YAML. Cada caso da su mensaje y código 2.
- **Tabla de campos**: comprueba los campos, no los renombra, y solo avisa de los que no conoce. Un
  campo en la tabla puede no existir en tu índice o en tu decodificador; revísalo igualmente.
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
5. Añade la fila del nuevo objetivo a las tablas de este README, a la lista de límites y una sección
   en `src/sigma_forge/fieldmap.yml` con los campos que el objetivo conoce.
6. Pasa `ruff check .`, `ruff format --check .`, `mypy src` (estricto) y
   `pytest --cov --cov-fail-under=85`.

## Publicar una versión

1. Actualiza la versión en `pyproject.toml`, `src/sigma_forge/__init__.py`, `README.md` y
   `CHANGELOG.md`.
2. Haz commit y push a `main`.
3. Crea y empuja un tag `vX.Y.Z`. El workflow `Release` comprueba la versión, construye el wheel y
   el sdist y los adjunta a la release de GitHub.

## Tests y CI

```bash
pytest --cov --cov-fail-under=85
```

- `tests/rules/` tiene 16 reglas válidas con su salida esperada al lado
  (`*.wazuh.txt`, `*.suricata.txt`, `*.elastic.txt`, `*.wazuh.json`, ...) y 7 casos negativos.
- Los tests comparan la salida exacta y los códigos de salida, no solo que el programa no pete.
- Propiedades con `hypothesis`: condiciones aleatorias, reglas aleatorias y ficheros aleatorios no
  lanzan excepciones sin capturar. El CLI solo devuelve códigos controlados y nunca una traza.
- Robustez cubierta: fichero que no existe, fichero vacío, YAML que no es un mapa, regla de más de
  1 MiB y fichero sin permisos, cada uno con su mensaje y su exit code.
- `tests/test_all_targets.py` compara `--target all` con las salidas golden de cada destino.
- `tests/test_fields.py` cubre la tabla de campos: campo desconocido, `--strict` y tabla rota.
- `tests/test_lint.py` cubre `lint`: resumen por regla, total y los tres códigos de salida.
- `tests/test_performance.py` genera 200 reglas y comprueba que `convert --target all` y `lint`
  terminan en menos de 10 s (límite holgado; en un portátil normal tarda alrededor de 1 s).
- `mypy src` corre en modo `strict`; no hay `# type: ignore` ni códigos desactivados en `src/`.
- GitHub Actions: Python 3.10, 3.11 y 3.12 en `ubuntu-22.04` y `ubuntu-24.04`, con `ruff check .`,
  `ruff format --check .`, `mypy src` y `pytest --cov`.

## Licencia

MIT. Ver [LICENSE](LICENSE).
