# AGENTS.md

Guía corta para agentes y contribuciones.

## Comandos

```bash
pip install -e ".[dev]"
ruff check .
ruff format --check .
mypy src
pytest --cov
```

## Reglas del proyecto

- Dependencias de ejecución: solo `PyYAML` y la librería estándar. Nada de red.
- Mensajes al usuario en castellano y sin trazas de Python.
- Un aviso es siempre mejor que una traducción silenciosa. Si un objetivo no expresa la
  regla de forma exacta, se dice en `avisos` y `--strict` termina con código 1.
- Código con anotaciones de tipo; `mypy src` debe pasar.
- Exit codes: `0` correcto, `1` modo estricto, `2` regla no válida o argumentos erróneos.
- `tests/rules/` es un corpus golden. Si cambias un traductor, actualiza los `.txt` y
  `.json` de al lado en el mismo commit, y revisa que el cambio sea correcto.
