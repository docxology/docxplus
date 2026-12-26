# Verification record — docxplus

## Local commands

```bash
python -m pytest -q
```

## Expectations

- Run the commands above on the exact commit under review.
- Record exact commands and results in PR descriptions and [CHANGELOG.md](../CHANGELOG.md).
- Keep documentation links valid and release metadata consistent across `pyproject.toml`/`package.json`, `CITATION.cff`, `CHANGELOG.md` and `codemeta.json`.

## API index check

Run `python scripts/check_api_docs.py` to confirm the API index exists.
