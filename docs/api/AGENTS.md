# Maintaining the API reference

[README.md](README.md) is the Python entry-point index. Check exports against
[`docxplus.__all__`](../../src/docxplus/__init__.py) and check signatures and
return values in the linked implementation. Update the
[CLI reference](../cli.md) when command behavior changes.

Verify API statements against the relevant tests. Link to the
[format specification](../format-spec.md) for structural requirements and the
[security model](../security-model.md) for trust and verification semantics.
