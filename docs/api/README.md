# Python package interfaces

Import supported entry points from [`docxplus`](../../src/docxplus/__init__.py).
The [CLI reference](../cli.md) covers the command-line interface and the
[architecture guide](../architecture.md) maps the implementation modules.

| Task | Entry point | Result |
| --- | --- | --- |
| Inspect package metadata | [`inspect_document(data)`](../../src/docxplus/inspection.py) | An `Inspection` with structure, intelligence and signature findings. Accepts OOXML and ODF package bytes. |
| Compare stored package surfaces | [`compare_documents(left, right)`](../../src/docxplus/comparison.py) | A dictionary describing changes from left to right. `equal` can be `None` when inspection fails. Equality concerns stored package data. |
| Check package structure | [`validate_bytes(data)` or `validate_odt_bytes(data)`](../../src/docxplus/validate.py) | A `ValidationReport` for the selected package family. See the [format specification](../format-spec.md) for the structural contract. |
| Select a reader from package bytes | [`open_document(data)`](../../src/docxplus/odt_container.py) | A `DocxPlusReader` or `OdtPlusReader` for an intelligence-bearing package. |
| Resolve a filename suffix | [`is_docxplus_name(path)`, `surface_path(path)`, `plus_path(path)`](../../src/docxplus/fileext.py) | A Boolean naming check or a derived `Path`. The extension alone supplies no validation evidence. |

Inspection reports metadata without decoding payloads or executing carried
code. For the meaning of authenticity and caller-pinned signing keys,
see the [security model](../security-model.md).

For authoring, use the [cookbook](../cookbook.md) and consult the
[OOXML builder](../../src/docxplus/container.py) or
[ODF builder](../../src/docxplus/odt_container.py) for the corresponding Python
implementation.
