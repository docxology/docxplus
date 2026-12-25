"""Validation: OPC conformance + intelligence conformance, incl. tamper detection."""

from __future__ import annotations

import io
import zipfile

import pytest

from docxplus.channels.mce import MceChannel
from docxplus.container import DocxPlusBuilder
from docxplus.crypto import generate_signing_key
from docxplus.opc import OpcPackage, Relationship, read_package
from docxplus.validate import assert_valid, validate_bytes, validate_package
from docxplus.wordml import new_base_document


def test_plain_document_validates_with_note():
    data = new_base_document(["plain"]).to_bytes()
    report = validate_bytes(data)
    assert report.ok
    assert any("plain document" in n for n in report.notes)


def test_intelligent_document_validates():
    data = DocxPlusBuilder().add_module("a", "custom_xml", b"payload").build()
    report = validate_bytes(data)
    assert report.ok
    assert any("intelligence modules: 1" in n for n in report.notes)


def test_unreachable_part_flagged():
    pkg = new_base_document(["x"])
    # Add an orphan part with no relationship pointing at it.
    pkg.set_default_type("bin", "application/octet-stream")
    pkg.add_part("orphan/data.bin", b"orphan")
    report = validate_package(pkg)
    assert not report.ok
    assert any("reachable" in e for e in report.opc_errors)


def test_unreachable_rels_suffix_part_is_not_exempt():
    """A plain .rels part outside the relationship-index locations is still a part."""
    pkg = new_base_document(["hello"])
    pkg.set_default_type("rels", "application/xml")
    pkg.add_part("hidden.rels", b"<evil/>", "application/xml")
    report = validate_package(pkg)
    assert not report.ok
    assert any("reachable" in e for e in report.opc_errors)


def test_empty_surface_digest_fails_validate_and_inspect():
    """Surface binding must not be skipped when the stored digest is absent."""
    from docxplus import crypto
    from docxplus.inspection import inspect_document
    from docxplus.manifest import MANIFEST_PART, Manifest

    private, public = generate_signing_key()
    data = DocxPlusBuilder(paragraphs=["hello"]).sign(private).build()
    pkg = read_package(data)
    manifest = Manifest.from_bytes(pkg.parts[MANIFEST_PART])
    manifest.surface_digest = ""
    manifest.public_key = public.hex()
    manifest.signature = crypto.sign(manifest.canonical_body(), private).hex()
    pkg.parts[MANIFEST_PART] = manifest.to_bytes()
    tampered = pkg.to_bytes()

    report = validate_bytes(tampered)
    assert not report.ok
    assert any("surface_digest" in error for error in report.intelligence_errors)

    inspection = inspect_document(tampered)
    assert inspection.ok is False
    assert any("surface_digest" in error
               for error in inspection.report["intelligence"]["errors"])


def test_missing_main_document_flagged():
    pkg = OpcPackage()
    pkg.set_default_type("xml", "application/xml")
    pkg.set_default_type("rels", "application/xml")
    pkg.add_part("stuff/x.xml", b"<x/>", "application/xml")
    pkg.add_relationship(Relationship("rId1", "urn:x", "stuff/x.xml"), source_part="")
    report = validate_package(pkg)
    assert any("main document" in e for e in report.opc_errors)


def test_tampered_custom_xml_digest_mismatch():
    data = DocxPlusBuilder().add_module("a", "custom_xml", b"payload").build()
    pkg = read_package(data)
    # Corrupt the payload part bytes but keep it well-formed XML.
    part = pkg.parts["customXml/item1.xml"]
    pkg.parts["customXml/item1.xml"] = part.replace(b"base64", b"base64")  # locate then swap
    # Force a real change: replace the encoded body with a different valid base64.
    import re

    pkg.parts["customXml/item1.xml"] = re.sub(
        rb">([A-Za-z0-9+/=]+)<", b">QUJD<", pkg.parts["customXml/item1.xml"]
    )
    report = validate_package(pkg)
    assert not report.ok
    assert any("digest mismatch" in e for e in report.intelligence_errors)


def test_invalid_signature_flagged():
    priv, _pub = generate_signing_key()
    data = DocxPlusBuilder().add_module("a", "custom_xml", b"payload").sign(priv).build()
    pkg = read_package(data)
    import json

    manifest = json.loads(pkg.parts["intelligence/manifest.json"])
    value = bytes.fromhex(manifest["signature"]["value"])
    manifest["signature"]["value"] = (bytes([value[0] ^ 1]) + value[1:]).hex()
    pkg.parts["intelligence/manifest.json"] = json.dumps(manifest).encode()
    report = validate_package(pkg)
    assert not report.ok
    assert any("signature is invalid" in e for e in report.intelligence_errors)


def test_assert_valid_raises_on_corrupt():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("[Content_Types].xml", "<Types/>")
    try:
        assert_valid(buf.getvalue())
    except AssertionError as exc:
        assert "validation failed" in str(exc)
    else:  # pragma: no cover
        raise AssertionError("expected AssertionError")


def test_assert_valid_passes_good_document():
    data = DocxPlusBuilder().add_module("a", "custom_xml", b"payload").build()
    assert_valid(data)  # must not raise


def test_unreadable_bytes_report():
    report = validate_bytes(b"not a zip at all")
    assert not report.ok
    assert report.opc_errors


def test_validate_mce_channel():
    pkg = new_base_document(["Testing validation of MCE."])
    chan = MceChannel()
    rec = chan.embed(pkg, b"sample mce data", slot="slot_mce")

    # Check valid MCE channel in package
    from docxplus.container import _compute_surface_digest
    from docxplus.manifest import Manifest, write_manifest
    m = Manifest()
    m.add(rec)
    write_manifest(pkg, m)
    m.surface_digest = _compute_surface_digest(pkg)
    write_manifest(pkg, m)

    report = validate_package(pkg)
    assert report.ok is True


# -- OPC whole-package signature coverage (docs/opc-signatures.md) -------------
#
# The rule exists before any signing support does, on purpose: a package signature
# that covers only the conventional Word parts would render as valid in a desktop
# office suite over a document whose intelligence layer had been stripped.


_SIG_NS = "http://www.w3.org/2000/09/xmldsig#"


def _signature_part(uris: list[str]) -> bytes:
    refs = "".join(f'<Reference URI="{u}"/>' for u in uris)
    return (
        f'<Signature xmlns="{_SIG_NS}"><SignedInfo>{refs}</SignedInfo></Signature>'
    ).encode()


def _docx_with_signature(uris: list[str]) -> tuple:
    from docxplus import crypto
    from docxplus.container import DocxPlusBuilder
    from docxplus.opc import read_package
    from docxplus.validate import ValidationReport, check_opc_signature_coverage

    priv, _pub = crypto.generate_signing_key()
    builder = DocxPlusBuilder(paragraphs=["surface"])
    builder.add_module("brief", "package_part", b"payload")
    builder.sign(priv)
    pkg = read_package(builder.build())
    pkg.add_part("_xmlsignatures/origin.sigs", b"", "application/vnd.openxmlformats-package.digital-signature-origin")
    pkg.add_part("_xmlsignatures/sig1.xml", _signature_part(uris), "application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml")
    pkg = read_package(pkg.to_bytes())
    report = ValidationReport()
    check_opc_signature_coverage(pkg, report)
    return pkg, report


def test_opc_signature_covering_only_word_parts_is_rejected():
    """The trust-laundering case: a valid-looking signature over a stripped payload set."""
    _pkg, report = _docx_with_signature(["/word/document.xml", "/[Content_Types].xml"])
    assert not report.ok
    joined = " ".join(report.intelligence_errors)
    assert "does not cover intelligence parts" in joined
    assert "intelligence/manifest.json" in joined


def test_opc_signature_covering_every_manifest_part_is_accepted():
    from docxplus.manifest import MANIFEST_PART

    _pkg, report = _docx_with_signature(
        [f"/{MANIFEST_PART}", "/intelligence/payload1.dxp", "/word/document.xml"]
    )
    assert report.ok, report.to_dict()


def test_signature_reference_uris_are_matched_ignoring_the_content_type_query():
    """OPC references carry ?ContentType=…; stripping it is required, not cosmetic."""
    from docxplus.manifest import MANIFEST_PART

    _pkg, report = _docx_with_signature([
        f"/{MANIFEST_PART}?ContentType=application/vnd.docxplus.manifest%2Bjson",
        "/intelligence/payload1.dxp?ContentType=application/vnd.docxplus.payload",
    ])
    assert report.ok, report.to_dict()


def test_package_without_an_opc_signature_is_unaffected():
    from docxplus import crypto
    from docxplus.container import DocxPlusBuilder
    from docxplus.opc import read_package
    from docxplus.validate import ValidationReport, check_opc_signature_coverage

    priv, _pub = crypto.generate_signing_key()
    builder = DocxPlusBuilder(paragraphs=["surface"])
    builder.add_module("brief", "package_part", b"payload")
    builder.sign(priv)
    report = ValidationReport()
    check_opc_signature_coverage(read_package(builder.build()), report)
    assert report.ok


def test_malformed_signature_part_covers_nothing_and_fails_closed():
    _pkg, report = _docx_with_signature([])
    # An unparseable or empty signature must not be read as covering everything.
    assert not report.ok


def test_validation_report_notes_and_failures():
    """Cover ValidationReport note appending and failure handling."""
    from docxplus.validate import ValidationReport

    rep = ValidationReport()
    rep.notes.append("test note")
    assert rep.to_dict()["notes"] == ["test note"]
    rep.fail(rep.opc_errors, "opc failure")
    assert rep.ok is False
    assert "opc failure" in rep.to_dict()["opc_errors"]



@pytest.mark.parametrize("channel", ["metadata", "stego_media"])
def test_opc_signature_coverage_enumerates_actual_channel_storage(channel):
    """C19: custom properties and every media replica require part references."""
    from docxplus.manifest import MANIFEST_PART, read_manifest
    from docxplus.validate import ValidationReport, check_opc_signature_coverage

    if channel == "stego_media":
        pytest.importorskip("PIL")
    kwargs = {"redundancy": 2} if channel == "stego_media" else {}
    builder = DocxPlusBuilder().add_module("s", channel, b"stored payload", **kwargs)
    pkg = read_package(builder.build())
    record = read_manifest(pkg).slot("s")
    storage = (set(record.location["parts"]) if channel == "stego_media"
               else {"docProps/custom.xml"})
    pkg.parts["_xmlsignatures/origin.sigs"] = b""
    pkg.parts["_xmlsignatures/sig1.xml"] = _signature_part([f"/{MANIFEST_PART}"])
    report = ValidationReport()
    check_opc_signature_coverage(pkg, report)
    assert not report.ok
    assert all(part in " ".join(report.intelligence_errors) for part in storage)
    pkg.parts["_xmlsignatures/sig1.xml"] = _signature_part(
        [f"/{MANIFEST_PART}", *(f"/{part}" for part in sorted(storage))]
    )
    report = ValidationReport()
    check_opc_signature_coverage(pkg, report)
    assert report.ok


def test_percent_encoded_relationship_target_is_reachable():
    """Audit finding #19: a URI-encoded target denotes its decoded part name."""
    pkg = new_base_document(["hello"])
    pkg.set_default_type("xml", "application/xml")
    pkg.add_part("word/a b.xml", b"<x/>", "application/xml")
    pkg.add_relationship(
        Relationship("rIdEncoded", "urn:test", "a%20b.xml"),
        source_part="word/document.xml",
    )
    report = validate_package(pkg)
    assert report.ok, report.opc_errors


def test_relationship_target_resolver_handles_uri_forms():
    """The reachability walk and root resolver share one internal-target policy."""
    from docxplus.validate import _resolve_internal_target

    assert _resolve_internal_target("word", "a%20b.xml") == "word/a b.xml"
    assert _resolve_internal_target("word", "./a.xml") == "word/a.xml"
    assert _resolve_internal_target("word", "../word/a.xml") == "word/a.xml"
    assert _resolve_internal_target("word", "/word/a.xml") == "word/a.xml"
    assert _resolve_internal_target("word", "a.xml?query=1") is None
    assert _resolve_internal_target("word", "a.xml#fragment") is None
    assert _resolve_internal_target("word", "https://example.com/a.xml") is None
    assert _resolve_internal_target("word", "../../outside.xml") is None


def test_external_relationship_does_not_make_a_part_reachable():
    """External targets are off-package and must not satisfy the OPC graph."""
    pkg = new_base_document(["hello"])
    pkg.set_default_type("xml", "application/xml")
    pkg.add_part("word/orphan.xml", b"<x/>", "application/xml")
    pkg.add_relationship(
        Relationship("rIdExternal", "urn:test", "https://example.com/orphan.xml",
                     mode="External"),
        source_part="",
    )
    report = validate_package(pkg)
    assert not report.ok
    assert any("reachable" in error for error in report.opc_errors)
