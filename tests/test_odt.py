"""Tests for the ODT sibling profile."""

import io
import zipfile

from docxplus.odt import (
    MIMETYPE_ODT,
    OdtPackage,
    new_base_odt,
)


def test_base_odt_package_layout():
    pkg = new_base_odt(["First paragraph in ODT.", "Second paragraph."])
    blob = pkg.to_bytes()

    # Verify zip conformance
    with zipfile.ZipFile(io.BytesIO(blob), "r") as zf:
        infolist = zf.infolist()
        # 1. mimetype must be the first entry
        assert infolist[0].filename == "mimetype"
        # 2. mimetype must be uncompressed (ZIP_STORED = 0)
        assert infolist[0].compress_type == zipfile.ZIP_STORED
        assert zf.read("mimetype") == MIMETYPE_ODT

        # 3. META-INF/manifest.xml must exist
        assert "META-INF/manifest.xml" in zf.namelist()
        manifest_data = zf.read("META-INF/manifest.xml").decode("utf-8")
        assert 'manifest:full-path="/"' in manifest_data
        assert 'manifest:full-path="content.xml"' in manifest_data

        # 4. content.xml contains paragraphs
        content = zf.read("content.xml").decode("utf-8")
        assert "First paragraph in ODT." in content
        assert "Second paragraph." in content


def test_odt_roundtrip_with_payloads():
    pkg = new_base_odt(["Base text"])
    pkg.add_part("intelligence/payload1.dxp", b"intelligence data in ODF container", "application/octet-stream")
    blob = pkg.to_bytes()

    loaded = OdtPackage.from_bytes(blob)
    assert loaded.parts["intelligence/payload1.dxp"] == b"intelligence data in ODF container"
    assert "content.xml" in loaded.parts


# -- v0.6.2 intake parity: the ODT front door enforces the OPC caps -----------


def _odt_with(entries: dict[str, bytes]) -> bytes:
    from docxplus.odt import build_manifest_xml

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("mimetype", MIMETYPE_ODT)
        for name, data in entries.items():
            zf.writestr(name, data)
        zf.writestr("META-INF/manifest.xml", build_manifest_xml(
            [(name, "application/octet-stream") for name in sorted(entries)]
        ))
    return buf.getvalue()


def test_odt_uses_the_same_fixed_dos_epoch_as_opc():
    """Determinism invariant: 1980-01-01, not a hand-written year."""
    from docxplus.opc import _FIXED_ZIP_TIME

    with zipfile.ZipFile(io.BytesIO(new_base_odt(["x"]).to_bytes())) as zf:
        assert {i.date_time for i in zf.infolist()} == {_FIXED_ZIP_TIME}


def test_odt_build_is_byte_identical_across_rebuilds():
    assert new_base_odt(["deterministic"]).to_bytes() == new_base_odt(["deterministic"]).to_bytes()


def test_odt_entries_carry_normalised_permissions():
    """No inherited mode or symlink bits ride along in the archive."""
    with zipfile.ZipFile(io.BytesIO(new_base_odt(["x"]).to_bytes())) as zf:
        assert {i.external_attr for i in zf.infolist()} == {0o600 << 16}


def test_odt_rejects_path_traversal_entry_names():
    import pytest

    from docxplus.opc import OpcError

    for hostile in ("../../etc/evil.txt", "/etc/passwd", "..\\..\\evil", "a/../../b"):
        with pytest.raises(OpcError):
            OdtPackage.from_bytes(_odt_with({hostile: b"x"}))


def test_odt_accepts_ordinary_nested_entry_names():
    pkg = OdtPackage.from_bytes(_odt_with({"Pictures/image.png": b"x", "content.xml": b"<a/>"}))
    assert "Pictures/image.png" in pkg.parts


def test_odt_enforces_the_entry_count_cap():
    import pytest

    from docxplus.opc import MAX_ENTRIES, OpcError

    with pytest.raises(OpcError, match="too many entries"):
        OdtPackage.from_bytes(_odt_with({f"f{i}.txt": b"x" for i in range(MAX_ENTRIES + 10)}))


def test_odt_enforces_the_decompression_bomb_cap():
    import pytest

    from docxplus.opc import MAX_ENTRY_BYTES, OpcError

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("mimetype", MIMETYPE_ODT)
        zf.writestr("bomb.bin", b"\0" * (MAX_ENTRY_BYTES + 1024))
    with pytest.raises(OpcError):
        OdtPackage.from_bytes(buf.getvalue())


def test_roundtrip_manifest_omits_mimetype_and_itself():
    """A parsed-then-rebuilt package must not start listing the positional parts."""
    original = new_base_odt(["roundtrip"]).to_bytes()
    rebuilt = OdtPackage.from_bytes(original).to_bytes()
    with zipfile.ZipFile(io.BytesIO(rebuilt)) as zf:
        manifest = zf.read("META-INF/manifest.xml").decode("utf-8")
        assert 'full-path="mimetype"' not in manifest
        assert "META-INF/manifest.xml" not in manifest
        assert 'full-path="content.xml"' in manifest
        assert zf.infolist()[0].filename == "mimetype"


def test_odt_custom_metadata_properties():
    """Verify custom metadata properties serialize properly in meta.xml."""
    pkg = new_base_odt(["Hello"], custom_properties={"dxplus_tag": "research_alpha", "sensitivity": "high"})
    meta_xml = pkg.parts["meta.xml"].decode("utf-8")
    assert '<meta:user-defined meta:name="dxplus_tag">research_alpha</meta:user-defined>' in meta_xml
    assert '<meta:user-defined meta:name="sensitivity">high</meta:user-defined>' in meta_xml



def test_odf_manifest_version_roundtrips_including_absence():
    for version in ("1.2", "1.3", None):
        package = new_base_odt(["version"])
        package.manifest_version = version
        loaded = OdtPackage.from_bytes(package.to_bytes())
        assert loaded.manifest_version == version
        assert OdtPackage.from_bytes(loaded.to_bytes()).manifest_version == version


def test_odf_writer_rejects_noncanonical_and_reserved_declarations():
    import pytest

    from docxplus.opc import OpcError

    for path in ("../escape", "./alias", "mimetype", "META-INF/manifest.xml"):
        package = new_base_odt(["declarations"])
        package.media_types[path] = "application/octet-stream"
        with pytest.raises(OpcError):
            package.to_bytes()


def test_odf_add_part_does_not_overwrite_existing_bytes():
    import pytest

    from docxplus.opc import OpcError

    package = new_base_odt(["original"])
    original = package.parts["content.xml"]
    with pytest.raises(OpcError):
        package.add_part("content.xml", b"replacement", "text/xml")
    assert package.parts["content.xml"] == original


def test_odt_dot_prefixed_and_plain_part_names_round_trip():
    """Audit finding #22: distinct dot-prefixed names must not normalise together."""
    package = new_base_odt(["declarations"])
    package.add_part(".hidden/x", b"dot", "text/plain")
    package.add_part("hidden/x", b"plain", "text/plain")
    roundtrip = OdtPackage.from_bytes(package.to_bytes())
    assert roundtrip.parts[".hidden/x"] == b"dot"
    assert roundtrip.parts["hidden/x"] == b"plain"
