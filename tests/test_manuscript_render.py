"""The render gate verifies section selection, hydration and PDF tool availability."""

from __future__ import annotations

import importlib.util
import json
import re
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
_SPEC = importlib.util.spec_from_file_location(
    "render_manuscript", ROOT / "scripts" / "render_manuscript.py"
)
render = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(render)


def test_missing_pdf_tools_names_each_absent_executable(monkeypatch):
    monkeypatch.setattr(render.shutil, "which", lambda name: None)
    assert render.missing_pdf_tools({"pdf_engine": "xelatex"}) == [
        "pandoc", "pandoc-crossref", "xelatex",
    ]


def test_missing_pdf_tools_is_empty_when_the_toolchain_is_present(monkeypatch):
    monkeypatch.setattr(render.shutil, "which", lambda name: f"/usr/bin/{name}")
    assert render.missing_pdf_tools({"pdf_engine": "xelatex"}) == []


def test_missing_pdf_tools_honours_the_configured_engine(monkeypatch):
    monkeypatch.setattr(render.shutil, "which", lambda name: None)
    assert render.missing_pdf_tools({"pdf_engine": "lualatex"})[-1] == "lualatex"


def test_published_sources_render_from_the_configured_list(tmp_path):
    """Catch an incomplete template list even when every selected file is token-free."""
    source = ROOT / "docs" / "manuscript"
    paths = render.render_sources(source, tmp_path, render.variables())
    config = yaml.safe_load((tmp_path / "config.yaml").read_text(encoding="utf-8"))
    assert [path.name for path in paths] == config["files"]
    sections = [path.read_text(encoding="utf-8").strip() for path in paths]
    assert all(sections)
    registry = json.loads((source / "figure_registry.json").read_text(encoding="utf-8"))
    figures = set(re.findall(r"\{#(fig:[\w-]+)", "\n".join(sections)))
    assert figures == {figure["label"] for figure in registry["figures"]}


def test_only_configured_sections_are_hydrated_in_declared_order(tmp_path):
    """An unresolved token in an unlisted draft must not block hydration."""
    source, output = tmp_path / "source", tmp_path / "output"
    source.mkdir()
    output.mkdir()
    (source / "config.yaml").write_text(
        'paper:\n  version: "{{VERSION}}"\nfiles: [02_b.md, 01_a.md]\n'
    )
    (source / "01_a.md").write_text("first")
    (source / "02_b.md").write_text("release {{VERSION}}")
    (source / "03_draft.md").write_text("{{UNFINISHED}}")

    paths = render.render_sources(source, output, {"VERSION": "1.0.0"})

    assert [path.read_text() for path in paths] == ["release 1.0.0", "first"]
    assert not (output / "03_draft.md").exists()
    assert yaml.safe_load((output / "config.yaml").read_text())["paper"]["version"] == "1.0.0"

    # Including the same draft must fail without replacing the previous good render.
    previous = {path.name: path.read_bytes() for path in output.iterdir()}
    (source / "config.yaml").write_text("files: [01_a.md, 03_draft.md]\n")
    with pytest.raises(ValueError, match="UNFINISHED"):
        render.render_sources(source, output, {})
    assert {path.name: path.read_bytes() for path in output.iterdir()} == previous


@pytest.mark.parametrize(
    "files", [None, [], "01_a.md", ["01_a.md"] * 2, ["../01_a.md"], ["02_b.md"]]
)
def test_invalid_section_lists_fail_before_writing_any_sections(tmp_path, files):
    """Malformed, duplicate, escaping or absent inputs cannot produce a partial paper."""
    (tmp_path / "01_a.md").write_text("first")
    (tmp_path / "config.yaml").write_text(yaml.safe_dump({"files": files}))
    output = tmp_path / "output"
    output.mkdir()
    with pytest.raises(ValueError):
        render.render_sources(tmp_path, output, {})
    assert not list(output.iterdir())
