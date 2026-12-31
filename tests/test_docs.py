"""Relative links must lead readers to an existing document or artifact."""

from __future__ import annotations

import re

import pytest
import yaml

from docxplus.project_paths import project_root

ROOT = project_root()
GUIDED_DIRS = (
    "",
    "src",
    "src/docxplus",
    "src/docxplus/channels",
    "scripts",
    "tests",
    "docs",
    "docs/manuscript",
    "output",
    "data",
    ".github",
    ".agents",
)


def _guide_names(directory: str) -> tuple[str, str]:
    return ("GITHUB.md", "AGENTS.md") if directory == ".github" else ("README.md", "AGENTS.md")


DOCUMENTS = sorted(
    {
        *(ROOT / "docs").glob("*.md"),
        *(
            path
            for directory in GUIDED_DIRS
            for name in _guide_names(directory)
            if (path := ROOT / directory / name).is_file()
        ),
    }
)


def test_github_directory_does_not_shadow_root_readme():
    assert not (ROOT / ".github" / "README.md").exists()
    assert (ROOT / ".github" / "GITHUB.md").is_file()


@pytest.mark.parametrize("document", DOCUMENTS, ids=lambda path: str(path.relative_to(ROOT)))
def test_internal_links_resolve(document):
    for target in re.findall(r"\]\((?!https?://|mailto:)([^)#]+)", document.read_text()):
        resolved = (document.parent / target.strip()).resolve()
        assert resolved.exists(), f"{document.relative_to(ROOT)} links a missing target: {target}"


def test_release_has_one_changelog_entry_matching_the_citation_and_notes():
    """A second heading must not silently assign another date to a released version."""
    citation = yaml.safe_load((ROOT / "CITATION.cff").read_text(encoding="utf-8"))
    version = citation["version"]
    date = str(citation["date-released"])
    headings = re.findall(
        rf"^##[ \t]+\[{re.escape(version)}\](.*)$",
        (ROOT / "CHANGELOG.md").read_text(encoding="utf-8"),
        re.MULTILINE,
    )
    assert len(headings) == 1
    assert re.fullmatch(rf"\s*[-—]\s*{re.escape(date)}\s*", headings[0])
    notes = ROOT / "docs" / "releases" / f"v{version}.md"
    assert re.search(rf"^Release date: {re.escape(date)}\.$", notes.read_text(), re.MULTILINE)
