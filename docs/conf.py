"""Sphinx configuration for the TACACS-rs documentation book."""

from sphinx.roles import XRefRole

project = "TACACS-rs"
author = "AuthScaffold"
copyright = "AuthScaffold contributors"

extensions = [
    "myst_parser",
    "sphinx_rtd_theme",
    "sphinxcontrib.mermaid",
]

source_suffix = {".md": "markdown"}
root_doc = "index"
exclude_patterns = ["_build", "requirements.txt", "sonic/*"]

# MyST: GitHub-style anchors for headings, and ```mermaid fences render as
# diagrams in Sphinx while GitHub renders the same fences natively.
myst_heading_anchors = 4
myst_fence_as_directive = ["mermaid"]
myst_enable_extensions = ["colon_fence", "deflist"]

html_theme = "sphinx_rtd_theme"
html_title = "TACACS-rs documentation"
html_show_sphinx = False
html_baseurl = "https://authscaffold.github.io/tacacs-rs/"
html_theme_options = {
    "navigation_depth": 3,
    "collapse_navigation": False,
}
html_context = {
    "display_github": True,
    "github_user": "AuthScaffold",
    "github_repo": "tacacs-rs",
    "github_version": "main",
    "conf_py_path": "/docs/",
}

mermaid_version = "11.4.1"


# Pages link to source files with repository-relative paths so that the
# Markdown also works when browsed on GitHub. The HTML book cannot serve files
# outside docs/, so rewrite those links to GitHub URLs before MyST parses them.
import re
from pathlib import Path

_DOCS_DIR = Path(__file__).resolve().parent
_REPO_ROOT = _DOCS_DIR.parent
_GITHUB_BLOB = "https://github.com/AuthScaffold/tacacs-rs/blob/main/"
_GITHUB_TREE = "https://github.com/AuthScaffold/tacacs-rs/tree/main/"
_RELATIVE_LINK = re.compile(r"\]\((?P<path>\.\./[^)\s#]+)(?P<anchor>#[^)\s]*)?\)")


def _rewrite_repository_links(app, docname, source):
    doc_dir = (_DOCS_DIR / docname).parent

    def replace(match):
        target = (doc_dir / match.group("path")).resolve()
        if target.is_relative_to(_DOCS_DIR) or not target.exists():
            return match.group(0)
        base = _GITHUB_TREE if target.is_dir() else _GITHUB_BLOB
        relative = target.relative_to(_REPO_ROOT).as_posix()
        return f"]({base}{relative}{match.group('anchor') or ''})"

    source[0] = _RELATIVE_LINK.sub(replace, source[0])


def setup(app):
    app.add_object_type("yang", "yang", "single: %s", objname="YANG node")
    app.add_role_to_domain("std", "yang", XRefRole(warn_dangling=True), override=True)
    app.connect("source-read", _rewrite_repository_links)

# GitHub renders Markdown heading and line anchors with JavaScript, so the
# link checker cannot see them. Sphinx already checks anchors inside the book.
linkcheck_anchors_ignore_for_url = [r"https://github\.com/.*"]
