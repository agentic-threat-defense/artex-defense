"""MkDocs build hooks for artex-defense.

Keeps docs/*.md 100% native GitHub-Flavored Markdown (preserving relative links
like ../rules/sigma/ and GitHub Alert callouts like > [!CAUTION]) while
rendering cleanly on GitHub Pages under `mkdocs build --strict`:

1. Rewrites relative links escaping docs/ (e.g. `../rules/sigma/` or
   `../../rules/sigma/` from a nested doc) to canonical GitHub `tree/main` or
   `blob/main` URLs *only* when the resolved target lies inside the repository
   root, outside `docs/`, and exists on disk. Missing targets are left
   untouched so `mkdocs build --strict` fails loudly on broken links.
2. Converts GitHub Alerts (`> [!NOTE]`, `> [!TIP]`, `> [!IMPORTANT]`,
   `> [!WARNING]`, `> [!CAUTION]`) — both top-level and list-nested — into
   MkDocs Material admonitions (`!!!`).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
DOCS_ROOT = REPO_ROOT / "docs"
GITHUB_REPO_URL = "https://github.com/agentic-threat-defense/artex-defense"

_FENCE_RE = re.compile(r"^\s*(`{3,}|~{3,})")
_PARENT_LINK_RE = re.compile(r"(?<!\!)\[([^\]]+)\]\(((?:\.\./)+[^)#\s]+)(#[^)\s]+)?\)")
_GFM_ALERT_RE = re.compile(
    r"^(?P<prefix>\s*(?:[-*+]\s+)?)>\s*\[!(?P<kind>NOTE|TIP|IMPORTANT|WARNING|CAUTION)\]\s*$"
)
_BLOCKQUOTE_LINE_RE = re.compile(r"^\s*>(?: ?(.*))?$")

_ALERT_MAP = {
    "NOTE": ("note", "Note"),
    "TIP": ("tip", "Tip"),
    "IMPORTANT": ("info", "Important"),
    "WARNING": ("warning", "Warning"),
    "CAUTION": ("danger", "Caution"),
}


def _rewrite_parent_links(line: str, page_dir: Path) -> str:
    def _replace(match: re.Match[str]) -> str:
        label, raw_target, anchor = match.group(1), match.group(2), match.group(3) or ""
        resolved = (page_dir / raw_target).resolve()
        try:
            rel = resolved.relative_to(REPO_ROOT)
        except ValueError:
            return match.group(0)
        # Keep links targeting docs/ as native MkDocs internal links.
        try:
            resolved.relative_to(DOCS_ROOT)
            return match.group(0)
        except ValueError:
            pass
        if not resolved.exists():
            return match.group(0)
        kind = "tree" if resolved.is_dir() else "blob"
        suffix = "/" if resolved.is_dir() and raw_target.endswith("/") else ""
        return f"[{label}]({GITHUB_REPO_URL}/{kind}/main/{rel.as_posix()}{suffix}{anchor})"

    return _PARENT_LINK_RE.sub(_replace, line)


def on_page_markdown(markdown: str, page: Any, config: Any, files: Any) -> str:
    src_path = getattr(getattr(page, "file", None), "src_path", "") or ""
    page_dir = (DOCS_ROOT / src_path).parent if src_path else DOCS_ROOT

    lines = markdown.splitlines()
    out: list[str] = []
    in_fence = False
    fence_char = ""
    fence_len = 0
    idx = 0
    total = len(lines)

    while idx < total:
        line = lines[idx]
        fence_match = _FENCE_RE.match(line)
        if fence_match:
            token = fence_match.group(1)
            if not in_fence:
                in_fence = True
                fence_char = token[0]
                fence_len = len(token)
            elif token[0] == fence_char and len(token) >= fence_len and line.strip() == token:
                in_fence = False
                fence_char = ""
                fence_len = 0
            out.append(line)
            idx += 1
            continue

        if in_fence:
            out.append(line)
            idx += 1
            continue

        alert_match = _GFM_ALERT_RE.match(line)
        if alert_match:
            prefix = alert_match.group("prefix")
            kind, title = _ALERT_MAP[alert_match.group("kind")]
            indent = " " * len(prefix)
            if out and out[-1].strip() != "":
                out.append("")
            out.append(f'{indent}!!! {kind} "{title}"')
            out.append("")
            idx += 1
            while idx < total:
                bq_match = _BLOCKQUOTE_LINE_RE.match(lines[idx])
                if not bq_match:
                    break
                body = _rewrite_parent_links(bq_match.group(1) or "", page_dir)
                out.append(f"{indent}    {body}" if body else "")
                idx += 1
            if idx < total and lines[idx].strip() != "":
                out.append("")
            continue

        out.append(_rewrite_parent_links(line, page_dir))
        idx += 1

    trailing_newline = "\n" if markdown.endswith("\n") else ""
    return "\n".join(out) + trailing_newline
