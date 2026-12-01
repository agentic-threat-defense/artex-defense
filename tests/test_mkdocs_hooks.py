from __future__ import annotations

import importlib.util
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent


def _load_hooks_module():
    spec = importlib.util.spec_from_file_location(
        "mkdocs_hooks", REPO_ROOT / "scripts" / "mkdocs_hooks.py"
    )
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _fake_page(src_path: str):
    return SimpleNamespace(file=SimpleNamespace(src_path=src_path))


def test_rewrites_existing_repo_root_links_and_preserves_missing_or_internal() -> None:
    hooks = _load_hooks_module()
    md = (
        "See [Sigma](../rules/sigma/), [README](../README.md#quick-start), "
        "[Missing](../does_not_exist.md), and [Escape](../../../../etc/passwd).\n"
    )
    rendered = hooks.on_page_markdown(md, _fake_page("aof_defensive_guidance.md"), None, None)
    assert "[Sigma](https://github.com/agentic-threat-defense/artex-defense/tree/main/rules/sigma/)" in rendered
    assert "[README](https://github.com/agentic-threat-defense/artex-defense/blob/main/README.md#quick-start)" in rendered
    assert "[Missing](../does_not_exist.md)" in rendered
    assert "[Escape](../../../../etc/passwd)" in rendered


def test_nested_doc_preserves_internal_docs_links_and_rewrites_repo_links() -> None:
    hooks = _load_hooks_module()
    md = "Internal [Roadmap](../ROADMAP.md) vs Repo [Rules](../../rules/sigma/).\n"
    rendered = hooks.on_page_markdown(
        md, _fake_page("intel_corpus/artex_public_advisories_2026_11.md"), None, None
    )
    assert "[Roadmap](../ROADMAP.md)" in rendered
    assert "[Rules](https://github.com/agentic-threat-defense/artex-defense/tree/main/rules/sigma/)" in rendered


def test_converts_top_level_and_nested_gfm_alerts_but_ignores_fenced_code() -> None:
    hooks = _load_hooks_module()
    md = (
        "> [!NOTE]\n"
        "> See [Sigma](../rules/sigma/).\n\n"
        "* Item\n"
        "  * > [!CAUTION]\n"
        "    > Strictly defensive.\n\n"
        "```markdown\n"
        "> [!WARNING]\n"
        "> [Sigma](../rules/sigma/)\n"
        "```\n"
    )
    rendered = hooks.on_page_markdown(md, _fake_page("aof_defensive_guidance.md"), None, None)
    assert '!!! note "Note"\n\n    See [Sigma](https://github.com/agentic-threat-defense/artex-defense/tree/main/rules/sigma/).' in rendered
    assert '    !!! danger "Caution"\n\n        Strictly defensive.' in rendered
    assert "```markdown\n> [!WARNING]\n> [Sigma](../rules/sigma/)\n```" in rendered
