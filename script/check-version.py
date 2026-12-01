#!/usr/bin/env python3
"""Guard: the built site never shows a stale version literal.

Run against a BUILT site directory (Jekyll's _site), e.g. in CI after
`jekyll build`:

    python script/check-version.py _site

It enforces two invariants, using _data/releases.yml as the source of truth for
the version set and for "the current release" (the newest published FINAL
release with downloads — the rule shared by _includes/current-release.html,
the home page hero, the download page, and releases/latest.json):

  1. AGREEMENT. The version printed on the built front page (index.html hero)
     equals the "version" in the built releases/latest.json feed. (When no final
     release exists, the hero prints no version and the feed serves its
     pre-release fallback; the hero must then be version-free.)

  2. NO STRAY LITERAL. No built page — other than the changelog (release
     history) and the plugins page (each plugin's own minimum-version field) —
     contains the literal of ANY version listed in _data/releases.yml except the
     current one shown through the shared definition. The download page, the
     catalog and the update feed are generated from release / catalog data, so
     they are checked only for agreement, not scanned for literals.

Exits non-zero on any violation. Standard library only; reads _data/releases.yml
with a tiny YAML-subset parser so CI needs no extra install for this step.
"""
from __future__ import annotations

import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RELEASES = ROOT / "_data" / "releases.yml"

# Built pages that legitimately render version data and so are NOT scanned for
# stray literals (they are still covered by the agreement check where relevant):
#   changelog.html  — release history (every past version)
#   plugins.html    — each plugin's "Needs vizi >= X" minimum, from the catalog
#   download.html   — current release + optional beta, all derived from the data
#   plugins/catalog.json, releases/latest.json — generated feeds
DERIVED_PAGES = {
    "changelog.html", "plugins.html", "download.html",
    "plugins/catalog.json", "releases/latest.json",
}


def load_releases() -> list[dict]:
    """Parse the `releases:` list of _data/releases.yml well enough to get each
    entry's version, prerelease flag and whether it has a windows download.
    (A deliberately small parser — no PyYAML dependency for the guard.)"""
    rels: list[dict] = []
    cur: dict | None = None
    in_releases = False
    in_downloads = False
    for raw in RELEASES.read_text().splitlines():
        if raw.lstrip().startswith("#"):
            continue
        if re.match(r"^releases:\s*$", raw):
            in_releases = True
            continue
        if not in_releases:
            continue
        m = re.match(r"^  - version:\s*(.+?)\s*$", raw)
        if m:
            cur = {"version": m.group(1).strip().strip('"\''),
                   "prerelease": False, "win": False}
            rels.append(cur)
            in_downloads = False
            continue
        if cur is None:
            continue
        if re.match(r"^    prerelease:\s*true\s*$", raw):
            cur["prerelease"] = True
        elif re.match(r"^    downloads:\s*$", raw):
            in_downloads = True
        elif in_downloads and re.match(r"^      windows:\s*\S", raw):
            cur["win"] = True
        elif re.match(r"^    \w", raw):
            in_downloads = False
    return rels


def current_version(rels: list[dict]) -> str | None:
    """The shared rule: newest published FINAL release that has downloads."""
    for r in rels:
        if not r["prerelease"] and r["win"]:
            return r["version"]
    return None


def token_re(version: str) -> re.Pattern:
    """Match `version` as a whole token: not glued to a word char or dot, so
    '1.0.0' does not match inside '1.0.0b1' or '11.0.0'."""
    return re.compile(r"(?<![\w.])" + re.escape(version) + r"(?![\w.])")


def hero_version(index_html: str) -> str | None:
    """The version the hero line prints, or None if it prints none."""
    m = re.search(r'class="hero-meta".*?</p>', index_html, re.S)
    block = m.group(0) if m else index_html
    m = re.search(r"vizi\s+([0-9][0-9A-Za-z.]*)", block)
    return m.group(1) if m else None


def main(argv: list[str]) -> int:
    site = Path(argv[1]) if len(argv) > 1 else ROOT / "_site"
    if not site.is_dir():
        print(f"check-version: no built site at {site} — run `jekyll build -d {site}` first",
              file=sys.stderr)
        return 2

    rels = load_releases()
    versions = [r["version"] for r in rels]
    current = current_version(rels)
    fails: list[str] = []
    print(f"releases in _data: {versions}")
    print(f"current (newest published final with downloads): {current or '(none)'}")

    # --- feed ---
    feed_path = site / "releases" / "latest.json"
    feed_version = None
    if feed_path.is_file():
        txt = feed_path.read_text().strip()
        try:
            feed_version = (json.loads(txt) or {}).get("version") if txt else None
        except json.JSONDecodeError:
            fails.append(f"{feed_path} is not valid JSON")
    else:
        fails.append(f"missing built feed {feed_path}")
    print(f"releases/latest.json version: {feed_version or '(none / empty feed)'}")

    if current is not None and feed_version != current:
        fails.append(f"feed version {feed_version!r} != current final {current!r} "
                     f"(feed and the shared definition disagree)")

    # --- front page agreement ---
    index_path = site / "index.html"
    hv = None
    if index_path.is_file():
        index_html = index_path.read_text()
        hv = hero_version(index_html)
        print(f"front page hero version: {hv or '(none printed)'}")
        if current is not None:
            if hv != feed_version:
                fails.append(f"front page shows {hv!r} but the feed serves "
                             f"{feed_version!r} — they must match")
        elif hv is not None:
            fails.append(f"no published final release, yet the front page prints a "
                         f"version ({hv!r}); it must stay version-free")
        # Hero-meta line shape: one whitespace gap between the dot and the text,
        # so the dot never butts up against "vizi"/"Linux". (A trimming Liquid
        # tag between them once ate this space; this keeps the look fixed.)
        gap = re.search(r'<span class="dot"></span>(\s*)(\S)', index_html)
        if gap is None:
            fails.append('hero-meta: could not find `<span class="dot"></span>` '
                         "followed by text on the front page")
        elif gap.group(1) == "":
            fails.append("hero-meta: the dot is glued to the text "
                         f"(`</span>{gap.group(2)}`…) — keep one space between the "
                         "dot and the text")
        else:
            print("hero-meta shape: dot, whitespace, text — OK")
    else:
        fails.append(f"missing built page {index_path}")

    # --- stray-literal scan ---
    scanned = []
    for path in sorted(site.rglob("*")):
        if not path.is_file() or path.suffix.lower() not in {".html", ".json", ".xml", ".txt"}:
            continue
        rel = path.relative_to(site).as_posix()
        if rel in DERIVED_PAGES:
            continue
        scanned.append(rel)
        text = path.read_text(errors="replace")
        for v in versions:
            if v == current:
                continue
            if token_re(v).search(text):
                fails.append(f"{rel} contains stale version literal {v!r} "
                             f"(only the current release {current!r} may appear, "
                             f"via the shared definition)")
    print(f"scanned for stray literals: {scanned}")
    print(f"skipped (data-derived): {sorted(DERIVED_PAGES)}")

    if fails:
        print("\nVERSION GUARD FAILED:", file=sys.stderr)
        for f in fails:
            print(f"  - {f}", file=sys.stderr)
        return 1
    print("\nversion guard OK — front page, feed and the shared definition agree; "
          "no stale version literal on any static page.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
