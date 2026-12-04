#!/usr/bin/env python3
"""Verify the accepted-plugin catalog (_data/plugins.yml).

Three uses:

  python script/verify-plugins.py
      Validate the shape of every entry, and for every LIVE (non-pending)
      entry re-download its asset_url, check the byte size and sha256, and
      read the plugin's vizi-plugin.json out of that same zip to check
      min_vizi against the manifest's protocol (engines.vizi) and its
      `extensions` against the manifest's readers. Exits non-zero on any
      problem. Run this when accepting a version, and gate it in CI.

  python script/verify-plugins.py --fetch <asset_url>
      Download one asset and print its sha256 and size, to paste into a new
      entry. (Does not touch the catalog.)

  python script/verify-plugins.py --selftest
      Run the offline unit checks for the extensions logic (normalisation, the
      manifest read, and the accept/reject matrix) and exit. No network, and
      standard library only — CI runs this on every trigger, before anything
      that needs PyYAML or the network.

The catalog check needs PyYAML (`pip install pyyaml`); --fetch and --selftest
use only the standard library. The field contract it enforces is the one frozen
in _data/plugins.yml.

Reader formats — the optional `extensions` field (vizi#1031)
------------------------------------------------------------
A plugin that opens file formats lists their suffixes in `extensions`, copied
from the asset manifest's ``contributions.readers[].extensions`` at acceptance
(the primary list, not ``fallback_extensions``), normalised to lower case with
one leading dot, de-duplicated and sorted. For a live entry the check reads
those suffixes out of the same zip it reads ``engines.vizi`` from and requires
the entry's `extensions` to equal them as a set; a manifest that declares reader
formats while the entry omits `extensions` is an error (acceptance forgot to
copy them). The optional `fallback_extensions` field is checked the same way
against the readers' ``fallback_extensions`` list.

Dry example (the catalog is empty live, so this documents the check):

    entry:    extensions: [".crate"]
    manifest: {"contributions": {"readers":
                [{"id": "crate", "extensions": [".crate"]}]}}

  Accepted — the sets match. Rejected: the entry drops `extensions` while the
  manifest declares ``.crate``; the entry lists [".crate", ".zip"] but the
  manifest has only ``.crate``; the entry lists [".CRATE"] (not lower case).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import urllib.request
import zipfile
from pathlib import Path

# PyYAML is imported lazily in main(), only for the catalog check — so --selftest
# and --fetch stay standard-library only (and runnable in CI before pip install).

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "_data" / "plugins.yml"

REQUIRED_STR = ["id", "name", "summary", "repo", "version", "min_vizi",
                "sdk_version", "asset_url", "sha256", "license"]
# vizi derives the permissions an installed plugin HOLDS from its manifest: the
# ones it declares, plus "view_control" when any panel or tool declares
# view_targets, or any panel declares follow_targets. A catalog entry's
# `permissions` must list exactly these (see held_permissions below), so vizi's
# install question shows every permission the installed plugin holds. This
# mirrors vizi's vizi/plugins/sdk/manifest.py held_permissions() and its catalog
# writer (v1.0.3-staging); keep this rule and HELD_PERMISSIONS order in sync with it.
VIEW_CONTROL = "view_control"
HELD_PERMISSIONS = ("data_access", "contribute_rois", VIEW_CONTROL)  # §5, canonical order
KNOWN_PERMISSIONS = set(HELD_PERMISSIONS)
KNOWN_PLATFORMS = {"linux-x86_64", "macos-arm64", "windows-x86_64"}
# SPDX ids accepted for a plugin's `license` and for a setup download's `license`.
# GPL-2.0-with-classpath-exception is for RUNTIMES (setup_downloads), not plugins.
# Extend the set (reviewed) when a plugin or runtime ships under a new one.
KNOWN_LICENSES = {"Apache-2.0", "MIT", "BSD-3-Clause", "GPL-3.0-only",
                  "GPL-3.0-or-later", "GPL-2.0-with-classpath-exception"}
KNOWN_KEPT = {"plugin", "shared"}  # a setup_downloads item's `kept`
# A manifest's engines.vizi is the plugin PROTOCOL version, not the app version.
# Protocol 1.0 is served by vizi 0.9.0+, but the catalog-aware client (in-app
# install + platform/min_vizi filter) ships in 0.9.5 — so a cataloged protocol-1.0
# plugin must declare an app floor of at least 0.9.5. We CHECK min_vizi against
# this; we do not derive it (protocol version != app version).
APP_FLOOR_FOR_PROTOCOL_1 = (0, 9, 5)
AUTHOR_MAX = 80  # `author` is a single display line; keep it short enough to render
PYTHON_RE = re.compile(r"^3\.[0-9]{1,2}$")  # `python` is a 3.N minor version, e.g. 3.13
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_RE = re.compile(r"^\d+(\.\d+)*[0-9a-z.]*$")
_CHUNK = 1 << 16


def download(url: str, dest: Path) -> tuple[str, int]:
    """Stream url to dest; return (sha256_hex, size_bytes)."""
    h = hashlib.sha256()
    n = 0
    req = urllib.request.Request(url, headers={"User-Agent": "vizi-verify-plugins"})
    with urllib.request.urlopen(req, timeout=120) as r, open(dest, "wb") as f:  # follows redirects
        while chunk := r.read(_CHUNK):
            h.update(chunk)
            f.write(chunk)
            n += len(chunk)
    return h.hexdigest(), n


def version_tuple(s: str) -> tuple[int, ...]:
    """Leading dotted-integer version as a tuple, e.g. '0.9.5' -> (0, 9, 5)."""
    m = re.match(r"\d+(?:\.\d+)*", s or "")
    parts = tuple(int(x) for x in m.group(0).split(".")) if m else ()
    return parts + (0,) * (3 - len(parts)) if len(parts) < 3 else parts


def manifest_engines(zip_path: Path) -> tuple[str | None, str | None]:
    """Return (engines.vizi string, manifest path) from the plugin's
    vizi-plugin.json in the zip, or (None, None) if there isn't one.

    Per the vizi-plugin-sdk release contract, a release asset is one zip that
    unpacks to a single ``<plugin-id>/`` folder holding ``vizi-plugin.json``,
    so the shallowest manifest is the contract-correct one — this is the
    contract, not a guess.
    """
    with zipfile.ZipFile(zip_path) as z:
        cands = [n for n in z.namelist() if n.rsplit("/", 1)[-1] == "vizi-plugin.json"]
        if not cands:
            return None, None
        cands.sort(key=lambda n: (n.count("/"), len(n)))  # shallowest = the <plugin-id>/ root (release contract)
        raw = z.read(cands[0])
    try:
        return (json.loads(raw).get("engines") or {}).get("vizi"), cands[0]
    except (json.JSONDecodeError, AttributeError):
        return "", cands[0]  # present but unreadable


def normalize_ext(s: str) -> str:
    """Normalise a reader suffix the way the SDK manifest schema does (readers
    §3.1): lower case with exactly one leading dot. 'TIF', '.tif' and 'tif' all
    become '.tif'; a compound suffix like '.ome.tif' keeps its inner dot."""
    return "." + s.strip().lower().lstrip(".")


def manifest_reader_extensions(zip_path: Path, key: str = "extensions") -> set[str] | None:
    """Normalised set of the readers' suffixes for `key` — ``extensions`` (each
    reader's PRIMARY list) or ``fallback_extensions`` — from the plugin's
    vizi-plugin.json. Returns the set (empty if no reader declares any for `key`),
    or None when there is no readable manifest (the engines check reports that)."""
    with zipfile.ZipFile(zip_path) as z:
        cands = [n for n in z.namelist() if n.rsplit("/", 1)[-1] == "vizi-plugin.json"]
        if not cands:
            return None
        cands.sort(key=lambda n: (n.count("/"), len(n)))  # shallowest = <plugin-id>/ root
        raw = z.read(cands[0])
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    readers = (data.get("contributions") or {}).get("readers")
    if not isinstance(readers, list):
        return set()
    exts: set[str] = set()
    for r in readers:
        if not isinstance(r, dict):
            continue
        for s in r.get(key) or []:
            if isinstance(s, str) and s.strip().strip("."):
                exts.add(normalize_ext(s))
    return exts


def load_manifest(zip_path: Path) -> dict | None:
    """The plugin's vizi-plugin.json as a dict (the shallowest one, the release
    contract's <plugin-id>/ root), or None when there is no readable manifest."""
    with zipfile.ZipFile(zip_path) as z:
        cands = [n for n in z.namelist() if n.rsplit("/", 1)[-1] == "vizi-plugin.json"]
        if not cands:
            return None
        cands.sort(key=lambda n: (n.count("/"), len(n)))  # shallowest = <plugin-id>/ root
        raw = z.read(cands[0])
    try:
        data = json.loads(raw)
    except (json.JSONDecodeError, ValueError):
        return None
    return data if isinstance(data, dict) else None


def held_permissions(manifest: dict) -> tuple[str, ...]:
    """Every permission the installed plugin HOLDS, in HELD_PERMISSIONS order:
    the ones it declares, plus view_control when any panel or tool declares
    view_targets, or any panel declares follow_targets. A vendored copy of vizi's
    manifest.held_permissions() (vizi/plugins/sdk/manifest.py, v1.0.3-staging) —
    what the host's install question and a catalog entry's `permissions` list."""
    contrib = manifest.get("contributions") or {}
    panels = [x for x in (contrib.get("panels") or []) if isinstance(x, dict)]
    tools = [x for x in (contrib.get("tools") or []) if isinstance(x, dict)]
    view = any(s.get("view_targets") for s in (*panels, *tools)) or any(
        p.get("follow_targets") for p in panels)
    declared = manifest.get("permissions") or []
    return tuple(
        name for name in HELD_PERMISSIONS
        if (view if name == VIEW_CONTROL else name in declared))


def validate_entry(p: dict, errs: list[str]) -> None:
    where = f"plugin '{p.get('id', '?')}'"
    for k in REQUIRED_STR:
        if not isinstance(p.get(k), str) or not p[k].strip():
            errs.append(f"{where}: '{k}' must be a non-empty string")
    if not isinstance(p.get("size"), int) or isinstance(p.get("size"), bool) or p.get("size", 0) <= 0:
        errs.append(f"{where}: 'size' must be a positive integer (bytes)")
    sha = p.get("sha256")
    if isinstance(sha, str) and not SHA256_RE.match(sha):
        errs.append(f"{where}: 'sha256' must be 64 lowercase hex characters")
    for key in ("repo", "asset_url"):
        v = p.get(key)
        if isinstance(v, str) and not v.startswith("https://"):
            errs.append(f"{where}: '{key}' must be an https:// URL")
    mv = p.get("min_vizi")
    if isinstance(mv, str) and not VERSION_RE.match(mv):
        errs.append(f"{where}: 'min_vizi' must look like a version, e.g. 0.9.5")
    lic = p.get("license")
    if isinstance(lic, str) and lic not in KNOWN_LICENSES:
        errs.append(f"{where}: 'license' must be a known SPDX id; got '{lic}'. "
                    f"Allowed: {sorted(KNOWN_LICENSES)}")
    author = p.get("author")
    if author is not None:  # optional; absent means the entry names no author
        if not isinstance(author, str) or not author.strip():
            errs.append(f"{where}: 'author', if present, must be a non-empty string")
        elif "\n" in author or "\r" in author:
            errs.append(f"{where}: 'author' must be a single line (no newlines)")
        elif len(author) > AUTHOR_MAX:
            errs.append(f"{where}: 'author' must be at most {AUTHOR_MAX} characters; got {len(author)}")
    py = p.get("python")
    if py is not None:  # optional; absent means vizi uses the SDK default interpreter
        if not isinstance(py, str) or not PYTHON_RE.match(py):
            errs.append(f"{where}: 'python', if present, must be a '3.N' minor version "
                        f"like '3.13' (^3\\.[0-9]{{1,2}}$); got {py!r}")
    perms = p.get("permissions")
    if not isinstance(perms, list) or not all(isinstance(x, str) for x in perms):
        errs.append(f"{where}: 'permissions' must be a list of strings")
    else:
        for x in perms:
            if x not in KNOWN_PERMISSIONS:
                print(f"  note: {where} declares permission '{x}' not known to this vizi "
                      f"(accepted, grants nothing) — confirm it is intentional")
    plats = p.get("platforms")
    if plats is not None:  # optional; absent means all three
        if not isinstance(plats, list) or not plats or not all(isinstance(x, str) for x in plats):
            errs.append(f"{where}: 'platforms', if present, must be a non-empty list of strings")
        else:
            bad = [x for x in plats if x not in KNOWN_PLATFORMS]
            if bad:
                errs.append(f"{where}: unknown platform(s) {bad}; allowed: {sorted(KNOWN_PLATFORMS)}")
            if len(set(plats)) != len(plats):
                errs.append(f"{where}: duplicate value in 'platforms'")
    exts = p.get("extensions")
    if exts is not None:  # optional; absent or empty means no formats offered on open
        if not isinstance(exts, list) or not exts or not all(isinstance(x, str) for x in exts):
            errs.append(f"{where}: 'extensions', if present, must be a non-empty list of strings")
        else:
            bad = [x for x in exts if not (x.startswith(".") and len(x) > 1 and x == x.lower())]
            if bad:
                errs.append(f"{where}: each extension must be lowercase with a leading dot, "
                            f"e.g. '.czi'; bad: {bad}")
            if len(set(exts)) != len(exts):
                errs.append(f"{where}: duplicate value in 'extensions'")
    fexts = p.get("fallback_extensions")
    if fexts is not None:  # optional; absent means none (same rules as extensions)
        if not isinstance(fexts, list) or not fexts or not all(isinstance(x, str) for x in fexts):
            errs.append(f"{where}: 'fallback_extensions', if present, must be a non-empty list of strings")
        else:
            bad = [x for x in fexts if not (x.startswith(".") and len(x) > 1 and x == x.lower())]
            if bad:
                errs.append(f"{where}: each fallback extension must be lowercase with a leading dot, "
                            f"e.g. '.h5'; bad: {bad}")
            if len(set(fexts)) != len(fexts):
                errs.append(f"{where}: duplicate value in 'fallback_extensions'")
    sd = p.get("setup_downloads")
    if sd is not None:  # optional; absent means Python and its packages only
        if not isinstance(sd, list) or not sd:
            errs.append(f"{where}: 'setup_downloads', if present, must be a non-empty list")
        else:
            if len(sd) > 16:
                errs.append(f"{where}: 'setup_downloads' has {len(sd)} items; the host drops a list "
                            f"longer than 16 items, so at most 16 are allowed")
            for i, item in enumerate(sd):
                w = f"{where}: setup_downloads[{i}]"
                if not isinstance(item, dict):
                    errs.append(f"{w} must be a mapping")
                    continue
                nm = item.get("name")
                if not isinstance(nm, str) or not nm.strip():
                    errs.append(f"{w}: 'name' must be a non-empty string")
                sz = item.get("size")
                if not isinstance(sz, int) or isinstance(sz, bool) or sz <= 0:
                    errs.append(f"{w}: 'size' must be a positive integer (bytes)")
                if item.get("kept") not in KNOWN_KEPT:
                    errs.append(f"{w}: 'kept' must be one of {sorted(KNOWN_KEPT)}")
                dl_lic = item.get("license")
                if not isinstance(dl_lic, str) or dl_lic not in KNOWN_LICENSES:
                    errs.append(f"{w}: 'license' must be a known SPDX id; allowed {sorted(KNOWN_LICENSES)}")
    repl = p.get("replaces")
    if repl is not None:  # optional; absent means the entry renames nothing
        if not isinstance(repl, list) or not repl:
            errs.append(f"{where}: 'replaces', if present, must be a non-empty list of plugin ids")
        else:
            bad = [x for x in repl if not (isinstance(x, str) and x.strip())]
            if bad:
                errs.append(f"{where}: each id in 'replaces' must be a non-empty string (like 'id'); bad: {bad}")
            if len(set(repl)) != len(repl):
                errs.append(f"{where}: duplicate id in 'replaces'")
            if p.get("id") in repl:
                errs.append(f"{where}: 'replaces' must not list the entry's own id")
    if "pending" in p and not isinstance(p["pending"], bool):
        errs.append(f"{where}: 'pending' must be true/false if present")


def check_min_vizi_vs_manifest(p: dict, zip_path: Path, errs: list[str]) -> None:
    """Read engines.vizi from the asset's manifest and check min_vizi against it."""
    where = f"plugin '{p.get('id', '?')}'"
    engines, path = manifest_engines(zip_path)
    if engines is None:
        errs.append(f"{where}: no vizi-plugin.json found in the asset — cannot check engines.vizi")
        return
    if not engines:
        errs.append(f"{where}: vizi-plugin.json in the asset has no readable engines.vizi")
        return
    proto = version_tuple(engines)  # protocol major.minor
    print(f"  {p.get('id')}: manifest engines.vizi = {engines} (from {path})")
    mv = p.get("min_vizi")
    if not isinstance(mv, str):
        return  # already reported as a missing required field
    if proto[:1] == (1,):  # protocol 1.x (the only protocol today is 1.0)
        if version_tuple(mv) < APP_FLOOR_FOR_PROTOCOL_1:
            floor = ".".join(map(str, APP_FLOOR_FOR_PROTOCOL_1))
            errs.append(f"{where}: manifest declares protocol {engines}, so min_vizi must be "
                        f">= {floor} (the catalog-aware client floor); got {mv}")
    else:
        print(f"  {p.get('id')}: note — no app-version floor rule defined for protocol {engines}; "
              f"min_vizi {mv} accepted as-is")


def check_reader_suffixes_vs_manifest(p: dict, zip_path: Path, errs: list[str], *,
                                      field: str, manifest_key: str, label: str) -> None:
    """Require the entry's `field` to equal the asset's declared reader
    `manifest_key` suffixes (contributions.readers[].<manifest_key>), as a set.
    Used for `extensions` (primaries) and `fallback_extensions`, identically."""
    where = f"plugin '{p.get('id', '?')}'"
    declared = manifest_reader_extensions(zip_path, manifest_key)
    if declared is None:
        return  # no readable manifest — the engines check reports that
    cat = p.get(field)
    if cat is None:
        if declared:
            errs.append(f"{where}: the asset's manifest declares {label} "
                        f"{sorted(declared)} but the entry has no '{field}' "
                        f"(copy them from the manifest at acceptance)")
        return
    if not isinstance(cat, list):
        return  # shape already reported by validate_entry
    catset = {x for x in cat if isinstance(x, str)}
    if catset == declared:
        print(f"  {p.get('id')}: {field} match manifest ({sorted(declared) or 'none'})")
        return
    bits = []
    extra = sorted(catset - declared)
    missing = sorted(declared - catset)
    if extra:
        bits.append(f"in entry but not the manifest: {extra}")
    if missing:
        bits.append(f"in the manifest but not the entry: {missing}")
    errs.append(f"{where}: '{field}' does not match the asset's {label} "
                f"(entry {sorted(catset)} vs manifest {sorted(declared)}; {'; '.join(bits)})")


def check_permissions_vs_manifest(p: dict, zip_path: Path, errs: list[str]) -> None:
    """Require the entry's `permissions` to equal every permission the plugin
    HOLDS (held_permissions). Acceptance that copies only the manifest's declared
    `permissions` misses view_control for a plugin whose panels/tools move or
    follow the view; this catches that drift so the catalog matches the install."""
    where = f"plugin '{p.get('id', '?')}'"
    manifest = load_manifest(zip_path)
    if manifest is None:
        return  # no readable manifest — the engines check reports that
    held = held_permissions(manifest)
    cat = p.get("permissions")
    if not isinstance(cat, list):
        return  # shape already reported by validate_entry
    catset = {x for x in cat if isinstance(x, str)}
    if catset == set(held):
        print(f"  {p.get('id')}: permissions match held ({list(held) or 'none'})")
        return
    bits = []
    missing = [x for x in held if x not in catset]
    extra = sorted(catset - set(held))
    if missing:
        bits.append(f"holds but not listed: {missing}")
    if extra:
        bits.append(f"listed but not held: {extra}")
    errs.append(f"{where}: 'permissions' {sorted(catset)} do not match the permissions "
                f"the plugin holds {list(held)} (declared + view_control from view/follow "
                f"targets); {'; '.join(bits)}")


def check_replaces_catalog(plugins: list, errs: list[str]) -> None:
    """Catalog-level `replaces` checks across all entries: a replaced id must not
    also be a live entry's id (the old entry is dropped, not kept), and no two
    entries may list the same replaced id."""
    ids = {p.get("id") for p in plugins if isinstance(p, dict)}
    replaced_by: dict[str, list] = {}
    for p in plugins:
        if not isinstance(p, dict):
            continue
        for rid in p.get("replaces") or []:
            if isinstance(rid, str):
                replaced_by.setdefault(rid, []).append(p.get("id"))
    for rid, by in sorted(replaced_by.items()):
        if rid in ids:
            errs.append(f"'replaces' lists '{rid}', which is still a live entry's id — "
                        f"the replaced entry must be removed from the catalog")
        if len(by) > 1:
            errs.append(f"replaced id '{rid}' is listed by more than one entry: {sorted(by)}")


def selftest() -> int:
    """Offline checks for the `extensions` logic — no network, stdlib only.

    Covers suffix normalisation, reading reader extensions out of a crafted zip
    (fallback_extensions and a deeper manifest both excluded, mixed case
    de-duplicated), and the accept/reject matrix against a fully-valid entry so
    only extension problems surface."""
    failures: list[str] = []

    def check(name: str, ok: bool) -> None:
        print(f"  {'ok  ' if ok else 'FAIL'} {name}")
        if not ok:
            failures.append(name)

    for raw, want in [("TIF", ".tif"), (".tif", ".tif"), ("tif", ".tif"),
                      (".ome.tif", ".ome.tif"), ("  .CZI ", ".czi"), ("..x", ".x")]:
        check(f"normalize_ext({raw!r}) == {want!r}", normalize_ext(raw) == want)

    with tempfile.TemporaryDirectory() as td:
        zpath = Path(td) / "plugin.zip"
        manifest = {"contributions": {"readers": [
            {"id": "a", "extensions": [".czi", "CZI"]},
            {"id": "b", "extensions": [".lif"], "fallback_extensions": [".h5"]},
        ]}}
        with zipfile.ZipFile(zpath, "w") as z:
            z.writestr("myplugin/vizi-plugin.json", json.dumps(manifest))
            z.writestr("myplugin/nested/vizi-plugin.json", json.dumps(
                {"contributions": {"readers": [{"id": "x", "extensions": [".deep"]}]}}))
        check("manifest read = {.czi,.lif} (fallback + deeper manifest excluded, "
              "mixed case de-duplicated)", manifest_reader_extensions(zpath) == {".czi", ".lif"})
        check("fallback read = {.h5}",
              manifest_reader_extensions(zpath, "fallback_extensions") == {".h5"})

        znone = Path(td) / "noreaders.zip"
        with zipfile.ZipFile(znone, "w") as z:
            z.writestr("p/vizi-plugin.json", json.dumps({"contributions": {"commands": []}}))
        check("no readers -> empty set", manifest_reader_extensions(znone) == set())

        base = {"id": "org.example.p", "name": "P", "summary": "s",
                "repo": "https://example.com/p", "version": "1.0.0", "min_vizi": "0.9.5",
                "sdk_version": "1.0.0", "asset_url": "https://example.com/p.zip",
                "size": 10, "sha256": "a" * 64, "permissions": [], "license": "Apache-2.0"}

        def errs_for(*, extensions="\0absent"):
            entry = dict(base)
            if extensions != "\0absent":
                entry["extensions"] = extensions
            out: list[str] = []
            validate_entry(entry, out)
            check_reader_suffixes_vs_manifest(entry, zpath, out, field="extensions",
                                              manifest_key="extensions", label="reader formats")
            return out

        def fb_errs(*, fallback="\0absent"):
            entry = dict(base)
            entry["extensions"] = [".czi", ".lif"]  # valid primaries; only fallback under test
            if fallback != "\0absent":
                entry["fallback_extensions"] = fallback
            out: list[str] = []
            validate_entry(entry, out)
            check_reader_suffixes_vs_manifest(entry, zpath, out, field="fallback_extensions",
                                              manifest_key="fallback_extensions", label="fallback reader formats")
            return out

        check("match accepts", errs_for(extensions=[".czi", ".lif"]) == [])
        check("missing field rejected",
              any("has no 'extensions'" in e for e in errs_for()))
        check("superset rejected",
              any("does not match" in e and ".zip" in e for e in errs_for(extensions=[".czi", ".lif", ".zip"])))
        check("uppercase rejected",
              any("lowercase with a leading dot" in e for e in errs_for(extensions=[".CZI", ".lif"])))
        check("no-dot rejected",
              any("lowercase with a leading dot" in e for e in errs_for(extensions=["czi"])))
        check("duplicate rejected",
              any("duplicate value in 'extensions'" in e for e in errs_for(extensions=[".czi", ".czi", ".lif"])))
        check("empty list rejected",
              any("non-empty list" in e for e in errs_for(extensions=[])))
        check("fallback present matches", fb_errs(fallback=[".h5"]) == [])
        check("fallback absent rejected",
              any("has no 'fallback_extensions'" in e for e in fb_errs()))
        check("fallback mismatch rejected",
              any("does not match" in e and ".zip" in e for e in fb_errs(fallback=[".h5", ".zip"])))
        check("fallback empty list rejected",
              any("non-empty list" in e for e in fb_errs(fallback=[])))

        def rp_errs(*, replaces="\0absent", entry_id="org.example.p"):
            entry = dict(base); entry["id"] = entry_id
            if replaces != "\0absent":
                entry["replaces"] = replaces
            out: list[str] = []
            validate_entry(entry, out)
            return [e for e in out if "replaces" in e]

        def cat_errs(plugins):
            out: list[str] = []
            check_replaces_catalog(plugins, out)
            return out

        check("replaces valid accepts", rp_errs(replaces=["org.old.a"]) == [])
        check("replaces wrong type rejected",
              any("must be a non-empty list of plugin ids" in e for e in rp_errs(replaces="org.old.a")))
        check("replaces malformed id rejected",
              any("must be a non-empty string" in e for e in rp_errs(replaces=["", "org.x"])))
        check("replaces duplicate rejected",
              any("duplicate id in 'replaces'" in e for e in rp_errs(replaces=["org.a", "org.a"])))
        check("replaces own id rejected",
              any("own id" in e for e in rp_errs(replaces=["org.example.p"])))
        check("replaces empty list rejected",
              any("must be a non-empty list of plugin ids" in e for e in rp_errs(replaces=[])))
        check("replaced id that is still a live entry rejected",
              any("still a live entry" in e for e in
                  cat_errs([{"id": "org.new.a", "replaces": ["org.old.b"]}, {"id": "org.old.b"}])))
        check("same replaced id in two entries rejected",
              any("more than one entry" in e for e in
                  cat_errs([{"id": "org.a", "replaces": ["org.x"]}, {"id": "org.b", "replaces": ["org.x"]}])))
        check("clean rename accepts",
              cat_errs([{"id": "org.new.a", "replaces": ["org.old.a"]}, {"id": "org.b"}]) == [])

        def au_errs(*, author="\0absent"):
            entry = dict(base)
            if author != "\0absent":
                entry["author"] = author
            out: list[str] = []
            validate_entry(entry, out)
            return [e for e in out if "'author'" in e]

        check("author valid accepts", au_errs(author="FOCO Lab") == [])
        check("author absent accepts", au_errs() == [])
        check("author empty rejected",
              any("non-empty string" in e for e in au_errs(author="   ")))
        check("author wrong type rejected",
              any("non-empty string" in e for e in au_errs(author=123)))
        check("author newline rejected",
              any("single line" in e for e in au_errs(author="Foo\nBar")))
        check("author at 80 chars accepted", au_errs(author="x" * 80) == [])
        check("author over 80 chars rejected",
              any("at most 80" in e for e in au_errs(author="x" * 81)))

        def py_errs(*, python="\0absent"):
            entry = dict(base)
            if python != "\0absent":
                entry["python"] = python
            out: list[str] = []
            validate_entry(entry, out)
            return [e for e in out if "'python'" in e]

        check("python valid accepts", py_errs(python="3.13") == [])
        check("python absent accepts", py_errs() == [])
        check("python one-digit minor accepts", py_errs(python="3.9") == [])
        check("python with patch rejected",
              any("3.N" in e for e in py_errs(python="3.13.5")))
        check("python wrong major rejected",
              any("3.N" in e for e in py_errs(python="2.7")))
        check("python non-string rejected",
              any("3.N" in e for e in py_errs(python=3.13)))
        check("python empty rejected",
              any("3.N" in e for e in py_errs(python="")))

        sd_ok = {"name": "R", "version": "1", "size": 1, "source": "s", "license": "MIT", "kept": "plugin"}
        def sd_errs(items):
            entry = dict(base); entry["setup_downloads"] = items
            out: list[str] = []
            validate_entry(entry, out)
            return [e for e in out if "setup_downloads" in e]
        check("setup_downloads 16 items accepted", sd_errs([dict(sd_ok) for _ in range(16)]) == [])
        check("setup_downloads over 16 rejected",
              any("longer than 16" in e for e in sd_errs([dict(sd_ok) for _ in range(17)])))
        check("setup_downloads bad item rejected",
              any("'kept'" in e for e in sd_errs([{**sd_ok, "kept": "nowhere"}])))

        # held_permissions — vizi's rule: declared + view_control from view/follow targets.
        check("held: declared only, no view",
              held_permissions({"permissions": ["data_access"]}) == ("data_access",))
        check("held: panel view_targets -> view_control",
              held_permissions({"permissions": ["data_access"],
                                "contributions": {"panels": [{"view_targets": ["t"]}]}})
              == ("data_access", "view_control"))
        check("held: tool view_targets -> view_control",
              held_permissions({"contributions": {"tools": [{"view_targets": ["t"]}]}})
              == ("view_control",))
        check("held: panel follow_targets -> view_control",
              held_permissions({"contributions": {"panels": [{"follow_targets": ["x"]}]}})
              == ("view_control",))
        check("held: empty view/follow -> no view_control",
              held_permissions({"permissions": ["contribute_rois"],
                                "contributions": {"panels": [{"view_targets": []}]}})
              == ("contribute_rois",))
        check("held: canonical order data_access, contribute_rois, view_control",
              held_permissions({"permissions": ["contribute_rois", "data_access"],
                                "contributions": {"panels": [{"view_targets": ["t"]}]}})
              == ("data_access", "contribute_rois", "view_control"))

        def perm_errs(entry_perms, manifest):
            entry = dict(base); entry["permissions"] = entry_perms
            out: list[str] = []
            import tempfile as _tf, zipfile as _zf
            with _tf.TemporaryDirectory() as _td:
                zp = Path(_td) / "p.zip"
                with _zf.ZipFile(zp, "w") as z:
                    z.writestr("p/vizi-plugin.json", json.dumps(manifest))
                check_permissions_vs_manifest(entry, zp, out)
            return out
        view_mf = {"permissions": ["data_access"],
                   "contributions": {"panels": [{"view_targets": ["t"]}]}}
        check("permissions match held accepts",
              perm_errs(["data_access", "view_control"], view_mf) == [])
        check("permissions missing view_control rejected",
              any("holds but not listed: ['view_control']" in e
                  for e in perm_errs(["data_access"], view_mf)))
        check("permissions with extra not-held rejected",
              any("listed but not held" in e
                  for e in perm_errs(["data_access", "view_control", "contribute_rois"], view_mf)))

    if failures:
        print(f"\nSELFTEST FAILED: {len(failures)} case(s)", file=sys.stderr)
        return 1
    print("\nselftest OK")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description="Verify the vizi plugin catalog.")
    ap.add_argument("--fetch", metavar="URL", help="download one asset; print its sha256 and size")
    ap.add_argument("--selftest", action="store_true",
                    help="run offline unit checks (no network, stdlib only) and exit")
    args = ap.parse_args()

    if args.selftest:
        return selftest()

    if args.fetch:
        with tempfile.NamedTemporaryFile(delete=True) as tf:
            try:
                sha, size = download(args.fetch, Path(tf.name))
            except Exception as e:  # noqa: BLE001 — report any network/HTTP failure plainly
                return _fail(f"fetch failed: {e}")
            print(f"sha256: {sha}")
            print(f"size:   {size}")
        return 0

    try:
        import yaml
    except ImportError:
        return _fail("the catalog check needs PyYAML — `pip install pyyaml`")
    data = yaml.safe_load(DATA.read_text())
    errs: list[str] = []
    if not isinstance(data, dict):
        return _fail(f"{DATA.name}: top level must be a mapping")
    if not isinstance(data.get("schema"), int) or isinstance(data.get("schema"), bool):
        errs.append("top-level 'schema' must be an integer")
    plugins = data.get("plugins")
    if not isinstance(plugins, list):
        errs.append("top-level 'plugins' must be a list")
        plugins = []

    ids = set()
    checked = live = 0
    for p in plugins:
        if not isinstance(p, dict):
            errs.append(f"each plugin must be a mapping; got {type(p).__name__}")
            continue
        validate_entry(p, errs)
        pid = p.get("id")
        if pid in ids:
            errs.append(f"duplicate id '{pid}'")
        ids.add(pid)

        if p.get("pending"):
            print(f"  {pid}: PENDING — shape checked; asset not fetched")
            continue
        live += 1
        with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tf:
            tmp = Path(tf.name)
        try:
            sha, size = download(p["asset_url"], tmp)
            checked += 1
            if size != p.get("size"):
                errs.append(f"plugin '{pid}': size {size} != declared {p.get('size')}")
            if sha != p.get("sha256"):
                errs.append(f"plugin '{pid}': sha256 {sha} != declared {p.get('sha256')}")
            if size == p.get("size") and sha == p.get("sha256"):
                print(f"  {pid}: OK — {size} bytes, sha256 {sha[:12]}…")
            check_min_vizi_vs_manifest(p, tmp, errs)
            check_reader_suffixes_vs_manifest(p, tmp, errs, field="extensions",
                                              manifest_key="extensions", label="reader formats")
            check_reader_suffixes_vs_manifest(p, tmp, errs, field="fallback_extensions",
                                              manifest_key="fallback_extensions", label="fallback reader formats")
            check_permissions_vs_manifest(p, tmp, errs)
        except Exception as e:  # noqa: BLE001
            errs.append(f"plugin '{pid}': could not fetch/read asset_url: {e}")
        finally:
            tmp.unlink(missing_ok=True)

    check_replaces_catalog(plugins, errs)

    if errs:
        print("\nFAILED:", file=sys.stderr)
        for e in errs:
            print(f"  - {e}", file=sys.stderr)
        return 1
    print(f"\nOK — {len(plugins)} entr{'y' if len(plugins)==1 else 'ies'} "
          f"({live} live, {checked} asset(s) verified).")
    return 0


def _fail(msg: str) -> int:
    print(f"verify-plugins: {msg}", file=sys.stderr)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
