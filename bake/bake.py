#!/usr/bin/env python3
"""
Bake Splunk symbol bundles for the Splunk Heap Analyzer.

For each Splunk version we:
  1. fetch the official tarball and extract only bin/splunkd  (cached, not shipped)
  2. read the dynamic function symbols (.dynsym, the binary is stripped of .symtab)
  3. demangle them with c++filt
  4. write a compact JS bundle  data/symbols/<version>.js
     and update                 data/manifest.js

Symbol bundles are what the browser needs to turn
`splunkd!+0x668d8de` into `WritableJournalSliceDirectoryCompressThread::main`.
They are ~50x smaller than the full binaries, which is what makes the site hostable.

Usage:
  # bake one version that is already in the cache
  bake.py symbols 10.4.0

  # import an existing splunkd binary into the cache, then bake
  bake.py import 10.4.0 /path/to/splunkd
  bake.py symbols 10.4.0

  # fetch + bake (downloads the tarball)
  bake.py fetch 10.2.0
  bake.py bake 10.2.0        # fetch if needed, then symbols

  # bake everything listed in versions.json
  bake.py all
"""
from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import tarfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
CACHE = os.path.join(HERE, "cache")
SITE = ROOT                      # app lives at the repo root (GitHub Pages serves it)
SYMDIR = os.path.join(SITE, "data", "symbols")
MANIFEST = os.path.join(SITE, "data", "manifest.js")
VERSIONS_JSON = os.path.join(HERE, "versions.json")

try:
    from elftools.elf.elffile import ELFFile
except ImportError:
    print("missing pyelftools: run  .venv/bin/python -m pip install pyelftools", file=sys.stderr)
    raise


def load_versions():
    with open(VERSIONS_JSON) as fh:
        data = json.load(fh)
    return {v["version"]: v for v in data["versions"]}


def tarball_url(meta):
    if meta.get("url"):
        return meta["url"]
    v, b = meta["version"], meta["build"]
    return f"https://download.splunk.com/products/splunk/releases/{v}/linux/splunk-{v}-{b}-linux-amd64.tgz"


def cache_path(version):
    d = os.path.join(CACHE, version)
    os.makedirs(d, exist_ok=True)
    return os.path.join(d, "splunkd")


def import_binary(version, path):
    dst = cache_path(version)
    subprocess.run(["cp", "-f", path, dst], check=True)
    os.chmod(dst, 0o755)
    print(f"imported {path} -> {dst} ({os.path.getsize(dst):,} bytes)")


def fetch(meta):
    version = meta["version"]
    dst = cache_path(version)
    if os.path.exists(dst) and os.path.getsize(dst) > 1_000_000:
        print(f"[{version}] cache hit: {dst}")
        return dst
    url = tarball_url(meta)
    print(f"[{version}] downloading {url}")
    with tempfile.NamedTemporaryFile(suffix=".tgz", delete=False, dir=CACHE) as tmp:
        tpath = tmp.name
    try:
        subprocess.run(["curl", "-fL", "-sS", "--retry", "3", "-o", tpath, url], check=True)
        print(f"[{version}] extracting bin/splunkd ...")
        with tarfile.open(tpath, "r:gz") as tf:
            member = None
            for m in tf.getmembers():
                if m.name.endswith("bin/splunkd") and m.isfile():
                    member = m
                    break
            if member is None:
                raise SystemExit(f"[{version}] bin/splunkd not found in tarball")
            src = tf.extractfile(member)
            with open(dst, "wb") as out:
                while True:
                    chunk = src.read(1 << 20)
                    if not chunk:
                        break
                    out.write(chunk)
        os.chmod(dst, 0o755)
        print(f"[{version}] extracted {dst} ({os.path.getsize(dst):,} bytes)")
    finally:
        try:
            os.unlink(tpath)
        except OSError:
            pass
    return dst


def read_dynsym(binary):
    """Yield (value, mangled_name) for defined STT_FUNC symbols, sorted by value."""
    syms = []
    with open(binary, "rb") as fh:
        elf = ELFFile(fh)
        sec = elf.get_section_by_name(".dynsym") or elf.get_section_by_name(".symtab")
        if sec is None:
            raise SystemExit("no symbol table in binary")
        for s in sec.iter_symbols():
            if s["st_info"]["type"] != "STT_FUNC":
                continue
            v = s["st_value"]
            if not v:
                continue
            name = s.name
            if not name or name.startswith("$"):
                continue
            syms.append((v, name))
    syms.sort(key=lambda x: x[0])
    # collapse duplicate addresses (keep the first)
    out = []
    last = None
    for v, n in syms:
        if v == last:
            continue
        out.append((v, n))
        last = v
    return out


def demangle(names):
    uniq = list(dict.fromkeys(names))
    proc = subprocess.run(
        ["c++filt", "-n"], input="\n".join(uniq), capture_output=True, text=True
    )
    dem = proc.stdout.splitlines()
    if len(dem) != len(uniq):
        return {n: n for n in uniq}
    return dict(zip(uniq, dem))


def js_escape(s):
    # Escape for embedding inside a double-quoted JS string literal.
    # Newlines/tabs MUST survive as escape sequences (they are our separators).
    return (s.replace("\\", "\\\\")
             .replace('"', '\\"')
             .replace("\r", "\\r")
             .replace("\n", "\\n")
             .replace("\t", "\\t"))


def bake_symbols(meta):
    version = meta["version"]
    binary = cache_path(version)
    if not os.path.exists(binary):
        raise SystemExit(f"[{version}] no cached binary. run `bake.py fetch {version}` or import.")
    print(f"[{version}] reading symbols ...")
    syms = read_dynsym(binary)
    print(f"[{version}] {len(syms):,} function symbols; demangling ...")
    dem = demangle([n for _, n in syms])
    os.makedirs(SYMDIR, exist_ok=True)
    out = os.path.join(SYMDIR, f"{version}.js")
    parts = []
    for v, n in syms:
        parts.append(f"{v:x}\t{js_escape(dem.get(n, n))}")
    body = "\n".join(parts)
    with open(out, "w") as fh:
        fh.write(
            "window.SHA_SYMBOLS=window.SHA_SYMBOLS||{};"
            f'window.SHA_SYMBOLS["{version}"]='
            f'{{build:"{meta.get("build","")}",count:{len(syms)},sym:"'
            + js_escape(body)
            + '"};\n'
        )
    size = os.path.getsize(out)
    print(f"[{version}] wrote {out} ({size/1e6:.1f} MB, {len(syms):,} symbols)")
    return {"version": version, "build": meta.get("build", ""),
            "file": f"data/symbols/{version}.js", "count": len(syms),
            "bytes": size}


def read_manifest():
    if not os.path.exists(MANIFEST):
        return []
    txt = open(MANIFEST).read()
    m = re.search(r"\[(.*)\]", txt, re.S)
    if not m:
        return []
    try:
        return json.loads("[" + m.group(1) + "]")
    except json.JSONDecodeError:
        return []


def write_manifest(entries):
    # keep only fields the site needs
    clean = [
        {"version": e["version"], "build": e.get("build", ""),
         "file": e["file"], "count": e.get("count", 0)}
        for e in entries
    ]
    clean.sort(key=lambda e: [int(x) if x.isdigit() else x for x in re.split(r"[.\-]", e["version"])])
    os.makedirs(os.path.dirname(MANIFEST), exist_ok=True)
    with open(MANIFEST, "w") as fh:
        fh.write("window.SHA_VERSIONS=")
        fh.write(json.dumps(clean, indent=2))
        fh.write(";\n")
    print(f"manifest: {len(clean)} version(s) -> {MANIFEST}")


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("fetch"); p.add_argument("version")
    p = sub.add_parser("symbols"); p.add_argument("version")
    p = sub.add_parser("import"); p.add_argument("version"); p.add_argument("path")
    p = sub.add_parser("bake"); p.add_argument("version")
    sub.add_parser("all")
    sub.add_parser("list")

    args = ap.parse_args()
    versions = load_versions()

    def do_symbols(v):
        entry = bake_symbols(versions[v])
        entries = [e for e in read_manifest() if e["version"] != v]
        entries.append(entry)
        write_manifest(entries)

    if args.cmd == "list":
        for v, m in versions.items():
            have = "cached" if os.path.exists(cache_path(v)) else "-"
            print(f"{v:10s} build={m.get('build','?'):14s} {have}")
    elif args.cmd == "fetch":
        fetch(versions[args.version])
    elif args.cmd == "import":
        import_binary(args.version, args.path)
    elif args.cmd == "symbols":
        do_symbols(args.version)
    elif args.cmd == "bake":
        fetch(versions[args.version])
        do_symbols(args.version)
    elif args.cmd == "all":
        for v in versions:
            try:
                fetch(versions[v])
                do_symbols(v)
            except Exception as exc:  # keep going
                print(f"[{v}] FAILED: {exc}", file=sys.stderr)


if __name__ == "__main__":
    main()
