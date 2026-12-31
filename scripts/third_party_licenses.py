"""Write the licence texts of every crate built into the vathidb binary, and vathidb's own, to
the file named on the command line, so a release carries the notices its licences ask for."""

import json
import pathlib
import subprocess
import sys


def licence_files(folder):
    names = ("LICENSE", "LICENCE", "COPYING", "NOTICE")
    return sorted(p for p in folder.iterdir() if p.is_file() and p.name.upper().startswith(names))


def main(out_path):
    meta = json.loads(subprocess.check_output(
        ["cargo", "metadata", "--locked", "--format-version", "1", "--filter-platform",
         subprocess.check_output(["rustc", "-vV"], text=True).split("host: ")[1].split()[0]]))
    nodes = {n["id"]: n for n in meta["resolve"]["nodes"]}
    packages = {p["id"]: p for p in meta["packages"]}
    root = meta["resolve"]["root"]
    # Only normal dependencies end up in the binary; build and dev ones do not.
    seen, todo = set(), [root]
    while todo:
        node = nodes[todo.pop()]
        for dep in node["deps"]:
            normal = any(k["kind"] is None for k in dep["dep_kinds"])
            if normal and dep["pkg"] not in seen:
                seen.add(dep["pkg"])
                todo.append(dep["pkg"])
    parts = []
    for pid in [root] + sorted(seen, key=lambda i: packages[i]["name"]):
        p = packages[pid]
        folder = pathlib.Path(p["manifest_path"]).parent
        files = licence_files(folder)
        if not files:
            sys.exit(f"{p['name']} {p['version']} ships no licence file")
        texts = "\n".join(f.read_text(errors="replace") for f in files)
        parts.append(f"{'=' * 72}\n{p['name']} {p['version']} ({p['license']})\n{'=' * 72}\n\n{texts}")
    pathlib.Path(out_path).write_text("\n\n".join(parts))


if __name__ == "__main__":
    main(sys.argv[1])
