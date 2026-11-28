#!/usr/bin/env python3
"""Ground truth for corpus/msvc from each image's PDB.

The functions of the program's own object files (the modules built from corpus/msvc/src, not the
runtime's), with their names as the PDB spells them (`shapes::Square::area`, extern "C" names
plain), their virtual addresses (image base + RVA of section:offset) and code sizes. Needs
`llvm-pdbutil` on PATH. Run from anywhere:

    python3 -I corpus/tools/groundtruth_msvc.py
"""

import hashlib
import json
import os
import re
import struct
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
SET = os.path.join(os.path.dirname(HERE), "msvc")
SOURCES = {"gate": "gate.cpp gate_checks.cpp", "gatelib": "gatelib.cpp", "gateuse": "gateuse.cpp"}


def pe_layout(path):
    data = open(path, "rb").read()
    nt = struct.unpack_from("<I", data, 0x3C)[0]
    count = struct.unpack_from("<H", data, nt + 6)[0]
    opt_size = struct.unpack_from("<H", data, nt + 20)[0]
    opt = nt + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    base = struct.unpack_from("<Q", data, opt + 24)[0] if magic == 0x20B else struct.unpack_from(
        "<I", data, opt + 28)[0]
    sections = []
    for i in range(count):
        at = opt + opt_size + i * 40
        sections.append(struct.unpack_from("<I", data, at + 12)[0])
    return data, base, sections


def functions(pdb, own_objects):
    out = subprocess.run(["llvm-pdbutil", "dump", "--symbols", pdb], check=True,
                         capture_output=True, text=True).stdout
    mod_re = re.compile(r"^\s*Mod \d+ \| `(.*)`:")
    proc_re = re.compile(r"\| S_[GL]PROC32 \[size = \d+\] `(.*)`$")
    addr_re = re.compile(r"addr = ([0-9a-f]{4}):(\d+), code size = (\d+)")
    found, mine, name = [], False, None
    for line in out.splitlines():
        m = mod_re.match(line)
        if m:
            mine = os.path.basename(m.group(1).replace("\\", "/")) in own_objects
            continue
        if not mine:
            continue
        m = proc_re.search(line)
        if m:
            name = m.group(1)
            continue
        m = addr_re.search(line)
        if m and name is not None:
            found.append((name, int(m.group(1), 16), int(m.group(2)), int(m.group(3))))
            name = None
    return found


def main():
    bindir = os.path.join(SET, "bin")
    os.makedirs(os.path.join(SET, "truth"), exist_ok=True)
    for exe in sorted(os.listdir(bindir)):
        if not exe.endswith((".exe", ".dll")):
            continue
        program, arch = exe.rsplit(".", 1)[0].rsplit("-", 1)
        path = os.path.join(bindir, exe)
        data, base, sections = pe_layout(path)
        objs = {s.replace(".cpp", ".obj") for s in SOURCES[program].split()}
        funcs = []
        for name, sec, off, size in functions(path.rsplit(".", 1)[0] + ".pdb", objs):
            funcs.append({"name": name, "entry": hex(base + sections[sec - 1] + off), "size": size})
        funcs.sort(key=lambda f: int(f["entry"], 16))
        truth = {
            "binary": exe,
            "ground_truth_from": exe,
            "sha256": hashlib.sha256(data).hexdigest(),
            "source_file": " ".join("msvc/src/" + s for s in SOURCES[program].split()),
            "opt": "O2",
            "arch": arch,
            "image_base": hex(base),
            "functions": funcs,
        }
        with open(os.path.join(SET, "truth", exe + ".json"), "w") as f:
            json.dump(truth, f, indent=2)
            f.write("\n")
        print(f"{exe}: {len(funcs)} functions")
    return 0


if __name__ == "__main__":
    sys.exit(main())
