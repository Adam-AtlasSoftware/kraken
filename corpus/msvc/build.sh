#!/usr/bin/env bash
# Builds corpus/msvc without a container or Windows: clang-cl and lld-link (LLVM) against the
# MSVC C/C++ runtime and the Windows SDK as the `xwin` tool lays them out ("splat"). The result
# has the MSVC ABI: MSVC name mangling, RTTI, C++ exceptions through the MSVC runtime, SEH,
# /GS cookies, /guard:cf tables, base relocations and PDBs.
#   XWIN=~/.cache/kraken-dev/xwin corpus/msvc/build.sh
# Get the splat once with `cargo install xwin --locked` and
#   xwin --accept-license --arch x86_64,x86 --cache-dir ~/.cache/kraken-dev/xwin-cache \
#     splat --output ~/.cache/kraken-dev/xwin
# Names: <program>-<x64|x86>.<exe|dll> with its .pdb. gate is linked with the static runtime
# (/MT); gatelib and gateuse with the DLL runtime (/MD). gatelib is linked at the preferred base
# of the programs, so the loader always relocates it.
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")"
XWIN="${XWIN:-$HOME/.cache/kraken-dev/xwin}"
CLANG_CL="${CLANG_CL:-clang-cl}"
LLD_LINK="${LLD_LINK:-lld-link}"
[[ -d $XWIN/crt/include ]] || { echo "no xwin splat at $XWIN (see the top of $0)" >&2; exit 2; }
CRT_VERSION=$(sed -n 's/^crt: //p' "$XWIN/VERSION" 2>/dev/null || true)

rm -rf bin .build && mkdir -p bin .build truth
{
  echo "clang-cl: $("$CLANG_CL" --version | head -1)"
  echo "lld-link: $("$LLD_LINK" --version | head -1)"
  echo "xwin: $("${XWIN_TOOL:-$HOME/.cargo/bin/xwin}" --version 2>/dev/null || echo unknown) (manifest 17)"
  echo "msvc-crt: ${CRT_VERSION:-14.44.17.14}"
  echo "windows-sdk: $(ls "$XWIN/sdk/include" | grep -E '^10\.' | head -1 || echo 10.0.26100)"
} > TOOLCHAIN.txt

INC=(/imsvc "$XWIN/crt/include" /imsvc "$XWIN/sdk/include/ucrt" /imsvc "$XWIN/sdk/include/um"
  /imsvc "$XWIN/sdk/include/shared")
CFLAGS=(/nologo /c /O2 /GS /guard:cf /EHsc /GR /Zi /Brepro /W3 /D_CRT_SECURE_NO_WARNINGS -fms-compatibility-version=19.44
  "/clang:-ffile-prefix-map=$PWD=." "/clang:-ffile-prefix-map=$XWIN=xwin" -Wno-unused-command-line-argument)

cc() { # target crt source object
  "$CLANG_CL" "--target=$1" "/$2" "${CFLAGS[@]}" "${INC[@]}" "$3" "/Fo$4"
}

# The static UCRT (libucrt.lib) lists the functions it takes the address of in `.gfids$x`
# sections: a relocation to each function, a form link.exe reads. lld-link reads only the
# `.gfids$y` form (an array of symbol indices), so those functions (the runtime's initializer and
# terminator tables) were left out of the CFG table, and a real Windows stopped the program at the
# first guarded call into one (0xC0000409; wine does not check CFG). The static programs link a
# copy of the library with each `.gfids$x` section rewritten as `.gfids$y`: the symbol index of
# each relocation stored where the relocation points, which lists the same functions.
ucrt_for_lld() { # arch: prints the directory of the fixed copy
  local dir=.build/ucrt-$1
  mkdir -p "$dir"
  python3 -I - "$XWIN/sdk/lib/ucrt/$1/libucrt.lib" "$dir/libucrt.lib" <<'EOF'
import struct, sys
data = bytearray(open(sys.argv[1], "rb").read())
if data[:8] != b"!<arch>\n":
    sys.exit("not an archive: " + sys.argv[1])
fixed, at = 0, 8
while at + 60 <= len(data):
    size = int(data[at + 48:at + 58].decode().strip())
    obj = at + 60
    machine, nsec = struct.unpack_from("<HH", data, obj)
    if machine in (0x8664, 0x14C) and size >= 20:  # an object, not an import entry or a table
        optsz = struct.unpack_from("<H", data, obj + 16)[0]
        for i in range(nsec):
            sh = obj + 20 + optsz + 40 * i
            if bytes(data[sh:sh + 8]) != b".gfids$x":
                continue
            raw_size, raw, relocs = struct.unpack_from("<III", data, sh + 16)
            nrel = struct.unpack_from("<H", data, sh + 32)[0]
            if raw_size != 4 * nrel:
                sys.exit(f"unexpected .gfids$x layout at {sh:#x}")
            for r in range(nrel):
                va, sym, _typ = struct.unpack_from("<IIH", data, obj + relocs + 10 * r)
                struct.pack_into("<I", data, obj + raw + va, sym)
            data[sh:sh + 8] = b".gfids$y"
            fixed += 1
    at = obj + size + (size & 1)
if fixed == 0:
    sys.exit("no .gfids$x sections in " + sys.argv[1])
open(sys.argv[2], "wb").write(data)
EOF
  echo "$dir"
}

link() { # arch output pdb [args...]
  local arch=$1 out=$2 pdb=$3
  shift 3
  "$LLD_LINK" /nologo /DEBUG /PDB:"$pdb" /PDBALTPATH:%_PDB% /PDBSOURCEPATH:. /GUARD:CF \
    /DYNAMICBASE /NXCOMPAT /OPT:REF /OPT:ICF /Brepro /SUBSYSTEM:CONSOLE /IGNORE:4099 \
    ${UCRT:+/LIBPATH:"$UCRT"} /LIBPATH:"$XWIN/crt/lib/$arch" /LIBPATH:"$XWIN/sdk/lib/um/$arch" \
    /LIBPATH:"$XWIN/sdk/lib/ucrt/$arch" /OUT:"$out" "$@"
}

for pair in x86_64-pc-windows-msvc:x86_64:x64:0x140000000 i686-pc-windows-msvc:x86:x86:0x400000; do
  IFS=: read -r target arch name base <<< "$pair"
  b=.build/$name
  mkdir -p "$b"
  cc "$target" MT src/gate.cpp "$b/gate.obj"
  cc "$target" MT src/gate_checks.cpp "$b/gate_checks.obj"
  UCRT=$(ucrt_for_lld "$arch") link "$arch" "bin/gate-$name.exe" "bin/gate-$name.pdb" \
    "$b/gate.obj" "$b/gate_checks.obj"

  cc "$target" MD src/gatelib.cpp "$b/gatelib.obj"
  link "$arch" "bin/gatelib-$name.dll" "bin/gatelib-$name.pdb" /DLL /BASE:"$base" \
    /IMPLIB:"$b/gatelib.lib" "$b/gatelib.obj"
  cc "$target" MD src/gateuse.cpp "$b/gateuse.obj"
  # The import library names gatelib-<arch>.dll, the file next to the program.
  link "$arch" "bin/gateuse-$name.exe" "bin/gateuse-$name.pdb" "$b/gateuse.obj" "$b/gatelib.lib"
done

[[ -n ${NO_TRUTH:-} ]] || python3 -I ../tools/groundtruth_msvc.py
(find bin -type f | LC_ALL=C sort | xargs sha256sum > MANIFEST.sha256
 sha256sum src/* build.sh ../tools/groundtruth_msvc.py >> MANIFEST.sha256)
ls -l bin
