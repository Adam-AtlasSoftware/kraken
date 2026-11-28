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

link() { # arch output pdb [args...]
  local arch=$1 out=$2 pdb=$3
  shift 3
  "$LLD_LINK" /nologo /DEBUG /PDB:"$pdb" /PDBALTPATH:%_PDB% /PDBSOURCEPATH:. /GUARD:CF \
    /DYNAMICBASE /NXCOMPAT /OPT:REF /OPT:ICF /Brepro /SUBSYSTEM:CONSOLE /IGNORE:4099 \
    /LIBPATH:"$XWIN/crt/lib/$arch" /LIBPATH:"$XWIN/sdk/lib/um/$arch" \
    /LIBPATH:"$XWIN/sdk/lib/ucrt/$arch" /OUT:"$out" "$@"
}

for pair in x86_64-pc-windows-msvc:x86_64:x64:0x140000000 i686-pc-windows-msvc:x86:x86:0x400000; do
  IFS=: read -r target arch name base <<< "$pair"
  b=.build/$name
  mkdir -p "$b"
  cc "$target" MT src/gate.cpp "$b/gate.obj"
  cc "$target" MT src/gate_checks.cpp "$b/gate_checks.obj"
  link "$arch" "bin/gate-$name.exe" "bin/gate-$name.pdb" "$b/gate.obj" "$b/gate_checks.obj"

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
