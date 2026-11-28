# build_shellcode.sh - build the PIC shellcode of the vload demo kit
#
# Produces sc.bin: a position-independent x64 blob, entry at offset 0,
# no CRT, no imports, only .text (stack strings).
#
# Toolchain: x86_64-w64-mingw32-gcc (mingw-w64). The compiler may place
# `entry` anywhere in .text, so the script prepends an E9 rel32 jump.
#
# TRAMPOLINE MATH (the bug that cost the debug session - keep this comment):
#   the .text section is copied at blob offset 5 (after the 5-byte jump),
#   so if `entry` sits at section offset X, its absolute position is 5+X.
#   The jump target must therefore be 5+X, i.e. rel32 = (5+X) - 5 = X.
#   Using rel32 = X-5 lands 5 bytes before the entry - mid-instruction.
#
# Usage:  ./build_shellcode.sh            (builds vload_msgbox.c -> sc.bin)

set -eu
cd "$(dirname "$0")"

SRC=vload_msgbox.c
OBJ=vload.o
OUT=sc.bin

x86_64-w64-mingw32-gcc -c -Os -nostdlib -fno-stack-protector \
    -fno-asynchronous-unwind-tables -fno-ident "$SRC" -o "$OBJ"

python3 - "$OBJ" "$OUT" <<'EOF'
import struct, subprocess, sys, re
obj, out = sys.argv[1], sys.argv[2]
h = subprocess.run(["x86_64-w64-mingw32-objdump", "-h", obj],
                   capture_output=True, text=True).stdout
m = re.search(r"\.text\s+([0-9a-f]+)\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)", h)
size, vma, foff = int(m.group(1), 16), int(m.group(2), 16), int(m.group(3), 16)
nm = subprocess.run(["x86_64-w64-mingw32-nm", obj],
                    capture_output=True, text=True).stdout
off = [int(l.split()[0], 16) for l in nm.splitlines()
       if l.strip().endswith(" entry")][0] - vma
sc = open(obj, "rb").read()[foff:foff + size]
blob = sc if off == 0 else b"\xE9" + struct.pack("<i", off) + sc
open(out, "wb").write(blob)
print(f"{out}: {len(blob)} bytes, entry at section offset {off:#x}"
      + ("" if off == 0 else " (E9 trampoline prepended)"))
EOF
