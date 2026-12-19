#!/usr/bin/env python3
"""Verify that 64-bit Android ELF shared libraries use >= 16 KB (0x4000) PT_LOAD alignment."""
import struct
import sys

ELF_MAGIC = b"\x7fELF"
ELFCLASS64 = 2
PT_LOAD = 1
MIN_ALIGN = 16384  # 16 KiB (0x4000)


def check_elf(path: str) -> None:
    with open(path, "rb") as f:
        data = f.read()

    if len(data) < 64 or data[:4] != ELF_MAGIC:
        raise SystemExit(f"ERROR: {path} is not a valid ELF file")
    if data[4] != ELFCLASS64:
        raise SystemExit(f"ERROR: {path} is not a 64-bit ELF file (class={data[4]})")

    endian = "<" if data[5] == 1 else ">"
    e_phoff, = struct.unpack_from(f"{endian}Q", data, 32)
    e_phentsize, e_phnum = struct.unpack_from(f"{endian}HH", data, 54)

    load_segments = 0
    for idx in range(e_phnum):
        off = e_phoff + idx * e_phentsize
        p_type, _p_flags, _p_offset, _p_vaddr, _p_paddr, _p_filesz, _p_memsz, p_align = (
            struct.unpack_from(f"{endian}IIQQQQQQ", data, off)
        )
        if p_type == PT_LOAD:
            load_segments += 1
            if p_align < MIN_ALIGN:
                raise SystemExit(
                    f"ERROR: {path} PT_LOAD segment #{idx} has p_align=0x{p_align:x} "
                    f"(< 0x{MIN_ALIGN:x} / 16 KiB)"
                )

    if load_segments == 0:
        raise SystemExit(f"ERROR: {path} has no PT_LOAD segments")
    print(f"OK: {path} ({load_segments} PT_LOAD segments, all aligned >= 16 KiB)")


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit(f"Usage: {sys.argv[0]} <path/to/lib.so> [...]")
    for path in sys.argv[1:]:
        check_elf(path)


if __name__ == "__main__":
    main()
