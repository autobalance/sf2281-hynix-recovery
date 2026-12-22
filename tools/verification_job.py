#!/usr/bin/env python3
"""Print one capacity-specific fio job. Never start fio or open a disk for I/O."""

import argparse
from pathlib import Path
import re
import subprocess

from target_guard import check_disk


def render(disk: str, size: int, write: bool = False) -> str:
    if not re.fullmatch(r"/dev/sd[a-z]+", disk):
        raise ValueError("Expected /dev/sdX, without a partition number.")
    if size < 4096 or size % 4096:
        raise ValueError("The capacity must be a positive multiple of 4096 bytes.")
    tail = size % (1 << 20)
    main = size - tail
    text = f"""[global]
filename={disk}
allow_file_create=0
direct=1
ioengine=libaio
rw={'write' if write else 'read'}
refill_buffers=1
buffer_compress_percentage=0
verify=crc32c
verify_interval=4096
verify_fatal=1
verify_state_save=0
do_verify=1
"""
    if main:
        text += f"""
[full_main]
offset=0
size={main}
bs=1M
iodepth=16
randseed=0x25001b71
"""
    if tail:
        text += f"""
[full_tail]
stonewall
offset={main}
size={tail}
bs=4k
iodepth=8
randseed=0x25001b72
"""
    return text


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disk", type=Path, required=True)
    parser.add_argument("--serial", required=True, help="Serial from the physical label")
    parser.add_argument("--bytes", type=int, required=True, help="Expected capacity in bytes")
    parser.add_argument("--erase-and-write", action="store_true",
                        help="Generate a destructive write and verify job. Default is read verification.")
    args = parser.parse_args()
    before = check_disk(args.disk)
    serial = subprocess.check_output(
        ["lsblk", "-dn", "-o", "SERIAL", str(args.disk)], text=True).strip()
    size = int((Path("/sys/block") / args.disk.name / "size").read_text()) * 512
    if not serial or serial == "1" or serial != args.serial or size != args.bytes:
        parser.error("Serial or capacity mismatch. Stop and identify the disk again.")
    if before != check_disk(args.disk):
        parser.error("Device mapping changed during checks.")
    print(render(str(args.disk), size, args.erase_and_write), end="")


if __name__ == "__main__":
    main()
