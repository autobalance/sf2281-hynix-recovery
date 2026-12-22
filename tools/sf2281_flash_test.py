#!/usr/bin/env python3
"""SF-2281 0xC02D multi-block flash health test for 60AABBM0 MFB.

WARNING: 0xC02D writes/erases test patterns on the specified NAND block(s).
Do not run on a drive with user data you want to keep.
"""

import argparse
import os
from pathlib import Path
import struct
import time

from target_guard import ensure_unmounted_sg

from sf2281_recover import (
    diag_unlock,
    identify,
    sg_ata_12,
)


RESULT_BITS = {
    0x0001: "N1_CLEAN",
    0x0002: "N3_HALF_ECC_OK",
    0x0004: "N4_ERASE_GT_HALF",
    0x0008: "N4B",
    0x0010: "UNK10",
    0x0020: "N5_WALK0_FAIL",
    0x0040: "N6_WALK1_FAIL",
    0x0080: "N7_FBB_SKIP",
    0x0100: "N8_P0_BER_FAIL",
    0x0200: "N9_P0_FBB",
    0x0400: "N10_P1_BER_FAIL",
    0x0800: "N11_P1_FBB",
}


def decode_bits(val: int) -> str:
    notes = [name for bit, name in RESULT_BITS.items() if val & bit]
    unknown = val & ~sum(RESULT_BITS.keys())
    if unknown:
        notes.append(f"UNK({unknown:#x})")
    return ",".join(notes) if notes else "NONE"


def run_flash_test(fd: int, block_no: int, page_count: int) -> list[dict]:
    """Run 0xC02D on one raw block across all controller bus/CE/die/lane targets."""
    payload = bytearray(512)
    struct.pack_into("<HHHHH", payload, 0, 0xC02D, 0, block_no, page_count - 1, 0)
    cdb_wr = [0xA1, 0x0A, 0x26, 0xD6, 0x01, 0xE0, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
    sg_ata_12(fd, cdb_wr, bytes(payload), outgoing=True, timeout_ms=10000)

    cdb_rd_e0 = [0xA1, 0x08, 0x2E, 0xD5, 0x01, 0xE0, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
    for _ in range(40):
        resp, _ = sg_ata_12(fd, cdb_rd_e0, bytes(512), outgoing=False, timeout_ms=5000)
        w5, w7, w8 = struct.unpack_from("<H", resp, 10)[0], struct.unpack_from("<H", resp, 14)[0], struct.unpack_from("<H", resp, 16)[0]
        if w5 == 0x0000 and w7 == 0x0000 and w8 == 0xC02D:
            break
        if w5 == 0x0005 and w7 == 0xFFFF:
            time.sleep(0.25)
            continue
        raise RuntimeError(f"Unexpected SCT status on block {block_no}: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")
    else:
        raise RuntimeError(f"SCT poll timeout on block {block_no}")

    cdb_rd_e1 = [0xA1, 0x08, 0x2E, 0xD5, 0x04, 0xE1, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
    res_raw, _ = sg_ata_12(fd, cdb_rd_e1, bytes(2048), outgoing=False, timeout_ms=5000)
    hdr = struct.unpack_from("<8H", res_raw, 0)
    bus_cnt, ce_cnt, die_cnt, lane_cnt = hdr[1], hdr[2], hdr[3], hdr[4]
    total = bus_cnt * ce_cnt * die_cnt * lane_cnt
    if total == 0 or total > 256:
        raise RuntimeError(f"Unexpected geometry in 0xE1 response: hdr={hdr}")

    values = struct.unpack_from(f"<{total}H", res_raw, 16)
    entries = []
    idx = 0
    for bus in range(bus_cnt):
        for ce in range(ce_cnt):
            for die in range(die_cnt):
                for lane in range(lane_cnt):
                    val = values[idx]
                    entries.append({
                        "bus": bus, "ce": ce, "die": die, "lane": lane,
                        "val": val, "hex": f"0x{val:04x}", "notes": decode_bits(val),
                    })
                    idx += 1
    return entries


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Run 0xC02D NAND flash test across raw blocks on SF-2281 MFB.")
    p.add_argument("--device", required=True, help="Target SCSI generic path (e.g. /dev/sg0)")
    p.add_argument("--start-block", type=int, default=500, help="First block index (default: 500)")
    p.add_argument("--count", type=int, default=4, help="Number of consecutive blocks (default: 4)")
    p.add_argument("--pages", type=int, default=1, help="Pages per block to test (default: 1)")
    p.add_argument("--unlock-key", default=os.environ.get("SF_UNLOCK_KEY", ""), help="Optional 32-hex AES key (or SF_UNLOCK_KEY)")
    p.add_argument("--unlock-iv", default=os.environ.get("SF_UNLOCK_IV", ""), help="Optional 32-hex AES IV (or SF_UNLOCK_IV)")
    p.add_argument("--yes-test-blocks", action="store_true", help="Required confirmation that targeted blocks will be overwritten")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Must run as root.")
    if not args.yes_test_blocks:
        raise SystemExit("Refusing to write test patterns without --yes-test-blocks.")

    if args.count < 1 or args.pages < 1 or args.start_block < 0:
        raise SystemExit("Invalid test range.")
    warnings = 0
    sg_path = Path(args.device)
    ensure_unmounted_sg(sg_path)

    fd = os.open(str(sg_path), os.O_RDWR)
    try:
        ident = identify(fd)
        print(f"IDENTIFY: {ident}", flush=True)
        if ident[1] != "60AABBM0":
            raise RuntimeError(f"Expected active 60AABBM0 MFB, got {ident}")
        if args.unlock_key or args.unlock_iv:
            diag_unlock(fd, args.unlock_key, args.unlock_iv)

        for blk in range(args.start_block, args.start_block + args.count):
            entries = run_flash_test(fd, blk, args.pages)
            fails = [
                f"B{e['bus']}C{e['ce']}D{e['die']}L{e['lane']}:{e['hex']}({e['notes']})"
                for e in entries if e["val"] & (0x0020 | 0x0040 | 0x0100 | 0x0400)
            ]
            if not entries:
                raise RuntimeError("No flash test results returned.")
            warnings += len(fails)
            print(f"block={blk} pages={args.pages} targets={len(entries)} warnings={len(fails)} {fails[:8]}", flush=True)
    finally:
        os.close(fd)
    return 2 if warnings else 0


if __name__ == "__main__":
    raise SystemExit(main())
