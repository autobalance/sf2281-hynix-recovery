#!/usr/bin/env python3
"""0xC008 CDU reader and productization tool for restored SF-2281 drives.

Supports:
  --read-only             Read and decode CDU identity, Customer Stamp, and SMART descriptors.
  --intel-sf2281-smart    Populate sample 22-attribute Intel/SandForce SMART table (0x0700:0x075C).
"""

import argparse
import os
from pathlib import Path
import struct
import time

from target_guard import ensure_unmounted_sg, save_backup

from sf2281_recover import (
    SCT_RD_E1_7,
    SCT_WR_E0,
    SCT_WR_E1_6,
    diag_unlock,
    identify,
    poll_sct_e0,
    sg_ata_12,
)


ATA_STANDBY_IMM = [0xA1, 0x06, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xE0, 0x00, 0x00]

INTEL_SF2281_SMART_HEADER = bytes([0x00, 0x68, 0x00, 0x00])
# (ata_id, sf_metric_id, threshold, flags)
INTEL_SF2281_SMART_ENTRIES = [
    (5, 0x28, 0, 0x32),
    (9, 0x04, 0, 0x32),
    (12, 0x05, 0, 0x32),
    (170, 0x2D, 10, 0x33),
    (171, 0x2E, 0, 0x32),
    (172, 0x2F, 0, 0x32),
    (174, 0x0B, 0, 0x32),
    (183, 0x38, 0, 0x32),
    (184, 0x0E, 90, 0x33),
    (187, 0x0F, 0, 0x32),
    (190, 0x12, 0, 0x32),
    (192, 0x0B, 0, 0x32),
    (199, 0x37, 0, 0x32),
    (225, 0x2A, 0, 0x32),
    (226, 0x30, 0, 0x32),
    (227, 0x31, 0, 0x32),
    (228, 0x32, 0, 0x32),
    (232, 0x2D, 10, 0x33),
    (233, 0x54, 0, 0x32),
    (241, 0x2A, 0, 0x32),
    (242, 0x2B, 0, 0x32),
    (249, 0x1B, 0, 0x32),
]


def build_intel_smart_table() -> bytes:
    """Build the 92-byte 22-entry Intel/SandForce SMART table for CDU 0x0700:0x075C."""
    buf = bytearray(INTEL_SF2281_SMART_HEADER)
    for ata_id, metric, thresh, flags in INTEL_SF2281_SMART_ENTRIES:
        buf.extend((ata_id, metric, thresh, flags))
    return bytes(buf)


def word_swap(data: bytes) -> bytes:
    """Apply ATA 16-bit byte swap across an even-length byte buffer."""
    if len(data) % 2 != 0:
        raise ValueError("ATA word_swap requires even byte length.")
    return bytes(data[i ^ 1] for i in range(len(data)))


def read_cdu(fd: int, label: str) -> bytes:
    """Read 3584-byte (7-sector) CDU structure via 0xC008 subcommand 0x0000."""
    pkt0 = struct.pack("<HH", 0xC008, 0x0000) + b"\x00" * 508
    sg_ata_12(fd, SCT_WR_E0, pkt0, outgoing=True, timeout_ms=10000)
    w5, w7, w8 = poll_sct_e0(fd, f"{label}-poll")
    if not (w5 == 0 and w7 == 0 and w8 == 0xC008):
        raise RuntimeError(f"{label} failed: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")
    cdu, dur_ms = sg_ata_12(fd, SCT_RD_E1_7, bytes(7 * 512), outgoing=False, timeout_ms=10000)
    print(f"{label}: read {len(cdu)}B ({dur_ms}ms)", flush=True)
    return cdu


def print_cdu_summary(cdu: bytes) -> None:
    """Decode and print key identity and SMART descriptor fields from CDU."""
    serial = word_swap(cdu[0x0414:0x0428]).decode("ascii", "replace").strip()
    model = word_swap(cdu[0x0436:0x045E]).decode("ascii", "replace").strip()
    wwn = word_swap(cdu[0x04D8:0x04E0]).hex()
    cust = cdu[0x0608:0x0618].hex()
    smart_hdr = cdu[0x0700:0x0704].hex()
    attr_ids = [cdu[off] for off in range(0x0704, 0x075C, 4) if cdu[off] != 0]
    print(f"CDU Model:      {model!r}")
    print(f"CDU Serial:     {serial!r} (mask_ff={all(b == 0xFF for b in cdu[0x0214:0x0228])})")
    print(f"CDU WWN:        {wwn} (mask_ff={all(b == 0xFF for b in cdu[0x02D8:0x02E0])})")
    print(f"CDU CustStamp:  {cust}")
    print(f"CDU SMART hdr:  {smart_hdr}  active_attr_ids({len(attr_ids)}): {attr_ids}")


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Read or restore Serial, WWN, Model, and SMART table in live SF-2281 CDU.")
    p.add_argument("--device", required=True, help="Target SCSI generic path (e.g. /dev/sg0)")
    p.add_argument("--yes-write-identity", action="store_true", help="Confirm persistent changes to drive settings")
    p.add_argument("--read-only", action="store_true", help="Read and decode CDU without writing")
    p.add_argument("--serial", help="Serial number string (up to 20 ASCII chars)")
    p.add_argument("--wwn", help="16-hex-char World Wide Name (64-bit NAA IEEE ID)")
    p.add_argument("--model", help="Optional model string (up to 40 ASCII chars)")
    p.add_argument("--intel-sf2281-smart", action="store_true", help="Write sample 22-entry Intel/SF-2281 SMART table")
    p.add_argument("--smart-table-hex", help="Optional 184-hex-char (92-byte) custom SMART table for 0x0700:0x075C")
    p.add_argument("--backup-before", help="Optional path to save CDU before patching")
    p.add_argument("--backup-after", help="Optional path to save CDU after patching")
    p.add_argument("--unlock-key", default=os.environ.get("SF_UNLOCK_KEY", ""), help="Optional 32-hex AES key (or SF_UNLOCK_KEY)")
    p.add_argument("--unlock-iv", default=os.environ.get("SF_UNLOCK_IV", ""), help="Optional 32-hex AES IV (or SF_UNLOCK_IV)")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Must run as root.")
    fields = (args.serial, args.wwn, args.model, args.smart_table_hex)
    if any(value is not None and not value.strip() for value in fields):
        raise SystemExit("Empty identity fields are unsafe.")
    changes = args.intel_sf2281_smart or any(fields)
    if args.read_only and (changes or args.yes_write_identity or args.backup_after):
        raise SystemExit("Do not combine read-only mode with write options.")
    if not args.read_only and not changes:
        raise SystemExit("Specify --read-only or at least one of --serial, --wwn, --model, --intel-sf2281-smart, --smart-table-hex.")
    if args.intel_sf2281_smart and args.smart_table_hex:
        raise SystemExit("Choose either --intel-sf2281-smart or --smart-table-hex, not both.")

    if changes and not (args.yes_write_identity and args.backup_before):
        raise SystemExit("Writes require --yes-write-identity and a new --backup-before file.")
    paths = [Path(p).resolve() for p in (args.backup_before, args.backup_after) if p]
    if len(set(paths)) != len(paths) or any(p.exists() for p in paths):
        raise SystemExit("Use distinct new backup paths.")
    sg_path = Path(args.device)
    ensure_unmounted_sg(sg_path)

    fd = os.open(str(sg_path), os.O_RDWR)
    try:
        identity = identify(fd)
        print(f"IDENTIFY before: {identity}", flush=True)
        if changes and (identity[1] != "LB7i" or identity[3] != 500118192
                        or identity[0] not in ("SandForce[1134440]", "INTEL SSDSC2BF256A5 SATA 256GB")):
            raise RuntimeError("Identity writes require the documented LB7i drive and capacity.")
        if args.unlock_key or args.unlock_iv:
            diag_unlock(fd, args.unlock_key, args.unlock_iv)
        else:
            print("No unlock key/IV supplied; assuming session is already DiagUnlocked.", flush=True)

        cdu_before = read_cdu(fd, "ReadCDU-before")
        if args.backup_before:
            save_backup(args.backup_before, cdu_before)
        print_cdu_summary(cdu_before)
        if args.read_only:
            return 0

        cdu = bytearray(cdu_before)
        checks: list[tuple[str, slice]] = []

        if args.serial is not None:
            raw_ser = args.serial.encode("ascii").ljust(20, b" ")
            if len(raw_ser) != 20:
                raise ValueError("--serial must be <= 20 ASCII characters.")
            cdu[0x0214:0x0228] = b"\xFF" * 20
            cdu[0x0414:0x0428] = word_swap(raw_ser)
            checks.append(("0x0414:0x0428 Serial", slice(0x0414, 0x0428)))

        if args.model is not None:
            raw_mod = args.model.encode("ascii").ljust(40, b" ")
            if len(raw_mod) != 40:
                raise ValueError("--model must be <= 40 ASCII characters.")
            cdu[0x0236:0x025E] = b"\xFF" * 40
            cdu[0x0436:0x045E] = word_swap(raw_mod)
            checks.append(("0x0436:0x045E Model", slice(0x0436, 0x045E)))

        if args.wwn is not None:
            wwn_bytes = bytes.fromhex(args.wwn)
            if len(wwn_bytes) != 8:
                raise ValueError("--wwn must decode to exactly 8 bytes (16 hex characters).")
            cdu[0x02D8:0x02E0] = b"\xFF" * 8
            cdu[0x04D8:0x04E0] = word_swap(wwn_bytes)
            checks.append(("0x04D8:0x04E0 WWN", slice(0x04D8, 0x04E0)))

        if args.intel_sf2281_smart:
            cdu[0x0700:0x075C] = build_intel_smart_table()
            checks.append(("0x0700:0x075C SMART", slice(0x0700, 0x075C)))
        elif args.smart_table_hex is not None:
            smart_bytes = bytes.fromhex(args.smart_table_hex.replace(" ", ""))
            if len(smart_bytes) != 92:
                raise ValueError("--smart-table-hex must decode to exactly 92 bytes (0x0700:0x075C).")
            cdu[0x0700:0x075C] = smart_bytes
            checks.append(("0x0700:0x075C SMART", slice(0x0700, 0x075C)))

        pkt1 = struct.pack("<HH", 0xC008, 0x0001) + b"\x00" * 508
        sg_ata_12(fd, SCT_WR_E0, pkt1, outgoing=True, timeout_ms=10000)
        w5, w7, w8 = poll_sct_e0(fd, "WriteCDU-pre")
        if w5 != 0:
            raise RuntimeError(f"WriteCDU-pre bad status: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")

        _, dur_wr = sg_ata_12(fd, SCT_WR_E1_6, bytes(cdu[0x0200:0x0E00]), outgoing=True, timeout_ms=10000)
        print(f"0xD6/E1 wrote 3072B ({dur_wr}ms)", flush=True)
        w5, w7, w8 = poll_sct_e0(fd, "WriteCDU-post")
        if not (w5 == 0 and w7 == 0 and w8 == 0xC008):
            raise RuntimeError(f"WriteCDU-post bad status: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")

        time.sleep(1.0)
        cdu_after = read_cdu(fd, "ReadCDU-after")
        if args.backup_after:
            save_backup(args.backup_after, cdu_after)

        for label, sl in checks:
            if cdu_after[sl] != bytes(cdu[sl]):
                raise RuntimeError(f"Readback mismatch at {label}: {cdu_after[sl].hex()} != {bytes(cdu[sl]).hex()}")
            print(f"Readback match {label}: {cdu_after[sl].hex()}", flush=True)

        _, dur_st = sg_ata_12(fd, ATA_STANDBY_IMM, b"", outgoing=False, timeout_ms=10000)
        print(f"ATA STANDBY IMMEDIATE OK ({dur_st}ms)", flush=True)
        time.sleep(2.0)
        print(f"IDENTIFY after: {identify(fd)}", flush=True)
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
