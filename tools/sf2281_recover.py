#!/usr/bin/env python3
"""SF-2281 MFB uploader, formatter (0xC003), Customer ID stamper, and flasher.

Supports:
  --probe-only        Vendor diagnostics without format (IDENTIFY, optional 0xC02C/0xC008).
  --mfb-vic <path>    Optional direct MFB download via ATA 0x92/03 when in 306ABBR0.
  --topology-hex      Arbitrary 168-hex-char (84-byte) TopologyTable override.

Refuses mounted block devices and requires --yes-destroy-data for destructive actions.
"""

import argparse
import ctypes as C
import fcntl
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import time

from target_guard import ensure_unmounted_sg, save_backup


SCT_WR_E0 = [0xA1, 0x0A, 0x26, 0xD6, 0x01, 0xE0, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
SCT_RD_E0 = [0xA1, 0x08, 0x2E, 0xD5, 0x01, 0xE0, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
SCT_RD_E1_1 = [0xA1, 0x08, 0x2E, 0xD5, 0x01, 0xE1, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
SCT_RD_E1_7 = [0xA1, 0x08, 0x2E, 0xD5, 0x07, 0xE1, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
SCT_WR_E1_6 = [0xA1, 0x0A, 0x26, 0xD6, 0x06, 0xE1, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
CDB_ENABLE_SMART = [0xA1, 0x06, 0x20, 0xD8, 0x00, 0x00, 0x4F, 0xC2, 0x00, 0xB0, 0x00, 0x00]
CDB_IDENTIFY = [0xA1, 0x08, 0x2E, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0xEC, 0x00, 0x00]


class SgIoHeader(C.Structure):
    """Linux SG_IO v3 header structure."""

    _fields_ = [
        ("interface_id", C.c_int),
        ("dxfer_direction", C.c_int),
        ("cmd_len", C.c_ubyte),
        ("mx_sb_len", C.c_ubyte),
        ("iovec_count", C.c_ushort),
        ("dxfer_len", C.c_uint),
        ("dxferp", C.c_void_p),
        ("cmdp", C.c_void_p),
        ("sbp", C.c_void_p),
        ("timeout", C.c_uint),
        ("flags", C.c_uint),
        ("pack_id", C.c_int),
        ("usr_ptr", C.c_void_p),
        ("status", C.c_ubyte),
        ("masked_status", C.c_ubyte),
        ("msg_status", C.c_ubyte),
        ("sb_len_wr", C.c_ubyte),
        ("host_status", C.c_ushort),
        ("driver_status", C.c_ushort),
        ("resid", C.c_int),
        ("duration", C.c_uint),
        ("info", C.c_uint),
    ]


def sg_ata_12(
    fd: int,
    cdb_bytes: list[int],
    data: bytes = b"",
    *,
    outgoing: bool = False,
    timeout_ms: int = 10000,
) -> tuple[bytes, int]:
    """Send an ATA PASS-THROUGH(12) command via Linux SG_IO."""
    cdb = (C.c_ubyte * 12)(*cdb_bytes)
    sense = (C.c_ubyte * 255)()
    if data:
        buf = C.create_string_buffer(data, len(data))
        dxfer_dir = -2 if outgoing else -3
        dxfer_len = len(buf)
        dxferp = C.addressof(buf)
    else:
        buf = None
        dxfer_dir = -1
        dxfer_len = 0
        dxferp = 0

    hdr = SgIoHeader(
        interface_id=ord("S"),
        dxfer_direction=dxfer_dir,
        cmd_len=12,
        mx_sb_len=len(sense),
        dxfer_len=dxfer_len,
        dxferp=dxferp,
        cmdp=C.addressof(cdb),
        sbp=C.addressof(sense),
        timeout=timeout_ms,
    )
    fcntl.ioctl(fd, 0x2285, hdr)
    raw = bytes(sense[: hdr.sb_len_wr])
    if hdr.host_status or hdr.driver_status not in (0, 8) or (data and hdr.resid):
        raise RuntimeError(
            f"SG_IO transport error: scsi={hdr.status:#x} host={hdr.host_status:#x} "
            f"driver={hdr.driver_status:#x} resid={hdr.resid} sense={raw.hex()}"
        )
    if hdr.status == 2:
        if len(raw) >= 7 and raw[0] == 0xF0:
            raise RuntimeError(f"ATA fixed sense error: status={raw[4]:#x} err={raw[3]:#x} sense={raw.hex()}")
        if len(raw) >= 8 and (raw[0] & 0x7F) in (0x72, 0x73):
            idx = 8
            while idx + 2 <= len(raw):
                sz = raw[idx + 1] + 2
                desc = raw[idx : idx + sz]
                if desc[0] == 9 and len(desc) == 14:
                    status, error = desc[13], desc[3]
                    if status & 0xA9 or (raw[1] & 0xF) not in (0, 1):
                        raise RuntimeError(f"ATA error: status={status:#x} error={error:#x} sense={raw.hex()}")
                    return (buf.raw if buf is not None else b""), hdr.duration
                idx += sz
    elif hdr.status == 0:
        return (buf.raw if buf is not None else b""), hdr.duration
    raise RuntimeError(f"Unexpected SCSI/sense status: scsi={hdr.status:#x} sense={raw.hex()}")


def identify(fd: int) -> tuple[str, str, str, int]:
    """Return (model, fw, serial, sectors) via ATA IDENTIFY DEVICE."""
    data, _ = sg_ata_12(fd, CDB_IDENTIFY, bytes(512), outgoing=False, timeout_ms=5000)

    def swap_str(start: int, end: int) -> str:
        return b"".join(data[i : i + 2][::-1] for i in range(start, end, 2)).decode("ascii", "replace").strip()

    lba28 = int.from_bytes(data[120:124], "little")
    lba48 = int.from_bytes(data[200:208], "little")
    return swap_str(54, 94), swap_str(46, 54), swap_str(20, 40), (lba48 or lba28)


def diag_unlock(fd: int, key_hex: str, iv_hex: str) -> None:
    """Enable SMART and run 0xC000 -> AES-128-CBC -> 0xC001 diagnostic unlock."""
    if len(key_hex) != 32 or len(iv_hex) != 32:
        raise ValueError("Unlock key and IV must each be 32 hex characters (16 bytes).")
    sg_ata_12(fd, CDB_ENABLE_SMART, b"", outgoing=False, timeout_ms=5000)
    pkt0 = struct.pack("<H", 0xC000) + b"\x00" * 510
    sg_ata_12(fd, SCT_WR_E0, pkt0, outgoing=True, timeout_ms=5000)
    sg_ata_12(fd, SCT_RD_E0, bytes(512), outgoing=False, timeout_ms=5000)
    e1, _ = sg_ata_12(fd, SCT_RD_E1_1, bytes(512), outgoing=False, timeout_ms=5000)

    proc = subprocess.run(
        ["openssl", "enc", "-aes-128-cbc", "-nopad", "-K", key_hex, "-iv", iv_hex],
        input=e1[0x100:0x200],
        capture_output=True,
        check=True,
    )
    if len(proc.stdout) != 256:
        raise RuntimeError(f"Unexpected AES response length: {len(proc.stdout)}")

    pkt1 = bytearray(512)
    struct.pack_into("<HH", pkt1, 0, 0xC001, 0x0001)
    pkt1[0x100:0x200] = proc.stdout
    sg_ata_12(fd, SCT_WR_E0, bytes(pkt1), outgoing=True, timeout_ms=5000)
    resp, _ = sg_ata_12(fd, SCT_RD_E0, bytes(512), outgoing=False, timeout_ms=5000)
    w5, _, w7, w8 = struct.unpack_from("<HHHH", resp, 10)
    if w5 != 0 or w7 != 0 or w8 != 0xC001:
        raise RuntimeError(f"DiagUnlock rejected: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")
    print("DiagUnlock OK", flush=True)


def poll_sct_e0(fd: int, label: str, max_polls: int = 240, delay: float = 0.05) -> tuple[int, int, int]:
    """Poll SCT 0xD5/E0 until SandForce busy status (w5=0x0005) clears."""
    for i in range(max_polls):
        resp, dur_ms = sg_ata_12(fd, SCT_RD_E0, bytes(512), outgoing=False, timeout_ms=10000)
        w5, _, w7, w8 = struct.unpack_from("<HHHH", resp, 10)
        if w5 != 0x0005:
            print(f"{label} poll[{i}]: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x} ({dur_ms}ms)", flush=True)
            return w5, w7, w8
        time.sleep(delay)
    raise RuntimeError(f"{label} timed out waiting for 0xD5/E0 completion")


def upload_vic_0x92(fd: int, vic_bytes: bytes, label: str) -> None:
    """Stream a 512-byte padded .vic image via ATA 0x92/03."""
    rem = len(vic_bytes) % 512
    padded = vic_bytes + (b"\x00" * (512 - rem) if rem else b"")
    total_sec = len(padded) // 512
    off_sec = 0
    print(f"Uploading {label} ({len(vic_bytes)} bytes = {total_sec} sectors) via ATA 0x92/03...", flush=True)
    while off_sec < total_sec:
        nsec = min(128, total_sec - off_sec)
        chunk = padded[off_sec * 512 : (off_sec + nsec) * 512]
        cdb = [
            0xA1, 0x0A, 0x26, 0x03, nsec, 0x00,
            off_sec & 0xFF, (off_sec >> 8) & 0xFF, 0x00, 0x92, 0x00, 0x00,
        ]
        _, dur_c = sg_ata_12(fd, cdb, chunk, outgoing=True, timeout_ms=60000)
        off_sec += nsec
        print(f"  0x92/03 chunk {off_sec}/{total_sec} sectors OK ({dur_c} ms)", flush=True)


def download_mfb(fd: int, mfb_path: Path) -> None:
    """Upload MFB .vic from 306ABBR0 ROM mode and wait for 60AABBM0."""
    upload_vic_0x92(fd, mfb_path.read_bytes(), mfb_path.name)
    time.sleep(0.1)
    deadline = time.monotonic() + 8.0
    last_err = None
    while time.monotonic() < deadline:
        time.sleep(0.25)
        try:
            ident = identify(fd)
            if ident[1] == "60AABBM0":
                print(f"MFB booted cleanly: {ident}", flush=True)
                return
        except Exception as exc:
            last_err = exc
    raise RuntimeError(f"MFB did not reach 60AABBM0 within 8s (last_err={last_err})")


def run_probe_only(fd: int, unlock_key: str, unlock_iv: str) -> int:
    """Request diagnostic data (IDENTIFY, optional 0xC02C/0xC008)."""
    ident = identify(fd)
    print(f"IDENTIFY: model={ident[0]!r} fw={ident[1]!r} serial={ident[2]!r} sectors={ident[3]}")
    if unlock_key or unlock_iv:
        diag_unlock(fd, unlock_key, unlock_iv)
    try:
        pkt_uid = struct.pack("<HH", 0xC02C, 0x0000) + b"\x00" * 508
        sg_ata_12(fd, SCT_WR_E0, pkt_uid, outgoing=True, timeout_ms=5000)
        w5, w7, w8 = poll_sct_e0(fd, "ReadUniqueID")
        if w5 == 0 and w7 == 0 and w8 == 0xC02C:
            uid_raw, _ = sg_ata_12(fd, SCT_RD_E1_1, bytes(512), outgoing=False, timeout_ms=5000)
            nonzero = sum(1 for b in uid_raw if b != 0)
            print(f"0xC02C(0) NAND Unique ID buffer: {nonzero}/512 nonzero bytes, head={uid_raw[:32].hex()}")
    except Exception as exc:
        print(f"0xC02C(0) skipped/unsupported in current mode: {exc}")

    try:
        pkt_cdu = struct.pack("<HH", 0xC008, 0x0000) + b"\x00" * 508
        sg_ata_12(fd, SCT_WR_E0, pkt_cdu, outgoing=True, timeout_ms=5000)
        w5, w7, w8 = poll_sct_e0(fd, "ReadCDU")
        if w5 == 0 and w7 == 0 and w8 == 0xC008:
            cdu, _ = sg_ata_12(fd, SCT_RD_E1_7, bytes(7 * 512), outgoing=False, timeout_ms=5000)
            print(f"0xC008(0) ReadCDU OK ({len(cdu)}B); cust_stamp={cdu[0x608:0x618].hex()}")
    except Exception as exc:
        print(f"0xC008(0) skipped/unavailable (expected if Root is missing or locked): {exc}")
    return 0


def build_topology(packages: int, ce_per_pkg: int, sig16: int, layout: str) -> bytes:
    """Build 84-byte SandForce TopologyTable."""
    if packages * ce_per_pkg != 32:
        raise ValueError("Built-in generator expects 32 total CEs; pass --topology-hex for other counts.")
    topo = bytearray(84)
    topo[0] = packages
    topo[1] = (sig16 >> 8) & 0xFF
    topo[2] = sig16 & 0xFF
    topo[3] = 0x00
    for i in range(packages):
        topo[4 + i] = ce_per_pkg
    pos = 0
    if layout == "phys":
        for ce in (0, 2, 1, 3):
            for lane in range(4):
                for bus in range(2):
                    topo[20 + pos] = (bus & 1) | ((lane & 3) << 1) | ((ce & 3) << 3)
                    pos += 1
    elif layout == "asc":
        for idx in range(32):
            topo[20 + idx] = idx
    else:
        raise ValueError(f"Unsupported layout: {layout}")
    return bytes(topo)


def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(description="Probe, MFB-boot, format (0xC003), stamp (0xC008), and flash SF-2281 drives.")
    p.add_argument("--device", required=True, help="Target SCSI generic path (e.g. /dev/sg0)")
    p.add_argument("--vic", help="Client firmware .vic image (required unless --probe-only)")
    p.add_argument("--mfb-vic", help="Optional MFB .vic image to upload if drive is in 306ABBR0")
    p.add_argument("--probe-only", action="store_true", help="Run vendor diagnostics without formatting")
    p.add_argument("--sectors", type=int, default=500118192, help="LBA48 sector count (default: 500118192)")
    p.add_argument("--sector-size", type=int, default=512, help="Logical sector size in bytes (default: 512)")
    p.add_argument("--sig", default="0xBBD3", help="16-bit Hynix TopologyTable signature in hex (default: 0xBBD3)")
    p.add_argument("--layout", choices=("phys", "asc"), default="phys", help="Topology CE ordering (default: phys)")
    p.add_argument("--packages", type=int, default=16, help="NAND package count (default: 16)")
    p.add_argument("--ce-per-pkg", type=int, default=2, help="CE pins per package (default: 2)")
    p.add_argument("--topology-hex", help="Optional 168-hex-char (84-byte) custom TopologyTable")
    p.add_argument("--bbs", default="1,879,1", help="Bad-block scan flags 'enable,length,max_bits' (default: 1,879,1)")
    p.add_argument("--no-external-wp", action="store_true", help="Do not set EXTERNAL_WRITE_PROTECT bit 0x04 at 0x1E")
    p.add_argument("--skip-stamp", action="store_true", help="Skip 0xC008 Customer ID stamp (cdu[0x608:0x618] = vic[0x30:0x40])")
    p.add_argument("--backup-cdu", help="New path for device settings AFTER format, before identity changes")
    p.add_argument("--unlock-key", default=os.environ.get("SF_UNLOCK_KEY", ""), help="Optional 32-hex AES key (or SF_UNLOCK_KEY)")
    p.add_argument("--unlock-iv", default=os.environ.get("SF_UNLOCK_IV", ""), help="Optional 32-hex AES IV (or SF_UNLOCK_IV)")
    p.add_argument("--yes-destroy-data", action="store_true", help="Required confirmation that all SSD data will be erased")
    return p.parse_args()


def main() -> int:
    args = parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Must run as root (SG_IO access requires root).")

    sg_path = Path(args.device)
    ensure_unmounted_sg(sg_path)

    if args.probe_only:
        if args.yes_destroy_data:
            raise SystemExit("Do not combine probe and erase modes.")
        fd = os.open(str(sg_path), os.O_RDWR)
        try:
            return run_probe_only(fd, args.unlock_key, args.unlock_iv)
        finally:
            os.close(fd)

    if not args.vic:
        raise SystemExit("Must pass --vic <client.vic> unless --probe-only is set.")
    if not args.yes_destroy_data:
        raise SystemExit("Refusing destructive operations without --yes-destroy-data.")

    if args.backup_cdu and os.path.lexists(args.backup_cdu):
        raise SystemExit("Choose a new backup file before formatting.")

    vic_path = Path(args.vic)
    vic_data = vic_path.read_bytes()
    if len(vic_data) % 512 != 0 or len(vic_data) < 0x100:
        raise RuntimeError(f"Client .vic size must be a 512-byte multiple >= 256B, got {len(vic_data)}")
    print(f"Loaded {vic_path.name}: {len(vic_data)} bytes, sha256={hashlib.sha256(vic_data).hexdigest()}", flush=True)

    if args.topology_hex:
        topo_bytes = bytes.fromhex(args.topology_hex.replace(" ", ""))
        if len(topo_bytes) != 84:
            raise ValueError(f"--topology-hex must decode to 84 bytes, got {len(topo_bytes)}")
    else:
        sig16 = int(args.sig, 0) & 0xFFFF
        topo_bytes = build_topology(args.packages, args.ce_per_pkg, sig16, args.layout)

    bbs_parts = [int(x.strip()) for x in args.bbs.split(",")]
    if len(bbs_parts) != 3:
        raise ValueError("--bbs must have 3 comma-separated integers: enable,length,max_bits")

    fd = os.open(str(sg_path), os.O_RDWR)
    try:
        ident = identify(fd)
        print(f"Initial IDENTIFY: {ident}", flush=True)
        if ident[1] == "306ABBR0" and args.mfb_vic:
            download_mfb(fd, Path(args.mfb_vic))
            ident = identify(fd)

        if ident[1] != "60AABBM0":
            raise RuntimeError(f"Expected drive in MFB mode ('60AABBM0'), got {ident}")

        if args.unlock_key or args.unlock_iv:
            diag_unlock(fd, args.unlock_key, args.unlock_iv)
        else:
            print("No unlock key/IV supplied; assuming MFB session is already DiagUnlocked.", flush=True)

        payload = bytearray(512)
        struct.pack_into("<HH", payload, 0x00, 0xC003, 1)
        struct.pack_into("<IH", payload, 0x10, args.sectors, args.sector_size)
        struct.pack_into("<H", payload, 0x18, 0xDEAD)
        payload[0x1C] = 0x01
        payload[0x1E] = 0x00 if args.no_external_wp else 0x04
        payload[0x28] = 0x40
        struct.pack_into("<HHH", payload, 0x38, bbs_parts[0], bbs_parts[1], bbs_parts[2])
        payload[0x3E:0x92] = topo_bytes

        print(
            f"Sending 0xC003 Mode 1 (sectors={args.sectors}, sig=0x{topo_bytes[1]:02x}{topo_bytes[2]:02x}, "
            f"ext_wp={0 if args.no_external_wp else 1}, bbs={bbs_parts})...",
            flush=True,
        )
        _, dur_wr = sg_ata_12(fd, SCT_WR_E0, bytes(payload), outgoing=True, timeout_ms=600000)
        print(f"0xC003 command accepted in {dur_wr} ms; polling completion...", flush=True)
        w5, w7, w8 = poll_sct_e0(fd, "FORMAT", max_polls=240, delay=0.5)
        if not (w5 == 0 and w7 == 0 and w8 == 0xC003):
            raise RuntimeError(f"Format failed: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")
        print("FORMAT_COMPLETE", flush=True)
        time.sleep(2.0)

        if not args.skip_stamp:
            pkt0 = struct.pack("<HH", 0xC008, 0x0000) + b"\x00" * 508
            sg_ata_12(fd, SCT_WR_E0, pkt0, outgoing=True, timeout_ms=10000)
            poll_sct_e0(fd, "ReadCDU")
            cdu_before, dur_cdu = sg_ata_12(fd, SCT_RD_E1_7, bytes(7 * 512), outgoing=False, timeout_ms=10000)
            if args.backup_cdu:
                save_backup(args.backup_cdu, cdu_before)
            print(f"ReadCDU {len(cdu_before)}B ({dur_cdu}ms); old stamp={cdu_before[0x608:0x618].hex()}", flush=True)

            cdu_patched = bytearray(cdu_before)
            cdu_patched[0x608:0x618] = vic_data[0x30:0x40]
            pkt1 = struct.pack("<HH", 0xC008, 0x0001) + b"\x00" * 508
            sg_ata_12(fd, SCT_WR_E0, pkt1, outgoing=True, timeout_ms=10000)
            poll_sct_e0(fd, "WriteCDU-pre")
            sg_ata_12(fd, SCT_WR_E1_6, bytes(cdu_patched[0x200:0xE00]), outgoing=True, timeout_ms=10000)
            w5, w7, w8 = poll_sct_e0(fd, "WriteCDU-post")
            if not (w5 == 0 and w7 == 0 and w8 == 0xC008):
                raise RuntimeError(f"WriteCDU failed: w5={w5:#06x} w7={w7:#06x} w8={w8:#06x}")
            print(f"WriteCDU OK (new stamp={vic_data[0x30:0x40].hex()})", flush=True)
            time.sleep(2.0)

        upload_vic_0x92(fd, vic_data, vic_path.name)

        print("Upload completed; waiting 5s then probing IDENTIFY...", flush=True)
        time.sleep(5.0)
        try:
            result = identify(fd)
        except Exception as exc:
            print(f"Cannot verify the drive after upload: {exc}", file=sys.stderr)
            print("Stop. Recheck the physical disk, firmware and capacity before any more writes.", file=sys.stderr)
            return 2
        print(f"IDENTIFY after upload: {result}", flush=True)
        if result[1] in ("306ABBR0", "60AABBM0", "") or result[3] != args.sectors:
            print("Unexpected firmware state or sector count. Stop.", file=sys.stderr)
            return 2
        print("Check the installed firmware revision against your records before continuing.")
    finally:
        os.close(fd)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
