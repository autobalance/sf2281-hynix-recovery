"""Refuse ambiguous Linux disk mappings and visible users of a disk."""

import json
import os
from pathlib import Path
import re
import stat
import subprocess


def check_inventory(disk: str, inventory: dict) -> None:
    devices = inventory["blockdevices"]
    if len(devices) != 1 or devices[0]["name"] != disk:
        raise RuntimeError("Cannot verify the target disk.")

    def check(row, kind):
        # lsblk reports active swap as [SWAP]. Reject all stacked devices.
        points = row["mountpoints"]
        if (row["type"] != kind or not isinstance(points, list)
                or any(points) or row["ro"] not in (False, 0)):
            raise RuntimeError(f"Busy, mapped or read-only device: {row['name']}")
        for child in row.get("children", []):
            if kind != "disk":
                raise RuntimeError("Unexpected device below a partition.")
            check(child, "part")

    check(devices[0], "disk")


def save_backup(path: str, data: bytes) -> None:
    """Create a private backup and refuse existing files and symbolic links."""
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def check_disk(path: Path) -> Path:
    if not re.fullmatch(r"/dev/sd[a-z]+", str(path)):
        raise RuntimeError("Specify a whole SATA disk as /dev/sdX.")
    disk = Path("/sys/block") / path.name
    info = path.lstat()
    sys_node = f"/sys/dev/block/{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"
    if not stat.S_ISBLK(info.st_mode) or not disk.samefile(sys_node):
        raise RuntimeError("Disk node does not match sysfs.")
    for node in [disk, *disk.glob(f"{disk.name}[0-9]*")]:
        if any((node / "holders").iterdir()):
            raise RuntimeError(f"Active block mapping on {node.name}.")
    raw = subprocess.check_output(
        ["lsblk", "--json", "--tree", "-o", "NAME,TYPE,RO,MOUNTPOINTS", str(path)], text=True)
    check_inventory(path.name, json.loads(raw))
    return (disk / "device").resolve(strict=True)


def ensure_unmounted_sg(sg_path: Path) -> Path:
    if not re.fullmatch(r"/dev/sg[0-9]+", str(sg_path)):
        raise RuntimeError("Specify the exact /dev/sgN character device.")
    sg = Path("/sys/class/scsi_generic") / sg_path.name
    info = sg_path.lstat()
    if not stat.S_ISCHR(info.st_mode) or not sg.samefile(
            f"/sys/dev/char/{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"):
        raise RuntimeError("SCSI generic node does not match sysfs.")
    device = (sg / "device").resolve(strict=True)
    names = list((device / "block").iterdir())
    if len(names) != 1:
        raise RuntimeError("Expected one whole disk on this SCSI device.")
    path = Path("/dev") / names[0].name
    if check_disk(path) != device:
        raise RuntimeError("SCSI generic and disk paths disagree.")
    print(f"Checked {sg_path} -> {path} ({device})", flush=True)
    return path


def check_controller(bdf: str, group: str, path: Path) -> None:
    if not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]", bdf):
        raise RuntimeError("Invalid PCI address.")
    if not re.fullmatch(r"/dev/vfio/[0-9]+", group):
        raise RuntimeError("Invalid VFIO group.")
    pci = (Path("/sys/bus/pci/devices") / bdf).resolve(strict=True)
    if (pci / "driver").resolve(strict=True).name != "ahci":
        raise RuntimeError("The selected controller must use ahci.")
    iommu = (pci / "iommu_group").resolve(strict=True)
    if iommu.name != Path(group).name or [p.name for p in (iommu / "devices").iterdir()] != [bdf]:
        raise RuntimeError("The PCI controller needs its own matching IOMMU group.")
    if pci not in check_disk(path).parents:
        raise RuntimeError("The disk is not on this controller.")
    devices = [p.name for p in Path("/sys/block").iterdir()
               if pci in p.resolve(strict=True).parents]
    if devices != [path.name]:
        raise RuntimeError(f"Controller is shared or ambiguous: {devices}")


if __name__ == "__main__":
    import sys
    if len(sys.argv) != 4:
        raise SystemExit("Expected PCI address, group path and disk path.")
    check_controller(sys.argv[1], sys.argv[2], Path(sys.argv[3]))
