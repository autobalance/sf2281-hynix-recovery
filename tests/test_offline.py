"""No privileged operations. Use only synthetic inventory and offline job text."""

import configparser
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import target_guard as guard
import verification_job as job


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.part = dict(name="sda1", type="part", ro=False, mountpoints=[None])
        self.disk = dict(name="sda", type="disk", ro=False, mountpoints=[None],
                         children=[self.part])
        self.inv = {"blockdevices": [self.disk]}

    def test_idle(self):
        guard.check_inventory("sda", self.inv)

    def test_refuse_busy(self):
        for points in (["/"], [None, "/boot"], ["[SWAP]"], None):
            with self.subTest(points=points), self.assertRaises(RuntimeError):
                self.part["mountpoints"] = points
                guard.check_inventory("sda", self.inv)

    def test_refuse_stacked(self):
        self.part["children"] = [dict(self.part, type="crypt")]
        with self.assertRaises(RuntimeError):
            guard.check_inventory("sda", self.inv)

    def test_refuse_wrong_disk(self):
        with self.assertRaises(RuntimeError):
            guard.check_inventory("sdb", self.inv)
        self.inv["blockdevices"].append(self.disk)
        with self.assertRaises(RuntimeError):
            guard.check_inventory("sda", self.inv)

    def test_refuse_invalid_nodes(self):
        with self.assertRaises(RuntimeError):
            guard.check_disk(Path("/dev/sda1"))
        with self.assertRaises(RuntimeError):
            guard.ensure_unmounted_sg(Path("/tmp/sg1"))

    def test_private_backup(self):
        with tempfile.TemporaryDirectory() as directory:
            file = Path(directory) / "backup"
            guard.save_backup(str(file), b"before")
            self.assertEqual(file.stat().st_mode & 0o077, 0)
            with self.assertRaises(FileExistsError):
                guard.save_backup(str(file), b"after")
            self.assertEqual(file.read_bytes(), b"before")

    def test_refuse_shared_controller(self):
        pci = Path("/fake/0000:00:17.0")
        def entries(path):
            if path.name == "devices":
                return iter([pci])
            if path == Path("/sys/block"):
                return iter([pci / "sda", pci / "sdb"])
            raise AssertionError(path)
        def resolve(path, **_):
            return {"0000:00:17.0": pci, "driver": Path("ahci"),
                    "iommu_group": Path("9")}.get(path.name, path)
        with patch.object(Path, "resolve", resolve), patch.object(Path, "iterdir", entries), \
                patch.object(guard, "check_disk", return_value=pci / "port"), \
                self.assertRaisesRegex(RuntimeError, "shared"):
            guard.check_controller(pci.name, "/dev/vfio/9", Path("/dev/sda"))


class VerificationTests(unittest.TestCase):
    def test_coverage(self):
        for size in (4096, 1048576, 256060514304, 120034123776):
            with self.subTest(size=size):
                cfg = configparser.ConfigParser(allow_no_value=True)
                cfg.read_string(job.render("/dev/sdx", size))
                self.assertEqual(cfg["global"]["rw"], "read")
                self.assertEqual(cfg["global"]["allow_file_create"], "0")
                cursor = 0
                for section in cfg.sections()[1:]:
                    self.assertEqual(cfg[section].getint("offset"), cursor)
                    self.assertGreater(cfg[section].getint("size"), 0)
                    cursor += cfg[section].getint("size")
                self.assertEqual(cursor, size)

    def test_explicit_write(self):
        text = job.render("/dev/sdx", 256060514304, True)
        self.assertIn("rw=write", text)
        self.assertIn("offset=256060162048", text)
        self.assertIn("size=352256", text)

    def test_invalid_job(self):
        for path, size in (("/dev/sdx1", 4096), ("/dev/sdx", 0), ("/dev/sdx", 4608)):
            with self.assertRaises(ValueError):
                job.render(path, size)

    def test_mismatch(self):
        args = ["job", "--disk", "/dev/sdx", "--serial", "expected", "--bytes", "4096"]
        with patch.object(sys, "argv", args), patch.object(job, "check_disk"), \
                patch.object(Path, "read_text", return_value="8"), \
                patch.object(subprocess, "check_output", return_value="wrong"), \
                patch("sys.stderr"), self.assertRaises(SystemExit):
            job.main()


class PackagingTests(unittest.TestCase):
    def test_cli_imports(self):
        for tool in (ROOT / "tools").glob("*.py"):
            if tool.name != "target_guard.py":
                subprocess.run([sys.executable, "-B", str(tool), "--help"],
                               check=True, stdout=subprocess.DEVNULL)

    def test_identity_needs_confirmation(self):
        import sf2281_productize as identity
        args = ["tool", "--device", "/dev/sg0", "--serial", "EXAMPLE"]
        with patch.object(sys, "argv", args), patch.object(identity.os, "geteuid", return_value=0), \
                patch.object(identity, "ensure_unmounted_sg") as check:
            with self.assertRaisesRegex(SystemExit, "yes-write-identity"):
                identity.main()
            check.assert_not_called()

    def test_drive_config(self):
        xml = ElementTree.parse(ROOT / "configs/29726-bbd3-wp.driveconfig")
        self.assertEqual(xml.findtext("CONFIGURATION_ID"), "29726")
        self.assertEqual(xml.findtext("MAX_LBA_COUNT_FOR_512B_SECTORS"), "0,500118192,500118192")
