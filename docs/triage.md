# Identify the SSD

> [!WARNING]
> Stop if you need the files on this drive. Do not format, initialize, test or update the drive.
> A drive that reports 32 KiB can still contain user data.

## Identify the hardware with power off

1. Shut down the computer.
2. Disconnect power before you open the enclosure.
3. Record the model, serial number, board number, firmware and world wide name (WWN) from the label.
4. Keep this record private.
5. Compare both sides of the printed circuit board with the photos below.

| Item | Tested drive |
| --- | --- |
| Label | `INTEL SSDSC2BF256A5 SATA 256GB`, `LB1i` |
| Assembly | PBA `J10753-201`, SA `H96026-201` |
| Board | `TEMPLESTAR_2.5_FAB2R` |
| Controller | SandForce SF-2281, marking `BF29AS41BB0` |
| NAND flash | 16 SK Hynix `H27QDG8UDE8R-BCF` packages, eight on each side |
| Flash ID in the test records | `AD DE 14 A7 42 4A` (first six bytes) |

![Controller side with SATA on the left, controller, J3, NAND and J1 marked](board/controller.png)

J1 is the four-hole serial port (UART). J3 is the two-hole boot header on this board.
The large unpopulated connector beside J3 is a different connector. Leave the headers open during initial checks.

![Reverse side with SATA on the left and eight NAND packages in three groups](board/reverse.png)

The photos show positions on one board. They do not establish a pin assignment on other boards.
Stop if the board, model or NAND markings differ. A matching capacity alone is insufficient.

## Find the Linux device names

> [!CAUTION]
> Disconnect unrelated storage from the test controller with the computer off.
> Use a separate controller for the operating system. Disable automatic mounting.
> Use a direct SATA connection and a native SATA power plug for these checks.

1. Start Linux with J3 open.
2. List the disks, their physical paths and their mount points.

```sh
lsblk -b -o NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,HCTL,MOUNTPOINTS
ls -l /dev/disk/by-path/
swapon --show
```

3. Match the physical SATA port to the SSD. A generic model or serial number can identify several drives.
4. Replace `sdX` below with the whole disk name. Do not select a partition.
5. Find the SCSI generic device (`sgN`) for that disk.

```sh
readlink -e /sys/block/sdX/device
ls -l /sys/block/sdX/device/scsi_generic/
lsblk -o NAME,TYPE,MOUNTPOINTS /dev/sdX
```

6. Replace `sgN` below with the name from the previous command.
7. Compare the two paths. They must match exactly.

```sh
readlink -e /sys/class/scsi_generic/sgN/device
```

8. Stop if either path is missing or ambiguous.
9. Stop if the disk or a partition has mounts, swap, RAID, encryption or other active users.
10. Record the physical port and both device names.
11. Repeat these checks after each restart, power cycle, firmware change or controller scan.

**Repeat the device check before each operation.** Linux can reuse the same name for another disk.
The software cannot check cables, other mount namespaces or every process that has a device open.

## Check the reported identity

Run the following command only after you identify the disk.

```sh
sudo smartctl -i /dev/sdX
```

| Result | Action |
| --- | --- |
| Correct Intel model and full capacity | Stop. This symptom differs from the test case. |
| `SandForce{200026BB}`, `306ABBR0`, 64 sectors of 512 bytes | Compare the label and board with the table above. |
| No drive, another identity or an unstable link | Stop. Check power, cabling and controller detection. |

The fallback firmware can omit health information. A missing SMART table alone does not establish a flash failure.
The serial log on the test drive also reported `Root Not Found!`. Root is internal controller metadata.

The public `--probe-only` option uses vendor diagnostics. It does not format the drive.
It cannot reliably identify the NAND family in fallback mode. A successful exit does not confirm that all optional queries succeeded.

If you accept complete data loss and the hardware matches, continue to the [repair guide](recovery.md).
