# Rules for work on an SSD

Read [the device checks](docs/triage.md) before you use hardware.

1. Stop if the owner needs files from the SSD.
2. Obtain authorization before you erase data or change firmware, identity or controller state.
3. Run `lsblk -b -o NAME,TYPE,SIZE,MODEL,SERIAL,TRAN,HCTL,MOUNTPOINTS` first.
4. Identify the operating system disk and the physical port of the target disk.
5. Check the mapping between the whole disk and its SCSI generic device before each operation.
6. Repeat the checks after each restart, power cycle or device scan.
7. Stop if a disk or partition is in use. Check mounts, swap, RAID and device mappings.
8. Never detach a controller that has another disk or an active device.
9. Keep photographs of labels, credentials, device configuration backups and raw logs private.

Start with the operating system inventory and ATA identification.
Vendor probes can change session state. The format, block test, fio write test and discard operations destroy data.

Read the [findings](docs/findings.md), [repair guide](docs/recovery.md) and [verification procedure](docs/verification.md).
Run `make test` from the repository root after edits. Use offline tests unless the owner requests hardware work.
