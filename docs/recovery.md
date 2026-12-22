# Repair the tested Intel Pro 2500

> [!WARNING]
> **This procedure erases all files on the SSD.** A device selection error can also erase the operating system.
> Stop if you need the files, cannot identify the disk or have different hardware.

Complete the [hardware and device checks](triage.md) first. This guide follows the repair of one 256 GB drive.
We wrote the original scripts for the test bench. The public examples have only had offline checks.

## Prepare the computer

- Use Linux with a native SATA port on an AHCI controller. Keep unrelated disks off this controller.
- Use the native SATA power cable. The test drive failed to start on one relay harness.
- Install the thermal pad and enclosure before sustained use.
- Install Python 3.9 or later, Bash, util-linux with `MOUNTPOINTS` support, smartmontools and the Flexible I/O Tester (`fio`).
- Use a C compiler, Linux headers and Make for `make test`.
- Use the correct runtime for your vendor tool. The recorded Genesis build used 32-bit Linux libraries.

Run the examples from the repository root. Replace every example path with the path you checked.
Keep logs and backups on a separate disk. Protect them from public access.

## Check the files before you start

| Item | Record from the successful run |
| --- | --- |
| Vendor manufacturing tool | `SF_Genesis` 1.7.0.01020130612, 32-bit |
| Manufacturing firmware package | `FW_PPRO_6_0_A_Release.1134440.release.0.mfp` |
| Drive configuration | [29726 XML file](../configs/29726-bbd3-wp.driveconfig) |
| Installed client firmware | Dell `29726_output1_LB7i.vic`, 600,576 bytes |
| Final sector count | 500,118,192 logical sectors of 512 bytes each |

The project does not distribute vendor software. Obtain the correct files and access rights from an authorized source.
The public scripts cannot obtain vendor credentials for you. Some optional vendor operations also require the OpenSSL command line tool.

1. Check the model, board revision and NAND markings against the [photos](triage.md).
2. Check your vendor package against the [reference hashes](results.md#file-identification).
3. Stop if you cannot confirm compatibility or obtain the necessary files.

The NAND packages have the marking `H27QDG8UDE8R-BCF`. The vendor catalog uses `H27QDG8UDE5R` in the configuration 29726 file names.
This combination worked on this board. The result does not establish that the two parts are interchangeable.

## 1. Confirm the starting state

1. Repeat the [device checks](triage.md#find-the-linux-device-names).
2. Check for `SandForce{200026BB}`, `306ABBR0` and 64 sectors.
3. Stop if any value differs.

The original failure put the drive in fallback mode. Leave J3 open if the drive starts in this mode.
The [final bench run](findings.md#board-and-power) started after a different firmware trial.
Do not bridge unidentified contacts. See the [board notes](findings.md#board-and-power) for the header locations.

## 2. Start the manufacturing firmware

The manufacturing firmware (MFB) prepares the flash for the operating firmware.
The following example requires a working vendor installation and a writable private log directory.

1. Check the physical port and the mapping to `/dev/sgN` again.
2. Start the vendor tool with the confirmed package and configuration.

```sh
LD_LIBRARY_PATH=/path/to/32bit/libs \
  /path/to/SF_Genesis -DOWNLOAD_MFB /dev/sgN \
  /path/to/FW_PPRO_6_0_A_Release.1134440.release.0.mfp \
  configs/29726-bbd3-wp.driveconfig \
  LOG=/path/to/private/mfb.log
```

3. Find firmware revision `60AABBM0` and `****** PASS ******` in the log.
4. Stop if either result is missing.
5. Keep the power on. Check the device mapping again.

This result confirms the MFB download only. The temporary capacity in this state can differ from the final capacity.

## 3. Format and install the operating firmware

> [!WARNING]
> The next command destroys user data. The settings backup occurs **after** the format.
> It cannot restore the previous drive state or any files.

1. Confirm the port, disk, SCSI generic device and MFB revision again.
2. Select a new backup file on another disk.
3. Use the example only in an authorized manufacturing session for the tested configuration.

```sh
sudo python3 tools/sf2281_recover.py \
  --device /dev/sgN \
  --vic /path/to/29726_output1_LB7i.vic \
  --sectors 500118192 \
  --backup-cdu /path/to/private/after-format.bin \
  --yes-destroy-data
```

4. Check for `FORMAT_COMPLETE`, `WriteCDU OK` and a completed firmware upload.
5. Check the final identification for `LB7i` and `500118192` sectors.
6. Stop on an error or an unexpected result. Save the log. Do not repeat the format automatically.

An interrupted SATA link can prevent the final check. Exit status 2 after upload means the result needs investigation.
A successful upload alone does not confirm a successful start.

## 4. Check the drive after restart

> [!CAUTION]
> Detaching the AHCI controller disconnects every device on that controller.
> Use a normal system shutdown for this procedure.

1. Shut down the computer.
2. Disconnect power before you touch the board.
3. Check the thermal pad and enclosure.
4. Check that J3 is open.
5. Restore power and start the computer.
6. Repeat the [device checks](triage.md#find-the-linux-device-names) with the new device names.
7. Check the firmware and capacity again with `sudo smartctl -i /dev/sdX`.

The test drive first reported `SandForce[1134440]` with a generic serial number.
We recorded the Intel model and label identity in a separate operation.

## 5. Check the identity and health information

The optional [identity tool](../tools/sf2281_productize.py) reads or changes the drive settings (CDU).
It requires authorized diagnostic access. The format and identity operations use separate sessions.

1. Compare the reported identity with the original label.
2. Skip identity changes if the original fields are already correct.
3. Stop if the label is missing or unreadable.
   Never copy identifiers from a different drive.
4. Use the following command for inspection only. Keep the output private.

```sh
sudo python3 tools/sf2281_productize.py --device /dev/sgN --read-only
```

5. Review `python3 tools/sf2281_productize.py --help` before you consider any persistent change.

Writes require `--yes-write-identity` and a new `--backup-before` path.
The tool restricts writes to the documented model states, firmware revision and sector count.
Use `--serial` and `--wwn` only for the exact values on the original label.
The WWN has 16 hexadecimal digits. The serial number has a maximum of 20 ASCII characters.
Use a different new file for `--backup-after`. Keep both files private.
The sample SMART table controls which health attributes the drive reports. It cannot restore historical wear data.

After an authorized change, check the readback for each field. Repeat the [restart checks](#4-check-the-drive-after-restart).
Stop if any value differs from the label or the expected firmware and capacity.

Continue to [verification](verification.md) when the drive reports its own serial number and full capacity.
