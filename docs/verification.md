# Verify the repaired SSD

> [!WARNING]
> The write test erases the entire disk. Skip the write test if you need any data on the drive.
> Never run a saved job after the device mapping changes.

## 1. Check the drive

1. Install the enclosure and thermal pad with power off.
2. Start Linux. Disable automatic mounting.
3. Repeat the [device checks](triage.md#find-the-linux-device-names).
4. Replace `sdX` with the whole disk name in each command.
5. Record the health information and reported temperature.

```sh
sudo smartctl -a /dev/sdX
sudo smartctl -l scttemp /dev/sdX
sudo blockdev --getsize64 /dev/sdX
fio --version
```

6. Check the model, label serial, firmware, logical sector size and byte count.
7. Stop if the drive still reports a generic identity or the wrong capacity.
8. Check the manufacturer's temperature limits and the sensor readings before you apply a load.

> [!CAUTION]
> The [test drive](results.md#temperature) reported 85 °C with its enclosure installed.
> Monitor temperature during each test. Stop if readings are unreliable or exceed the applicable limits.
> Investigate cooling and sensor accuracy before you continue.

## 2. Prepare the write test

Use the Flexible I/O Tester. The recorded run used fio 3.28.
The [job generator](../tools/verification_job.py) checks the current label serial, capacity and visible disk users.
It prints a job without starting fio. The job contains the current disk name.

1. Choose an empty working directory outside the target disk for both job files.
2. Run these examples from the repository root. Replace the output paths with your working directory paths.
3. Replace `LABEL_SERIAL` with the serial number from your drive.
4. Replace `EXPECTED_BYTES` with the expected capacity in bytes from an independent specification.

For the tested 256 GB drive, the expected value is `256060514304`.
The generator refuses a mismatch. It also rejects sizes that are not multiples of 4 KiB.

```sh
python3 tools/verification_job.py --disk /dev/sdX --serial LABEL_SERIAL \
  --bytes EXPECTED_BYTES --erase-and-write > /path/to/work/write.fio
```

5. Stop if the command fails. Inspect the job before you use it.
6. Check the disk path, `rw=write` and the size of each region.

The main region uses 1 MiB blocks. The remainder uses 4 KiB blocks.
The job omits empty regions. The sum of the region sizes must equal the capacity in bytes.

## 3. Write and verify

> [!WARNING]
> The next command overwrites all logical sectors. The job does not check the serial number again.
> Confirm the physical port, serial number and disk path immediately before you run fio.

```sh
sudo fio /path/to/work/write.fio
```

1. Wait for the final report. Check for `err= 0` in every region.
2. Check the write and read byte counts. Stop on any verification error.
3. Check the temperature and kernel messages. Stop on link resets or I/O errors.
4. Record the power cycle count and the raw value of SMART attribute 241 if available.

The job uses changing test data and CRC32C checksums. A zero-filled test can give misleading results on a controller that compresses data.

## 4. Verify after a power cycle

1. Shut down the host normally.
2. Remove power from the SSD and record the interval.
3. Restore power. Start the host without mounting the SSD.
4. Repeat the [initial checks](#1-check-the-drive) with the current device names.
5. Compare the port, model, serial, firmware and capacity with your records.
6. Generate a **new** read job. Use the original serial and expected byte count.

```sh
python3 tools/verification_job.py --disk /dev/sdX --serial LABEL_SERIAL \
  --bytes EXPECTED_BYTES > /path/to/work/read.fio
```

7. Check for `rw=read`. Compare the offsets and sizes with the write job.
8. Confirm the target again. Use fio's read-only guard.

```sh
sudo fio --readonly /path/to/work/read.fio
```

9. Check the final results for every region. Expect zero errors and zero writes.
10. Compare the health, temperature and kernel logs with the earlier records.

The original test used `--verify_only`. This guide uses a separate read job to reduce the risk of an accidental rewrite.
We tested the new jobs on a temporary file and confirmed that a changed byte causes a verification error.

## 5. Decide whether to keep the test data

You can leave the test pattern in place. A full discard (TRIM) is optional and removes the pattern.
Do not discard the data before the last verification. A successful discard alone cannot prove secure erasure.

These checks cover the logical address range. They cannot establish long-term retention or remaining service life.
See the [measured results](results.md).
