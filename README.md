# Intel Pro 2500 SSD repair · SandForce SF-2281

A 256 GB Intel SSD started reporting a capacity of 32 KiB. Linux identified it as `SandForce{200026BB}` with firmware `306ABBR0`.

We restored the full 256 GB. We wrote test data across the drive and verified it twice, including after a power cycle.
The drive reported a peak temperature of **85 °C**. The [test report](docs/results.md) explains this unresolved result.

> [!WARNING]
> **The repair erases user data.** Stop if you need files from the SSD.
> This project does not recover files or restore the original file system.

## Does this case match your drive?

| Hardware | Evidence |
| --- | --- |
| Intel Pro 2500 `SSDSC2BF256A5`, 256 GB, board `TEMPLESTAR_2.5_FAB2R` | One successful repair |
| SandForce `BF29AS41BB0`, 16 SK Hynix `H27QDG8UDE8R-BCF` packages | Components on the tested board |
| Other Pro 2500 boards, capacities and NAND types | Untested |
| Intel 535 and other SF-2281 drives | Untested |

The label on the test drive specified `LB1i`. We installed Dell firmware `LB7i`.
Several faults can give the same 32 KiB symptom. The firmware revision alone cannot identify the correct configuration.

## Start here

1. [Identify the drive and compare the board photos](docs/triage.md).
2. [Check the required files and review the repair procedure](docs/recovery.md).
3. [Check the capacity, temperature and data](docs/verification.md).
4. [Compare your results with the recorded tests](docs/results.md).

The public repository includes a [configuration file](configs/29726-bbd3-wp.driveconfig), source code and selected logs.
You must supply compatible vendor software and firmware. This repository does not include vendor binaries, licenses or credentials.

## Evidence and software

Read the [technical findings](docs/findings.md) for the investigation of `BadBlockDiscHynix.c:354` and error `0x800F000A`.

We used drive-specific scripts for the repair. We later adapted them for this repository.
**We have not repeated the repair with the public scripts.** Run `make test` for offline checks. These checks cannot confirm hardware compatibility.

| Tool | Purpose |
| --- | --- |
| [sf2281_recover.py](tools/sf2281_recover.py) | Check the drive or perform a destructive format and firmware upload |
| [sf2281_productize.py](tools/sf2281_productize.py) | Read or change identity and health reporting |
| [sf2281_flash_test.py](tools/sf2281_flash_test.py) | Erase and test selected flash blocks. Excluded from the repair procedure. |
| [Verification job generator](tools/verification_job.py) | Prepare a fio test for the specified capacity without opening a drive |

The other tools in [tools](tools/) were for experiments with the SATA controller and power relay. Leave them unused for this procedure.
Read the [operator rules](AGENTS.md) before you use automated tools.

The [MIT license](LICENSE) covers the original project software and documentation. It does not grant rights to third-party software or firmware.
