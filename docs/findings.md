# What happened on the test drive

This record covers one Intel Pro 2500, board `TEMPLESTAR_2.5_FAB2R`.
See the [hardware photos](triage.md), [repair procedure](recovery.md) and [test results](results.md).

## What the 32 KiB symptom meant

The controller started its fallback firmware. It reported `SandForce{200026BB}`, revision `306ABBR0` and 64 sectors.
The serial log reported `Root Not Found!`. The controller could not load the internal metadata it needed to start normally.
We did not establish what first damaged or made that metadata unavailable.

## Why the early format attempts stopped

The manufacturing firmware (MFB) reached the bad block scan and stopped with these messages.

```text
<MFB> HynixBadBlockDiscV3: Wrong signature 0x0000
<MFB> PANIC: file=src/flash/BadBlockDiscHynix.c line=354.
<MFB> PANIC: error=0x800F000A.
```

Changing the host configuration changed the reported value. The error by itself cannot tell us whether factory defect markers were lost.
We have no original factory list for comparison. We cannot draw conclusions about one-time programmable memory on other drives.

The [first successful scan](examples/0xbbd3-format-uart.txt) identified 16 packages.
That capture ends during the erase operation. Use the [longer capture](examples/full-recovery-uart.txt) to check the later stages.

| Evidence from the longer capture | Interpretation |
| --- | --- |
| `#package: 16 (signature: 0xBBD3)` | The MFB accepted the package configuration on this sample. |
| `Total Bad Block number is: 46 out of 67840` | The initial scan reported 46 bad blocks. |
| Eight distinct `Erase Error: rblock=` values | The firmware reported remaps during erase. Individual remap lines can refer to the same block. |
| `Options:0004` and `RootInit: WP Circuit Present (dynamic)` | The successful run recognized the board's write protection circuit. |
| `Download Microcode PASS!` and `SATA_UPDATE_COMPLETE` | The firmware transfer completed. A separate restart confirmed operation. |

The [configuration file](../configs/29726-bbd3-wp.driveconfig) records the settings for this board.
The [early address table](examples/29726-logical-pairs.csv) lists possible package assignments from an earlier test.
It does not establish the factory wiring order. Do not use it as a replacement configuration.

## Board and power

J1 is the four-hole UART header. We recorded a transmit signal on pin 2 and ground on pin 4.
The bench notes give approximately 2.85 V at idle, 115200 baud, eight data bits, no parity and one stop bit.
The [photograph](triage.md) identifies the header. It does not verify electrical polarity or numbering on a different board.

J3 is the two-hole boot header on this board. The drive originally entered fallback mode without a jumper.
The final run used J3 to return to fallback mode after an earlier firmware trial.
Normal operation requires J3 open.

One bench setup produced `EVD-AEEEEEEE` and `0x80030002` during startup.
The same trial firmware started on direct SATA power after we removed the relay harness.
The final 256 GB run also used direct power. We did not record a voltage waveform to isolate the cause.

## Firmware and identity

An earlier trial used a 240 GB configuration. That trial helped identify the power problem.
It did not meet the drive's capacity specification. The final run used configuration 29726 and Dell LB7i.

The vendor log identifies Genesis version 1.7.0. We cannot infer the defaults of all tool releases from this log.
A `Bad Cust Cfg Check` error indicates a problem with the firmware customer configuration. Stop and verify the vendor package.

After the transfer, the drive reported `SandForce[1134440]`, serial `1` and the correct capacity.
A separate operation restored the label identity and set up 22 SMART attributes.
SMART is the drive's self-monitoring and reporting system. Its current counters cannot reconstruct the drive's earlier history.

## Limits of the result

The [test report](results.md) covers logical sectors and one power cycle.
The procedure erased the original data. It did not recover files or prove long-term reliability.
We did not test an Intel 535 or a second Pro 2500.
