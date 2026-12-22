# Test report · 13 December 2026

One Intel Pro 2500 returned to its full capacity. Two full read checks found no checksum errors.
The temperature readings require investigation.

## Identification

| Stage | Reported model | Firmware | Logical sectors |
| --- | --- | --- | ---: |
| Original label | `INTEL SSDSC2BF256A5 SATA 256GB` | `LB1i` | — |
| Fault | `SandForce{200026BB}` | `306ABBR0` | 64 |
| Manufacturing session | `SandForce` | `60AABBM0` | 500,000,000 |
| After firmware transfer | `SandForce[1134440]` | `LB7i` | 500,118,192 |
| After identity restoration and restart | `INTEL SSDSC2BF256A5 SATA 256GB` | `LB7i` | 500,118,192 |

The final capacity was 500,118,192 × 512 = **256,060,514,304 bytes**. The SATA link ran at 6.0 Gb/s.

## Data checks

We used fio 3.28 with direct I/O, changing data and CRC32C verification.
The full job used 256,060,162,048 bytes in 1 MiB blocks plus 352,256 bytes in 4 KiB blocks.
The final region started immediately after the main region. Together they covered the entire logical disk.

| Test | Final result |
| --- | --- |
| Random 4 KiB writes and verification, 4 GiB total | 167 MB/s write, 204 MB/s read, zero errors |
| Mixed 4 KiB workload, 180 seconds | 78.7 MB/s in each direction, zero errors |
| Full write and immediate verification | Main region 277 MB/s write and 541 MB/s read. Both regions passed. |
| Read verification after a power cycle | Main region 545 MB/s. Both regions passed. No host writes in final disk statistics. |

The operator recorded approximately 13 minutes without power. The SMART power cycle count increased from 3 to 4.
The raw value of attribute 241 stayed at 8726 during the second verification.
We used the final fio summaries. Intermediate status reports in the original `--verify_only` log show misleading write statistics.

After verification, the operator discarded the full logical range. This optional operation removed the test pattern.
The [selected log lines](examples/verification.txt) omit the drive identifiers, host paths, timestamps and process IDs.

## Temperature

| Measurement point | Current | Recorded maximum |
| --- | ---: | ---: |
| Before testing | 57 °C | 80 °C |
| After random tests | 70 °C | 80 °C |
| After full write and verification | 79 °C | 85 °C |
| Before the second verification | 52 °C | 85 °C |
| After the second verification | 73 °C | 85 °C |
| Final | 71 °C | 85 °C |

The enclosure and thermal pad were in place. The drive reported a recommended maximum of 65 °C and a limit of 70 °C.
Its over-temperature counter still reported zero. We have no independent temperature measurement to resolve that discrepancy.
Check the sensor readings and cooling before further load tests.

The drive reported SMART `PASSED`. Attributes 5, 183, 184, 187 and 199 showed zero at the end.
The firmware had already remapped blocks during the format. These later counters cannot exclude previous defects.

## File identification

These SHA-256 values identify the files used on the bench. A matching hash does not establish compatibility with another drive.

```text
8334e9d1ec3baec57bbfb1e48a43a374207e2eebf8895047d2620ec5b5aea3fa  SF_Genesis
989d5686d9001f6db19516215d0bb33d6be415c5c966d5e9b279892d735e5f13  FW_PPRO_6_0_A_Release.1134440.release.0.mfp
20a071e30db6e6be8247c3a1d72a74c57efc5e98e353d0fa8777a1a2abb08707  29726_output1_LB7i.vic
```

[Technical findings](findings.md) · [Verification procedure](verification.md) · [Project overview](../README.md)
