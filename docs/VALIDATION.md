# Validation record

Updated 2026-12-03. Experimental version `0.1.0-alpha.1`.

## Completed locally

The host suite passed **34 tests, zero failures, zero errors, zero skipped** on
OpenJDK 21.0.13.1 with Bouncy Castle 1.87. This establishes JVM results, not a
physical Android-device result.

Coverage includes a genuine AOSP hybrid APK with independent certificate pins;
absent/incorrect pins; seven original signed-malformed or stripped fixtures with
specific expected issues; protected-content tampering; truncated/malformed input;
actual 64 MiB stream boundaries; import cleanup/cancellation; and nine ZIP metadata
admission tests. Synthetic metadata boundary tests establish preflight behavior,
not valid signatures. All cryptographic positives use real signed fixtures.

JUnit reports are generated under `core/build/test-results/test/` (Gradle), or
`build/test-results/manual/` (manual compiler runner). GitHub Actions retains
reports as artifacts attached to the exact tested commit.

## Completed in CI

[Run 47136191017](https://github.com/Bropdrop/Quantify-/actions/runs/47136191017)
passed both jobs for source commit
`2d90b4cf635933d7b989f77e4f357a818978d392` on 2026-12-03.

- **34 host tests passed.** Source/fixture provenance checks and the CLI build passed.
- **Both Android debug APKs built successfully.**
- **13 instrumented tests passed on an Android 14 / API 34 x86_64 emulator:**
  zero failures, errors or skipped tests, confirmed from the JUnit XML artifact.
  Coverage includes native activity launch, valid hybrid signatures with independent
  pins, absent/incorrect pins, stripped and malformed signatures, inconsistent
  lineages, classical-only input and malformed input.

[Android test evidence](https://github.com/Bropdrop/Quantify-/actions/runs/47136191017/artifacts/15740770289)
contains the JUnit XML and HTML report. Physical-device testing has not been
performed in this environment.

The [experimental debug APK artifact](https://github.com/Bropdrop/Quantify-/actions/runs/47136191017/artifacts/15740565499)
contains the APK and its `SHA256SUMS`. The downloaded artifact and extracted APK
were checked against their recorded digests. APK size: **9,227,234 bytes**.
APK SHA-256:

```text
1dbc70d1496851afcbe446cd93cdf4fbd86145d9f064f7a49071d16adc21bfd7
```

This is a debug-signed test build. CI artifacts have a retention period; the source
commit and build instructions remain the reproducible starting point.

A local CLI smoke check also returned exit 0 and `MATCHED_BOTH_PINS` for the valid
fixture with both expected pins, and exit 2 with `UNENROLLED` for the same APK with
no pins. Both reports retained the same whole-file digest and verified signatures.

Only Quantify and its harness are installed. Inspected sample APKs are never
installed or executed.

## Dependency qualification

The original AOSP classifier incorrectly treated BC’s verified ML-DSA signer as
classical because of key-name differences. An isolated before/after JVM probe
showed three hybrid positives passing after the exact two-alias patch, with
thirteen malformed/stripped/lineage controls still rejected. See
`UPSTREAM_COMPATIBILITY.md` for source, patch, certificate and fixture hashes.

ML-DSA-87 alias classification was separately checked against a public certificate;
that is not a complete ML-DSA-87 APK verification test.

The API 34 simulation in this upstream source produced a misleading stripping
failure on a valid fixture. Native installability is therefore `NOT_ASSESSED`.

## Resource profile

| Bound | Limit |
| --- | --- |
| Actual imported bytes | 64 MiB |
| Advertised uncompressed manifest | 2 MiB; one nonempty manifest |
| Advertised uncompressed entry | 64 MiB |
| Sum of advertised uncompressed sizes | 256 MiB |
| ZIP entry count | 4,096 |

These tested admission limits are **not a global memory or CPU cap**. Broader
fuzzing, nested certificate/lineage budgets and hard process deadlines remain
future work. Comprehensive denial-of-service resistance has not been established.

## Not established

Native installer/Verified Boot enforcement, physical-device performance, hardware
PQ support, freshness/revocation, package-ID binding, persisted rollback policy,
split-package verification, safe installer handoff, independent security audit,
formal proof and market uniqueness have not been established.

`ACCEPTANCE.md` is a broader design inventory. Its unrun items remain unrun; the
host suite does not imply completion of that whole inventory.
