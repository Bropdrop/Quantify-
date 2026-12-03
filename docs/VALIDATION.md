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

## Android validation

Thirteen instrumented tests are included for an actual Android 14 runtime. CI
builds the debug app and test APKs, then runs the tests on an API 34 emulator.
The presence of a workflow or test definition is not proof of execution. Consult
the matching Actions run and Android evidence artifact for its result.
Physical-device testing has not been performed in this environment.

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
