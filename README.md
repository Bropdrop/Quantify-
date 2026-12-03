# Quantify

**Inspect an Android app’s post-quantum signature on an older Android phone.**

Quantify is an experimental offline APK verifier for Android 14 and newer,
with a command-line tool sharing the same verification core. It performs actual
APK Signature Scheme v3.2 checks using pinned AOSP source and Bouncy Castle ML-DSA.
Signature validity and matching independently established publisher keys are
separate results.

Version: **0.1.0-alpha.1**. Scope: **inspection only**.

## What it checks

1. Imports one selected APK into private storage, counting actual bytes.
2. Applies explicit file and ZIP metadata limits before verification.
3. Runs the hybrid verification profile for API 37, independently of the host OS.
4. Requires overall upstream success **and** successful v3.2 verification.
5. Compares both current signer certificates with independently supplied SHA-256 pins.
6. Identifies the inspected snapshot by its SHA-256 and byte count.

The Android app declares **no permissions**. It uses the system document picker;
a selected cloud provider may itself use a network. Verification runs off the UI
thread. Inputs and pins are session-only; no enrollment occurs automatically.

## Read the result correctly

| Result | Meaning |
| --- | --- |
| `VERIFIED_HYBRID` | Supported hybrid signatures and protected contents verified. |
| `MATCHED_BOTH_PINS` | Both verified certificate fingerprints match the supplied expectations. |
| `UNENROLLED` | At least one expected fingerprint was not supplied. |
| `PIN_MISMATCH` | Signatures verify, but the keys differ from the expected publisher keys. |
| Failure, unsupported, or input rejection | No policy acceptance. |

`accepted: true` requires verified hybrid signatures **and both matching independent
pins**. A filename, certificate label, or key learned from the APK under inspection
is not an independent source of publisher trust. The policy pins exact current
certificates; automatic rotation is not implemented.

Quantify does not install or launch inspected APKs, scan for malware, prove an app
benign, protect all phone traffic, or upgrade Android’s installer. Package-ID
policy, persistent version floors, online revocation, split-package sets and an
installation handoff are not implemented. Native installability is `NOT_ASSESSED`.
The full-file fingerprint does not imply every signing-block record is signed.

## Build and run

Requirements: a full JDK 21, Python 3.9+, `patch`, and network access to resolve
pinned dependencies. Android builds additionally need platform `android-37.0` and build-tools
37.0.0. Gradle and the cryptographic artifact have recorded SHA-256 checks.

```sh
./gradlew -PhostOnly verifyProvenance :core:test :cli:installDist
./gradlew :app:assembleDebug :app:assembleDebugAndroidTest
./gradlew :app:connectedDebugAndroidTest
```

The final command requires an Android 14+ device/emulator. Inspected test-fixture
APKs are read as data, never installed. The development APK is
`app/build/outputs/apk/debug/app-debug.apk`; it is not production-signed.

A successful [Actions run](https://github.com/Bropdrop/Quantify-/actions) publishes
`quantify-experimental-debug-apk`, containing the test APK and its SHA-256 checksum.
The [validation record](docs/VALIDATION.md) links the first tested build and evidence.

```sh
cli/build/install/cli/bin/cli selected.apk
cli/build/install/cli/bin/cli selected.apk EXPECTED_CLASSICAL_CERT_SHA256 EXPECTED_PQ_CERT_SHA256
```

CLI exit codes: `0` means both pins and the verification policy matched; `2` means
an inspection report without acceptance; `3` means usage/import failure.
Fingerprints accept 64 hexadecimal digits with optional colons and whitespace.

## Evidence and design

- [Validation record](docs/VALIDATION.md)
- [Progress and next milestone](docs/PROGRESS.md)
- [Threat model](docs/THREAT_MODEL.md)
- [Acceptance inventory](docs/ACCEPTANCE.md)
- [Upstream compatibility findings](docs/UPSTREAM_COMPATIBILITY.md)
- [Source provenance](vendor/apksig/SOURCE.json)
- [Fixture provenance](fixtures/FIXTURE_MANIFEST.json)
- [GitHub Actions](https://github.com/Bropdrop/Quantify-/actions)

The source archive is pinned to AOSP `android-17.0.0_r1`, commit
`179f60df00d242f6bb22acf828b0884eac2d5f72`. Original bytes are preserved. A two-line
patch to the generated build copy recognizes BC’s exact `ML-DSA-65` and
`ML-DSA-87` key names. The examined published `apksig:9.5.3` artifact lacked the
v3.2 APIs and is not used.

[Android’s v3.2 specification](https://source.android.com/docs/security/features/apksigning/v3-2)
documents platform support starting at Android 17. Quantify provides a separate
application-level inspection; it does not change platform enforcement.

Original code is MIT-licensed; dependencies retain their licenses. See
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
