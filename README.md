# Quantify

Quantify is an experimental, offline Android APK verifier for post-quantum signatures.

The first milestone is an inspection-only prototype for Android 14 and newer. It will check the APK Signature Scheme v3.2 hybrid signature using a pinned AOSP verifier, then compare both current signing-certificate fingerprints with independently established expectations. Signature validity and publisher trust are separate results.

## Development status

Implementation and validation are in progress. This initial repository commit records the scope; it is not a working security product or a claim of device protection. The implementation will be proposed on a development branch with its tests, source provenance, and explicit limitations.

## Scope

- One user-selected APK, processed locally.
- Actual signature and protected-content verification.
- Explicit unsupported and failed outcomes.
- No installer, automatic publisher enrollment, production signing, or claim that a signed app is safe.

## Primary reference

[Android APK Signature Scheme v3.2](https://source.android.com/docs/security/features/apksigning/v3-2)
