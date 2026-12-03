# Upstream compatibility findings

## Scope and evidence

This note records a local JVM interoperability diagnosis on 2026-12-03. The
runtime was OpenJDK 21.0.13.1 (Debian build 21.0.13.1+2-1-deb13u1-Debian), with
Bouncy Castle `bcprov-jdk18on:1.87`. The application sources were compiled with
Java source/target 17. No APK was executed or installed for these checks. These
results do not establish Android 14 runtime compatibility or native Android
installation behavior.

The vendored AOSP source is pinned to commit
`179f60df00d242f6bb22acf828b0884eac2d5f72` (`android-17.0.0_r1`). Its original
bytes remain under `vendor/apksig`; their provenance and hashes are recorded in
`vendor/apksig/SOURCE.json`.

Primary sources:

- [Pinned AOSP source](https://android.googlesource.com/platform/tools/apksig/+/179f60df00d242f6bb22acf828b0884eac2d5f72/)
- [Official test resources](https://android.googlesource.com/platform/tools/apksig/+/179f60df00d242f6bb22acf828b0884eac2d5f72/src/test/resources/com/android/apksig/)
- [APK signature scheme v3.2](https://source.android.com/docs/security/features/apksigning/v3-2)

## ML-DSA provider algorithm names

Unmodified upstream failed three valid hybrid fixtures with
`V32_INCORRECT_ALGORITHM_PAIR`, describing both signers as classical. In the
same results, `isVerifiedUsingV32Scheme()` was true while `isVerified()` was
false. The acceptance decision must always require both values, then apply
publisher identity and other application policy checks.

The cause is in `ApkSigningBlockUtils.isPqcSigner`: its switch recognizes
`ML-DSA` and the ML-DSA-65/87 OID strings, but the bundled BC provider returns
parameter-specific algorithm names.

Observed provider output:

| Key | Java public-key algorithm name | SPKI algorithm OID | Unmodified classification |
| --- | --- | --- | --- |
| ML-DSA-65 | `ML-DSA-65` | `2.16.840.1.101.3.4.3.18` | classical |
| ML-DSA-87 | `ML-DSA-87` | `2.16.840.1.101.3.4.3.19` | classical |

The ML-DSA-65 key was parsed from actual hybrid APK fixtures. The ML-DSA-87 key
was parsed from upstream's `mldsa-87-conscrypt.x509.pem`, SHA-256
`4bba4a48b53e5740a957fce5f5f5685966f4379c0fde963952b795a4142f268e`.
Its classification changed from false to true after the patch. This latter
check is a key-classification test, not full verification of an ML-DSA-87 APK.

### Minimal compatibility patch

`patches/apksig-android-compat.patch` adds exactly these two switch cases:

```java
case "ML-DSA-65":
case "ML-DSA-87":
```

It does not change signature verification, digests, supported signature IDs,
SDK targeting, signer count, signing lineage, or stripping checks. It uses
exact names rather than a prefix match and does not add ML-DSA-44 or other
algorithm families. The cryptographic provider still parses and verifies the
actual key and signature; this change corrects subsequent signer-family
classification.

Apply the patch only to a generated build copy. Do not alter the preserved
upstream files. Hash guards should require:

| Artifact | SHA-256 |
| --- | --- |
| Original `src/main/java/com/android/apksig/internal/apk/ApkSigningBlockUtils.java` | `60af1365fb11d9f2b971380bb7e21c864f6b35a4a4671af1b670b4e4bbea1d5e` |
| Patched copy of that source | `38d26e02c23cc0d9517261ab60cc02f324f54220c39ea3e1766612cc537ab912` |
| Patch file | `377d2907c71ff1aeac341db85fcffd64ae1cb798c52fbddb1d1637a3809c479e` |

## Local fixture replay

The original and patched implementations were exercised over the same 18
locally downloaded upstream APK fixtures, using an explicit checked platform
range of API 37 through 37. Only the patched utility class changed between the
two runs. The test APKs were read as data.

| Group | Number | Patched result |
| --- | ---: | --- |
| Valid hybrid APKs | 3 | Overall verified and v3.2 verified |
| Invalid hybrid structure, SDK range, lineage, or stripped block | 13 | Overall verification rejected |
| Valid classical-only APK | 1 | Overall verified; v3.2 false |
| Empty unsigned APK | 1 | `ApkFormatException`: missing Android manifest |

The three positive fixtures were:

- `v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk`
- `v32-rsa-2048_3-mldsa-v31-rsa-2048_2-v3-rsa-2048.apk`
- `v32-mldsa-rsa-2048_2-v3-rsa-2048-min-max-strip-attr-valid.apk`

The 13 rejected controls covered differing lineage capabilities, lineage
lengths, lineage certificates, signer SDK ranges, inconsistent hybrid SDK
attributes, a missing hybrid minimum SDK attribute, a lone PQ signer, two
classical signers, two PQ signers, and stripped hybrid blocks. After the patch,
the lineage and SDK controls reached their corresponding specific errors
rather than being masked by the algorithm-name classification failure.

The classical-only control was `golden-aligned-v3-out.apk`; it must never
produce a hybrid-success label. The unsigned control was `empty-unsigned.apk`.

### Independent fixture publisher pins

These certificate fingerprints were frozen by extracting the DER certificate
from the upstream PEM files and applying SHA-256 directly, independently of
`ApkVerifier` output. They identify public test keys and must never be trusted
as production publisher keys.

| Upstream PEM fixture | Certificate DER SHA-256 |
| --- | --- |
| `rsa-2048_2.x509.pem` | `681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d` |
| `rsa-2048_3.x509.pem` | `bb77a72efc60e66501ab75953af735874f82cfe52a70d035186a01b3482180f3` |
| `mldsa-65-conscrypt.x509.pem` | `6db4c701ac75b9a29b264dbae2027ad4d34792bee5b4f2c5d5834d960d2f4c81` |

The first and third positive APKs listed above use the RSA-2048 second key;
the second positive APK uses the RSA-2048 third key. All three use the
ML-DSA-65 certificate. The original PEM bytes have SHA-256 values, respectively,
`f62acede0e87e50e79ec63dd3a8acbeb187c016af5fb34a2d7f9d7dee647ecd5`,
`e359cebe2194b24359989236d3998c0c3db9e6387ea549337f12323b6e427034`, and
`1651b10d575a31ecafbf6494bad43471cb68f984bf9ef773dc145a82f2505d84`.
All were retrieved from the pinned official test-resource directory linked
above, using Gitiles `?format=TEXT` and decoding its base64 transport.

The local diagnosis logs have these hashes (diagnostic scratch files are not
a release test report):

- Original run: `7f68714cb327f017bbd4b793033817cbdfc91ba0b42b6f0262ea0290ebc597ba`
- Patched run: `41d5ace9bce53a6740fba2215e8d49bc04be9fd505fd28d8ed011d498eebb8dd`

The maintained test suite should assert these outcomes independently of this
note. This fixture set does not by itself establish cryptographic conformance,
parser completeness, or production readiness.

## Older-platform simulation limitation

A separate probe of this upstream revision with a checked platform range of
API 34 through 34 rejected a valid hybrid APK with `V32_BLOCK_MISSING`.

Source inspection explains the discrepancy: `ApkVerifier` skips v3.2 processing
when the maximum checked SDK is below 37, leaving its hybrid SDK parameters
unset. `V3SchemeVerifier` nevertheless processes the hybrid stripping
attributes in the classical block and reports the absence of those parameters
as a missing hybrid block. That result cannot be presented as evidence that a
native Android 14 device would reject the APK.

The application must report native/older-platform installation compatibility
as **NOT_ASSESSED** until separately validated. This project does not patch the
old-platform model for this milestone and does not infer installation success
from API-37 signature verification. Use isolated independent tooling and actual
Android runtime tests for future native compatibility claims.
