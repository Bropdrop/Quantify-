# Quantify acceptance criteria

Status: planned test contract, written 2026-12-03. **Every scenario below is NOT_RUN in this document.** This is a requirements checklist, not a test-results report. Later execution evidence must identify which scenarios were actually exercised; a successful build or a unit test of metadata parsing does not satisfy the cryptographic acceptance gate.

Scope: one locally selected APK; offline Android 14+ verifier; no installer. The first cryptographic profile is standard APK Signature Scheme v3.2, subject to the supported algorithms and semantics explicitly implemented by the chosen verifier. See [THREAT_MODEL.md](THREAT_MODEL.md).

## Evidence rules

For each executed scenario, record the test ID, fixture digest, fixture origin, exact generating or mutation command, verifier build/dependency versions, expected result, observed result, host/runtime, and complete relevant output. Record FAIL, NOT_RUN, or UNSUPPORTED honestly. Emulator, JVM and physical-device evidence are different categories.

Use a positive APK produced by a pinned upstream-capable Android signing tool and independently checked with a compatible reference verifier. Record its actual signature profile. Comparing two wrappers around the same library is not independent implementation evidence. Include at least one externally generated fixture; do not rely solely on a writer and reader developed together.

Every negative fixture must document the actual change made. Some scenarios need re-signing a deliberately inconsistent structure to reach a deeper check; merely corrupting an outer signature does not prove that deeper semantic validation works. Disposable fixture signing keys are test data, never release keys.

## A. Real cryptographic verification

| ID | Deliberate scenario | Required observable result |
| --- | --- | --- |
| A01 | Reference-valid hybrid APK, supported algorithms and policy | Both signatures and protected-content checks pass. No publisher-trust claim without a pin. |
| A02 | Valid supported ML-DSA-65 and ML-DSA-87 samples, separately | Each actually verifies or is explicitly UNSUPPORTED. Release claims list only tested variants. |
| A03 | Flip a byte in executable or resource content | Content verification fails even if signature fields are unchanged. |
| A04 | Corrupt only the classical signature | Hybrid verification fails. |
| A05 | Corrupt only the PQ signature | Hybrid verification fails; valid classical fallback cannot rescue it. |
| A06 | Insert a v3.2 marker with random nonempty fields | Never classified as verified hybrid. |
| A07 | Replace a signer public key without a matching certificate/key binding | Verification fails. |
| A08 | Mismatched signed and unsigned SDK bounds | Verification fails. |
| A09 | Different SDK bounds across the two hybrid signers | Verification fails. |
| A10 | Zero, one, or three signers; then two classical or two PQ signers | Each unsupported hybrid structure fails, with distinct fixture evidence. |
| A11 | Inconsistent ordered signature/digest algorithm lists | Verification fails, not merely the chosen algorithm checked. |
| A12 | Valid signatures over incompatible shared content-digest claims | Verification fails even when the outer signatures are valid. |
| A13 | Supported algorithm with missing/unavailable cryptographic provider | Explicit UNSUPPORTED or execution failure; no fallback success. |
| A14 | Future or unknown required PQ algorithm/profile | Explicit UNSUPPORTED; no guess based on its name or block ID. |
| A15 | Malformed DER, wrong key parameter set, or truncated signature | Deterministic non-success without a crash or unbounded allocation. |

## B. Publisher identity and policy

| ID | Deliberate scenario | Required observable result |
| --- | --- | --- |
| B01 | Valid hybrid APK with neither pin, then only one family's pin | Signature result may pass; publisher trust remains UNENROLLED in each case. |
| B02 | Valid hybrid APK with matching established SHA-256 DER-certificate pins for both current signers | Publisher policy passes only after A01 checks pass. |
| B03 | Attacker signs an APK with its own valid hybrid keys and copies the expected label/package | Cryptography may pass; expected publisher pin mismatches. |
| B04 | Copy a genuine certificate subject name into another signer certificate | Subject text confers no trust. |
| B05 | Import a candidate's own fingerprint as an initial pin | Requires a separate explicit trust action and records first-use provenance; inspection never auto-trusts it. |
| B06 | Correct PQ fingerprint but a changed required classical signer, and the reverse | Policy mismatch. Any automatic rotation must meet the separately tested rotation policy. |
| B07 | Run failed inspection, cancellation, and an unknown-format inspection | Existing pins and version-policy state remain unchanged. |
| B08 | Two packages signed by the same key, where policy is package-scoped | Only the expected authenticated package matches; if package parsing is unimplemented, package-scoped enforcement remains unsupported. |
| B09 | Older correctly signed release | Never called latest or unrevoked. Report persisted rollback/high-water version enforcement as NOT_IMPLEMENTED in this milestone. |
| B10 | Invalid signatures but fingerprints match a trusted pin | Overall result fails; possession of matching key bytes is not a signature. |

## C. Rotation, stripping and downgrade

These are security requirements, not a promise that the first release supports automatic rotation. An implementation may report valid-but-policy-untrusted or UNSUPPORTED for a legitimate unfamiliar transition. It must never accept a malformed transition as trusted.

| ID | Deliberate scenario | Required observable result |
| --- | --- | --- |
| C01 | Remove v3.2 while keeping a valid classical block | No PQ success, whether or not an older Android installer accepts it. |
| C02 | Keep signed stripping attributes but remove the required hybrid block | Detect the missing required block. |
| C03 | Change hybrid bounds so they disagree with signed stripping bounds | Verification or policy fails. |
| C04 | Make hybrid signers' predecessor certificates differ | Reject shared-history validation. |
| C05 | Same predecessor certificates but different capability flags or history lengths | Reject shared-history validation. |
| C06 | Broken proof-of-rotation signature or wrong terminal signer | Reject lineage validation. |
| C07 | Valid new hybrid keys with only a classical ancestor known locally | Do not infer quantum-resistant publisher continuity from that ancestor alone. |
| C08 | Candidate claiming succession from a pinned hybrid identity omits one prior key | No trusted rotation result. |
| C09 | Valid dual-key continuity into new hybrid keys | Either correctly verify under an implemented rotation policy or report explicit unsupported/untrusted transition. |
| C10 | Classical-only fallback authorized by an Android `ROLLBACK` capability | Still fails Quantify's required-PQ policy; report platform capability separately. |
| C11 | Candidate targets a hybrid SDK range above the Android 14 host | Run the selected hybrid verification profile rather than silently relying on host Package Manager fallback. |
| C12 | Future single-PQ scheme or new lineage/attribute semantics | Unsupported until deliberately implemented and tested; never reinterpret as v3.2 success. |

## D. Exact input and parser boundaries

Publish concrete implementation limits before calling this group complete. For each limit test its exact boundary and one byte/item beyond it. Outcomes caused by policy/resource limits must be distinguishable from cryptographic invalidity.

| ID | Deliberate scenario | Required observable result |
| --- | --- | --- |
| D01 | Provider returns different content on a second open | Verification reads only its completed private snapshot; report identifies those exact bytes. |
| D02 | Provider lies about length, truncates, fails partway, or never reaches EOF | Bounded import ends in non-success; partial file never receives a successful report. |
| D03 | APK replaced externally after import | Inspection remains tied to the original private snapshot; no claim about the replacement. |
| D04 | Change otherwise permitted inert signing-block metadata | Whole-file digest changes. If the reference accepts protected signatures, do not falsely claim those signatures cover every changed byte. |
| D05 | Overflowing/negative interpreted lengths, out-of-range offsets, mismatched block sizes | Fail before unsafe slicing or allocation. |
| D06 | Duplicate security-relevant blocks/attributes, overlapping regions, ambiguous ZIP records | Reject or document an independently validated exact rule; never let two parsers authorize different objects. |
| D07 | ZIP64 or another unimplemented container variant | Explicit UNSUPPORTED, not approximate parsing. |
| D08 | Oversized certificates, signer fields, history, signing block and whole APK | Enforce recorded limits without process death; include whole-input cases at 67,108,864 and 67,108,865 bytes. |
| D09 | ZIP bomb and hostile entry names | No archive extraction or inspected-code execution; bounded metadata processing. |
| D10 | Extra data after EOCD, missing central directory, or truncated trailer | Non-success in accordance with the supported APK profile. |
| D11 | Filename containing traversal characters, control characters or misleading Unicode | No path escape or executable rendering; UI retains an unambiguous digest and result. |
| D12 | Cancel while importing, hashing, or verifying; then inspect another APK | No stale success, no cross-file report reuse, and usable application state. |
| D13 | A base APK from a split installation, then an individual split APK | Report only the selected artifact; never claim the whole split set was verified. |

## E. Report and Android application behavior

| ID | Deliberate scenario | Required observable result |
| --- | --- | --- |
| E01 | Inspect supported sample on Android 14 and on a newer supported runtime | Record actual runtime, API 37 hybrid software profile, and any API 34 compatibility observation separately. |
| E02 | Inspect with device offline | All local cryptographic checks work; no network service is required. |
| E03 | Inspect an APK containing URLs, executable code and malicious labels | No network contact, inspected code execution, or automatic install activity. |
| E04 | Export report | Includes schema/profile/build, byte count, full-file digest, signature and pin outcomes, and unperformed checks. No unsupported success claim. |
| E05 | Feed unknown schema/result codes to any report consumer | Unknown cannot become success. |
| E06 | No installer permissions or installer integration in first milestone | Inspecting does not install, launch or update the selected APK. |
| E07 | Reopen app after interruption | Old report is identified as an old artifact result; no implication the current selection was checked. |
| E08 | Application manifest and runtime behavior review | No unnecessary Internet, broad storage, installed-package-query or install permissions; selected-file access only. |
| E09 | Upstream verifier returns overall success using an older signature scheme but does not explicitly verify v3.2 | No PQ success. Require both overall success and explicit v3.2 verification. |

## Release gates

1. **Parser/inspection prototype:** may report presence and parse failures, but must visibly say cryptographic verification is unavailable if it is unavailable. This is not the verified-PQ milestone.
2. **Cryptographic milestone:** at least one independently generated positive APK, real classical and PQ verification, digest mutation negatives, relevant malformed/downgrade tests, and reproducible evidence. All advertised algorithms must be covered or explicitly excluded.
3. **Publisher-policy milestone:** cryptographic milestone plus established-pin and attacker-owned-valid-signature tests. No silent first-use trust.
4. **Android delivery milestone:** successful Android build plus install-and-run evidence on a stated emulator or device. Compilation alone is not Android runtime verification. Physical-device claims need physical-device evidence.
5. **Public security claim:** bounded to the tested profile. Unsupported rotation, split APKs, resource-limit cases and unperformed tests are listed. Never describe a prototype as an independently audited or universally quantum-safe installer.

## Reference material

- [AOSP v3.2 specification](https://source.android.com/docs/security/features/apksigning/v3-2)
- [AOSP v3 verification and rotation](https://source.android.com/docs/security/features/apksigning/v3)
- [AOSP v2 protected-content and signing-block rules](https://source.android.com/docs/security/features/apksigning/v2)

The v3.2 documentation points to the upstream `HybridSignatureVerificationTest.java` CTS suite. Cross-check the relevant upstream scenarios and record the exact source revision when available. These references and this checklist are not evidence that CTS or any Quantify tests have run.
