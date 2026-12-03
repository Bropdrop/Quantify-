# Quantify threat model

Status: design requirements for the first verification milestone, written 2026-12-03. This document is not a claim that the requirements have been implemented or tested. See [ACCEPTANCE.md](ACCEPTANCE.md) for the planned checks and the evidence needed to mark them complete.

## Purpose and boundary

Quantify is an offline Android application for inspecting one selected APK. The intended first target is Android 14 and later. It verifies an APK's existing standard hybrid signatures in application software and reports the result. It does not install, update, launch, repair, or re-sign the APK.

The first format target is Android APK Signature Scheme v3.2. Android's documented platform support starts at Android 17; earlier Android releases use older signing schemes. Quantify's own verification must therefore be independent of the host Package Manager's decision. A successful check on Android 14 does not upgrade that operating system's installer, Verified Boot, or future update enforcement. [S1]

Split APK sets, app bundles, detached proprietary signatures, installed-app scanning, online publisher discovery, and malware analysis are outside the initial profile. An individual split must not be reported as verification of an entire app installation.

## What a positive result means

A positive cryptographic result means the supported signatures and all required structural and protected-content checks passed for the specific private snapshot identified in the report. A stronger publisher-policy result additionally requires the verified signer to match an independently established trust pin and the configured policy.

These are separate assertions:

| Assertion | Required evidence | Does not establish |
| --- | --- | --- |
| Input identity | Byte count and whole-file cryptographic digest of the snapshot | That every byte is covered by an APK signature |
| Hybrid signature validity | Successful classical and PQ signature checks, protected-content digests, and applicable structural and lineage checks | A known publisher, benign code, or a trustworthy app |
| Publisher trust | Verified signer matches a previously established pin scoped to the expected artifact or package | That the first source of the pin was authentic |
| Policy satisfaction | All required suites, signer identities, and recorded policy conditions pass | Device-wide enforcement or future freshness |

The full APK digest is a fingerprint of the inspected file. Standard APK signatures protect specified contents and signed data, not arbitrary records throughout the signing block. A harmless change in otherwise permitted unsigned signing-block metadata can change the full-file digest without invalidating protected-content signatures. Report these facts separately. [S2]

An unsigned local JSON report is a record of this program's observation. It is not independently authenticated evidence, a trusted timestamp, an attestation of uncompromised hardware, or a certification.

## Adversary and trusted components

Assume an attacker can supply every APK byte; choose filenames, displayed labels, MIME types, certificate names, package metadata and content URIs; alter or truncate streams; supply a different stream on a later open; include excessive lengths and malicious ZIP structures; replace signatures; substitute another publisher's valid hybrid-signed APK; and replay an older signed APK. A malicious document provider can lie about size or return an unbounded stream.

Trust is placed in the currently running Android process isolation, Quantify executable and dependencies, the configured cryptographic provider, the private snapshot, and the integrity and provenance of the user's pins. Root compromise, compromise of Quantify itself, hostile accessibility control, a compromised cryptographic provider, and signing-key theft are not solved here. A legitimately signed malicious program remains legitimately signed.

The APK and all metadata extracted from it are untrusted input. They cannot set policy, change pins, suppress failures, choose an executable provider, or request code execution. Quantify must not load inspected DEX/native code, render its HTML, execute archive entries, or contact URLs embedded in the APK.

## Required verification behavior

1. Copy the selected stream into bounded app-private storage once. Do not trust a provider's length or filename. Use the completed snapshot for every parse, cryptographic check and reported digest. Cancellation, read errors, and resource limits cannot produce success.
2. Validate the APK/ZIP and signing-block framing before using nested lengths. Use checked offset arithmetic; ensure every region fits its enclosing region and the file. Reject ambiguity in security-relevant duplicate records. Do not extract the archive to verify signatures.
3. Apply the documented v3.2 profile, with exactly one classical and one PQ signer and matching SDK ranges. Verify both signatures, their certificate/public-key bindings, and the protected-content digest calculations. A marker, algorithm identifier, certificate, or nonzero signature field is not proof. [S1, S2]
4. Apply v3 signed-data consistency checks, including signature/digest algorithm-list consistency and validation of any proof of rotation. A valid classical result cannot rescue a failed or unverified PQ result. [S3]
5. Validate shared predecessor identity and capability information before interpreting a hybrid lineage. The two hybrid branches are not unrelated co-signatures. Any unsupported lineage semantics keep the overall result unverified. [S1]
6. Record the host Android version separately from the verification profile and the signature's declared SDK range. The old host's inability to enforce v3.2 is not permission to skip its checks.
7. A missing, malformed, stripped, invalid, or unsupported required PQ path cannot be converted to a classical success. Validate applicable signed stripping metadata, and distinguish absent protection from proof of its presence. [S1]

Use established cryptographic implementations and the standard scheme. Do not invent a hybrid combiner, detached fallback, alternate signature encoding, or new interpretation of unknown security attributes.

## Trust pins and key rotation

Mathematical validity is not publisher identity. Anyone can make a new signing key and sign their own APK. Certificate subject names and app labels are not trusted publisher directories.

The first policy requires exact SHA-256 fingerprints of both current signer certificates in their DER encodings: one PQ certificate and one classical certificate. Compute each fingerprint from the certificate whose public-key binding and signature have actually been verified, not from a displayed certificate label. Both families are pinned so that trust does not rest solely on whichever family an adversary might break. A missing pin in either family means publisher trust is UNENROLLED, even if the mathematics passes. Scope the pins to the expected application identity when that identity is extracted from authenticated, unambiguous manifest bytes. If package identity is not yet independently parsed and bound, say so and do not claim package-scoped identity enforcement.

An initial pin must come from an independent trusted channel or be explicitly recorded as trust on first use. Merely extracting it from the APK under inspection must yield an unknown or first-use trust result. It must not silently yield established publisher trust. Pin import and inspection are distinct operations. No result automatically changes a pin.

The initial release requires exact current-certificate matches and declines automatic rotation. This is conservative policy, not a declaration that a valid Android rotation is cryptographically invalid. If rotation support is added, its implementation must verify the complete relevant lineage and both sides of a prior hybrid identity. A predecessor's classical-only signature does not establish post-quantum authenticity against an adversary able to forge that predecessor. A trusted current PQ pin or a correctly authenticated PQ continuity chain is still required for that stronger claim, with corresponding classical continuity retained for the two-family trust policy.

Android's documented hybrid identity merges the new classical and PQ signers into the lineage. Its permitted recovery/rollback behavior is distinct from Quantify's local requirement for a PQ signature. A `ROLLBACK` capability does not authorize Quantify to turn a classical-only candidate into a PQ success. [S1]

Do not infer freshness from a signature or certificate date. Offline inspection without trusted version history cannot know whether a valid APK is the latest release or whether its signer was revoked elsewhere. Persisted rollback/high-water version enforcement is NOT_IMPLEMENTED in the first milestone. A future version floor, if implemented, must be separately recorded and tested; inspection alone must not silently advance persistent trust state.

## Bounded parsing and privacy

The initial input limit is 64 MiB (67,108,864 bytes), enforced while copying the actual stream rather than only against provider metadata. Before release, record explicit, versioned limits or verified parser protections for signing-block size, nested fields, certificates, lineage depth, ZIP metadata, and processing time. Test each boundary. A limit outcome is not a malformed-signature verdict and never a successful verification.

No network permission, analytics, automatic uploads, or installed-package enumeration are needed. A user-selected content provider may itself fetch a remote file; the UI must not describe Quantify's lack of network permission as proof the entire phone is offline. Local exports occur only through an explicit user action.

Sanitize filenames and certificate labels for display. Do not use attacker-controlled names as private paths. Snapshot cleanup is normal file cleanup, not a claim of secure erasure from flash. Reports must not include private filesystem paths or arbitrary embedded data unnecessarily.

## Results, unsupported features and evolution

The report must distinguish at least: absent hybrid block, invalid structure/signature, supported verification passed, unsupported profile/provider/algorithm, resource limit or I/O failure, and publisher pin unenrolled/matched/mismatched. It must say which checks ran and which did not. Overall upstream-verifier success alone is insufficient: its result must also explicitly establish successful v3.2 verification. The intended software verification profile is API 37; any API 34 compatibility observation is a separately labeled result and cannot authorize PQ success.

These are semantic requirements, not mandated enum spellings. Unknown fields that the standard explicitly permits ignoring may be ignored under documented bounds. Unknown security semantics must not be treated as supported. Keep original algorithm identifiers and relevant raw fingerprints in diagnostic output.

Version the report schema, policy profile and verifier build. An older consumer must not interpret an unknown outcome or schema version as success. Preserve the distinction between a format-valid future profile and a profile this build can actually verify.

## Sources and review date

These sources were read on 2026-12-03. They describe Android's scheme, not a completed Quantify implementation.

- **S1:** Android Open Source Project, [APK signature scheme v3.2](https://source.android.com/docs/security/features/apksigning/v3-2), page updated 2026-12-01. The page also identifies the upstream `HybridSignatureVerificationTest.java` CTS suite; that suite has not been executed as part of writing this document.
- **S2:** Android Open Source Project, [APK signature scheme v2](https://source.android.com/docs/security/features/apksigning/v2), especially integrity-protected contents and APK signing-block framing.
- **S3:** Android Open Source Project, [APK signature scheme v3](https://source.android.com/docs/security/features/apksigning/v3), especially signed data, proof of rotation, and failure handling.

Release evidence must identify the exact dependency/source versions used. Live documentation URLs are not sufficient implementation provenance.
