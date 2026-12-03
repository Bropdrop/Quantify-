# Quantify progress

## QUANTIFY-001 — first inspection prototype

Date: 2026-12-03. Version: `0.1.0-alpha.1`.

Implemented an Android UI and command-line interface sharing a verification core.
The core checks a private APK snapshot under API 37 hybrid-signature rules, then
requires independent exact pins for both current signer certificates before
accepting the inspection policy. It does not install inspected apps.

Preserved official source and fixtures with hashes. Qualified a narrow BC key-name
adapter. Added file and ZIP metadata limits after review identified an inflated
manifest allocation risk.

Completed local host validation: 34 passing tests. Android runtime evidence is
recorded separately by the API 34 CI job. Test definitions are not test results;
see `VALIDATION.md` and the exact run’s artifacts.

## Next milestone

1. Confirm API 34 runtime results and inspect the UI on a physical older phone.
2. Test a genuine ML-DSA-87 APK with independently established publisher pins.
3. Add authenticated package-ID binding and explicit trust-profile enrollment.
4. Design an installation handoff using the exact inspected bytes after the
   inspection boundary is stable; no installer permission exists in this version.

No production signing or store submission has been performed. Release keys,
automatic rotation, update enforcement and wider parser assurance remain outside
the first milestone.
