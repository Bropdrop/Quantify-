package ca.quantify.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Arrays;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

/** Exercises real, independently acquired AOSP APKs; no verifier result is mocked. */
class QuantifyVerifierTest {
    private static final Path FIXTURES =
            Paths.get(System.getProperty("quantify.fixtures", "../fixtures"));
    private static final String VALID = "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk";

    // Frozen from the downloaded AOSP bytes, using a separate Python DER-byte parser.
    // These values were not learned from Quantify's verification report.
    private static final String APK_SHA256 =
            "2a7b48ef9bc5554cd55793ddd13f3e4c237ce13c8679d83daf03269f9cf45699";
    private static final String CLASSICAL_PIN =
            "681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d";
    private static final String PQ_PIN =
            "6db4c701ac75b9a29b264dbae2027ad4d34792bee5b4f2c5d5834d960d2f4c81";
    private static final String WRONG_PIN =
            "0000000000000000000000000000000000000000000000000000000000000000";

    @TempDir Path temporary;

    @Test
    void realHybridSignatureDoesNotEstablishPublisherTrustByItself() throws Exception {
        VerificationReport report = inspect(VALID, new VerificationPolicy("", ""));

        assertAll(
                () -> assertEquals("VERIFIED_HYBRID", report.signatureStatus, report.summary()),
                () -> assertTrue(report.api37Verified, report.summary()),
                () -> assertTrue(report.hybridVerified, report.summary()),
                () -> assertEquals("UNENROLLED", report.publisherTrust),
                () -> assertFalse(report.accepted),
                () -> assertEquals("ML-DSA-65", report.pqAlgorithm),
                () -> assertEquals(CLASSICAL_PIN, report.classicalCertificateSha256),
                () -> assertEquals(PQ_PIN, report.pqCertificateSha256),
                () -> assertEquals("NOT_ASSESSED", report.api34Compatibility));
    }

    @Test
    void bothIndependentlyEstablishedPinsAcceptTheExactVerifiedFile() throws Exception {
        VerificationReport report = inspect(VALID, pinned());

        assertAll(
                () -> assertTrue(report.accepted, report.summary()),
                () -> assertEquals("MATCHED_BOTH_PINS", report.publisherTrust),
                () -> assertEquals(APK_SHA256, report.apkSha256),
                () -> assertEquals(33183L, report.inputBytes),
                () -> assertEquals("BC 1.87", report.provider),
                () -> assertTrue(report.issues.isEmpty(), report.summary()));
    }

    @ParameterizedTest(name = "missing classical pin: {0}")
    @ValueSource(booleans = {true, false})
    void eitherMissingPinPreventsAcceptance(boolean missingClassical) throws Exception {
        VerificationPolicy policy = new VerificationPolicy(
                missingClassical ? "" : CLASSICAL_PIN, missingClassical ? PQ_PIN : "");
        VerificationReport report = inspect(VALID, policy);

        assertEquals("VERIFIED_HYBRID", report.signatureStatus, report.summary());
        assertEquals("UNENROLLED", report.publisherTrust);
        assertFalse(report.accepted);
    }

    @ParameterizedTest(name = "wrong classical pin: {0}")
    @ValueSource(booleans = {true, false})
    void eitherWrongPinPreventsAcceptance(boolean wrongClassical) throws Exception {
        VerificationPolicy policy = new VerificationPolicy(
                wrongClassical ? WRONG_PIN : CLASSICAL_PIN,
                wrongClassical ? PQ_PIN : WRONG_PIN);
        VerificationReport report = inspect(VALID, policy);

        assertEquals("VERIFIED_HYBRID", report.signatureStatus, report.summary());
        assertEquals("PIN_MISMATCH", report.publisherTrust);
        assertFalse(report.accepted);
    }

    @Test
    void formattedExpectedFingerprintsStillMatchExactCertificateBytes() throws Exception {
        VerificationPolicy policy = new VerificationPolicy(
                colonSeparated(CLASSICAL_PIN).toUpperCase(Locale.ROOT), "\n " + PQ_PIN + " \t");

        assertTrue(inspect(VALID, policy).accepted);
    }

    @Test
    void classicalOnlyApkNeverBecomesAPostQuantumPass() throws Exception {
        VerificationReport report = inspect("golden-aligned-v3-out.apk", pinned());

        assertAll(
                () -> assertTrue(report.api37Verified, report.summary()),
                () -> assertFalse(report.hybridVerified),
                () -> assertEquals("NO_VERIFIED_PQ_SIGNATURE", report.signatureStatus),
                () -> assertFalse(report.accepted),
                () -> assertNotEquals("MATCHED_BOTH_PINS", report.publisherTrust));
    }

    @ParameterizedTest(name = "{0}: {1}")
    @CsvSource({
        "v32-sig-stripped-v3-rsa-2048.apk, V32_BLOCK_MISSING",
        "v32-sig-stripped-v31-rsa-2048_2-v3-rsa-2048.apk, V32_BLOCK_MISSING",
        "v32-two-classical-sigs-v3-rsa-2048.apk, V32_INCORRECT_ALGORITHM_PAIR",
        "v32-two-pqc-sigs-v3-rsa-2048.apk, V32_INCORRECT_ALGORITHM_PAIR",
        "v32-mldsa-only-hybrid-sig-v3-rsa-2048.apk, V32_MISSING_DUAL_SIGNERS",
        "v32-diff-sigs-in-lineage-v3-rsa-2048.apk, V32_SIG_LINEAGE_MISMATCH_IN_HISTORY",
        "v32-diff-caps-in-lineage-v3-rsa-2048.apk, V32_SIG_LINEAGE_MISMATCH_IN_CAPABILITIES"
    })
    void signedMalformedAndStrippedFixturesFailAtTheirSpecificPolicyCheck(
            String filename, String expectedIssue) throws Exception {
        // These are upstream fixtures constructed for their individual error paths, rather
        // than byte flips that merely break an outer signature before reaching lineage logic.
        VerificationReport report = inspect(filename, pinned());

        assertAll(
                () -> assertEquals("VERIFICATION_FAILED", report.signatureStatus, report.summary()),
                () -> assertFalse(report.api37Verified),
                () -> assertFalse(report.hybridVerified),
                () -> assertFalse(report.accepted),
                () -> assertTrue(report.issues.contains(expectedIssue), report.summary()),
                () -> assertNotEquals("MATCHED_BOTH_PINS", report.publisherTrust));
    }

    @Test
    void changedResourceBytesFailEvenWhenSignerPinsStillMatch() throws Exception {
        byte[] bytes = Files.readAllBytes(fixture(VALID));
        // Change the first ZIP entry's content, leaving the signing block and manifest intact.
        // The pinned AOSP fixture's first entry is resources.arsc.
        assertArrayEquals(new byte[] {'P', 'K', 3, 4}, Arrays.copyOf(bytes, 4));
        int nameLength = littleEndian16(bytes, 26);
        int extraLength = littleEndian16(bytes, 28);
        assertEquals("resources.arsc", new String(bytes, 30, nameLength,
                java.nio.charset.StandardCharsets.UTF_8));
        bytes[30 + nameLength + extraLength] ^= 1;

        VerificationReport report = inspect(bytes, pinned());
        assertEquals("VERIFICATION_FAILED", report.signatureStatus, report.summary());
        assertFalse(report.api37Verified);
        assertFalse(report.hybridVerified);
        assertFalse(report.accepted);
        assertNotEquals(APK_SHA256, report.apkSha256);
        assertTrue(report.issues.stream().anyMatch(issue -> issue.contains("DIGEST")), report.summary());
    }

    @Test
    void truncatedApkFailsClosedWithoutReportingAVerifiedHybrid() throws Exception {
        byte[] original = Files.readAllBytes(fixture(VALID));
        VerificationReport report = inspect(Arrays.copyOf(original, original.length - 8), pinned());

        assertFalse(report.accepted, report.summary());
        assertFalse(report.api37Verified);
        assertFalse(report.hybridVerified);
        assertNotEquals("VERIFIED_HYBRID", report.signatureStatus);
        assertFalse(report.issues.isEmpty());
    }

    @Test
    void nonApkBytesCannotPassFromAFileExtensionOrKnownPins() throws Exception {
        VerificationReport report = inspect("not an APK".getBytes(
                java.nio.charset.StandardCharsets.UTF_8), pinned());

        assertFalse(report.accepted, report.summary());
        assertFalse(report.api37Verified);
        assertFalse(report.hybridVerified);
        assertNotEquals("VERIFIED_HYBRID", report.signatureStatus);
    }

    @Test
    void missingInputIsRejected() {
        VerificationReport report = QuantifyVerifier.verify(null, pinned());

        assertEquals("INPUT_REJECTED", report.signatureStatus);
        assertFalse(report.accepted);
        assertFalse(report.hybridVerified);
    }

    private VerificationReport inspect(String filename, VerificationPolicy policy) throws Exception {
        try (InputStream input = Files.newInputStream(fixture(filename))) {
            File snapshot = Snapshot.copy(input, temporary.toFile());
            return QuantifyVerifier.verify(snapshot, policy);
        }
    }

    private VerificationReport inspect(byte[] bytes, VerificationPolicy policy) throws Exception {
        File snapshot = Snapshot.copy(new ByteArrayInputStream(bytes), temporary.toFile());
        return QuantifyVerifier.verify(snapshot, policy);
    }

    private static Path fixture(String name) {
        Path path = FIXTURES.resolve(name);
        assertTrue(Files.isRegularFile(path), "Required pinned test fixture is missing: " + path);
        return path;
    }

    private static VerificationPolicy pinned() {
        return new VerificationPolicy(CLASSICAL_PIN, PQ_PIN);
    }

    private static String colonSeparated(String value) {
        return value.replaceAll("(..)(?!$)", "$1:");
    }

    private static int littleEndian16(byte[] bytes, int offset) {
        return (bytes[offset] & 255) | ((bytes[offset + 1] & 255) << 8);
    }
}
