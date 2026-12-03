package ca.quantify.android;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;

import android.content.Context;
import android.view.ViewGroup;

import androidx.lifecycle.Lifecycle;
import androidx.test.core.app.ActivityScenario;
import androidx.test.ext.junit.runners.AndroidJUnit4;
import androidx.test.platform.app.InstrumentationRegistry;

import org.junit.After;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;

import ca.quantify.core.QuantifyVerifier;
import ca.quantify.core.Snapshot;
import ca.quantify.core.VerificationPolicy;
import ca.quantify.core.VerificationReport;

/**
 * Device-runtime checks of the real verification core and cryptographic provider.
 * These do not install the inspected APKs or claim Package Manager enforcement.
 * Adding these tests is not evidence that they have run; preserve the runner results.
 */
@RunWith(AndroidJUnit4.class)
public final class VerifierDeviceTest {
    private static final String VALID_HYBRID =
            "v32-rsa-2048_2-mldsa-tgt-36-v3-rsa-2048.apk";
    private static final String STRIPPED_HYBRID =
            "v32-sig-stripped-v3-rsa-2048.apk";
    private static final String DIFFERENT_CAPABILITIES =
            "v32-diff-caps-in-lineage-v3-rsa-2048.apk";
    private static final String DIFFERENT_LINEAGES =
            "v32-diff-sigs-in-lineage-v3-rsa-2048.apk";
    private static final String TWO_PQ_SIGNERS =
            "v32-two-pqc-sigs-v3-rsa-2048.apk";
    private static final String CLASSICAL_ONLY = "golden-aligned-v3-out.apk";

    /*
     * Frozen expectations from official AOSP test material at commit
     * 179f60df00d242f6bb22acf828b0884eac2d5f72 (android-17.0.0_r1).
     *
     * Certificate digests were independently obtained by decoding the PEM bodies
     * of rsa-2048_2.x509.pem and mldsa-65-conscrypt.x509.pem and hashing DER bytes.
     * A separate raw APK signing-block parser reproduced both first-certificate
     * digests without using Quantify or ApkVerifier. They are deliberately not
     * learned from a verification result inside this test.
     *
     * The positive APK's upstream Git blob is
     * 733a9f51d794c70184c996397a02be30e1c3f276; its independent full-file SHA-256
     * and byte count are pinned below as well.
     */
    private static final String CLASSICAL_PIN =
            "681b0e56a796350c08647352a4db800cc44b2adc8f4c72fa350bd05d4d50264d";
    private static final String PQ_PIN =
            "6db4c701ac75b9a29b264dbae2027ad4d34792bee5b4f2c5d5834d960d2f4c81";
    private static final String VALID_APK_SHA256 =
            "2a7b48ef9bc5554cd55793ddd13f3e4c237ce13c8679d83daf03269f9cf45699";
    private static final String DIFFERENT_VALID_FORMAT_PIN =
            "0000000000000000000000000000000000000000000000000000000000000000";
    private static final long VALID_APK_BYTES = 33_183L;

    private File snapshotDirectory;

    @Before
    public void createPrivateTestDirectory() throws IOException {
        Context target = InstrumentationRegistry.getInstrumentation().getTargetContext();
        File cache = target.getCacheDir();
        assertNotNull("Target app private cache must exist", cache);
        File marker = File.createTempFile("quantify-device-test-", ".dir", cache);
        assertTrue("Cannot prepare unique test directory", marker.delete());
        assertTrue("Cannot create unique test directory", marker.mkdir());
        snapshotDirectory = marker;
    }

    @After
    public void removePrivateTestSnapshots() {
        if (snapshotDirectory == null) return;
        File[] snapshots = snapshotDirectory.listFiles();
        if (snapshots != null) {
            for (File snapshot : snapshots) {
                assertTrue("Cannot remove test snapshot", !snapshot.exists() || snapshot.delete());
            }
        }
        assertTrue("Cannot remove private test directory",
                !snapshotDirectory.exists() || snapshotDirectory.delete());
    }

    @Test(timeout = 60_000L)
    public void mainActivityLaunchesAndResumesWithContent() {
        try (ActivityScenario<MainActivity> scenario = ActivityScenario.launch(MainActivity.class)) {
            assertEquals(Lifecycle.State.RESUMED, scenario.getState());
            scenario.onActivity(activity -> {
                assertNotNull("Launched activity must exist", activity);
                assertFalse("Launched activity must not be finishing", activity.isFinishing());
                ViewGroup content = activity.findViewById(android.R.id.content);
                assertNotNull("Activity content root must exist", content);
                assertTrue("Quantify must attach its UI", content.getChildCount() > 0);
            });
        }
    }

    @Test(timeout = 60_000L)
    public void validHybridWithIndependentPinsPassesOnDevice() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID, trustedFixturePolicy());
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "MATCHED_BOTH_PINS", report.publisherTrust);
        assertTrue(report.toJson(), report.accepted);
        assertEquals(CLASSICAL_PIN, report.classicalCertificateSha256);
        assertEquals(PQ_PIN, report.pqCertificateSha256);
        assertEquals("ML-DSA-65", report.pqAlgorithm);
        assertEquals(VALID_APK_SHA256, report.apkSha256);
        assertEquals(VALID_APK_BYTES, report.inputBytes);
        assertFalse("The core must identify its actual cryptographic provider",
                report.provider.isEmpty());
    }

    @Test(timeout = 60_000L)
    public void validHybridWithoutPinsRemainsUnenrolled() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID, new VerificationPolicy("", ""));
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "UNENROLLED", report.publisherTrust);
        assertFalse(report.toJson(), report.accepted);
    }

    @Test(timeout = 60_000L)
    public void onlyClassicalPinDoesNotEnrollPublisher() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID,
                new VerificationPolicy(CLASSICAL_PIN, ""));
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "UNENROLLED", report.publisherTrust);
        assertFalse(report.toJson(), report.accepted);
    }

    @Test(timeout = 60_000L)
    public void onlyPqPinDoesNotEnrollPublisher() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID,
                new VerificationPolicy("", PQ_PIN));
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "UNENROLLED", report.publisherTrust);
        assertFalse(report.toJson(), report.accepted);
    }

    @Test(timeout = 60_000L)
    public void wrongPqPinRejectsOtherwiseValidHybrid() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID,
                new VerificationPolicy(CLASSICAL_PIN, DIFFERENT_VALID_FORMAT_PIN));
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "PIN_MISMATCH", report.publisherTrust);
        assertFalse(report.toJson(), report.accepted);
    }

    @Test(timeout = 60_000L)
    public void wrongClassicalPinRejectsOtherwiseValidHybrid() throws IOException {
        VerificationReport report = verifyAsset(VALID_HYBRID,
                new VerificationPolicy(DIFFERENT_VALID_FORMAT_PIN, PQ_PIN));
        assertVerifiedHybrid(report);
        assertEquals(report.toJson(), "PIN_MISMATCH", report.publisherTrust);
        assertFalse(report.toJson(), report.accepted);
    }

    @Test(timeout = 60_000L)
    public void strippedHybridBlockIsRejected() throws IOException {
        assertReferenceInvalid(verifyAsset(STRIPPED_HYBRID, trustedFixturePolicy()));
    }

    @Test(timeout = 60_000L)
    public void mismatchedLineageCapabilitiesAreRejected() throws IOException {
        assertReferenceInvalid(verifyAsset(DIFFERENT_CAPABILITIES, trustedFixturePolicy()));
    }

    @Test(timeout = 60_000L)
    public void mismatchedPredecessorLineagesAreRejected() throws IOException {
        assertReferenceInvalid(verifyAsset(DIFFERENT_LINEAGES, trustedFixturePolicy()));
    }

    @Test(timeout = 60_000L)
    public void twoPqSignersDoNotCountAsRequiredHybrid() throws IOException {
        assertReferenceInvalid(verifyAsset(TWO_PQ_SIGNERS, trustedFixturePolicy()));
    }

    @Test(timeout = 60_000L)
    public void classicalOnlySuccessCannotBecomePqSuccess() throws IOException {
        VerificationReport report = verifyAsset(CLASSICAL_ONLY, trustedFixturePolicy());
        assertTrue(report.toJson(), report.api37Verified);
        assertEquals(report.toJson(), "NO_VERIFIED_PQ_SIGNATURE", report.signatureStatus);
        assertFalse(report.toJson(), report.hybridVerified);
        assertFalse(report.toJson(), report.accepted);
        assertEquals(report.toJson(), "UNENROLLED", report.publisherTrust);
    }

    @Test(timeout = 60_000L)
    public void malformedNonemptyInputReturnsFailureWithoutCrashing() throws IOException {
        byte[] malformed = new byte[] {
                0x50, 0x4b, 0x03, 0x04, 0x00, 0x00, 0x00, 0x00,
                0x2a, 0x10, 0x00, 0x00, 0x01, 0x02, 0x03, 0x04
        };
        File snapshot;
        try (InputStream input = new ByteArrayInputStream(malformed)) {
            snapshot = Snapshot.copy(input, snapshotDirectory);
        }
        VerificationReport report = QuantifyVerifier.verify(snapshot, trustedFixturePolicy());
        assertNotNull(report);
        assertFalse(report.toJson(), report.accepted);
        assertFalse(report.toJson(), report.api37Verified);
        assertFalse(report.toJson(), report.hybridVerified);
        assertFalse(report.toJson(), "VERIFIED_HYBRID".equals(report.signatureStatus));
        assertFalse("Failure must include a diagnostic", report.issues.isEmpty());
    }

    private VerificationReport verifyAsset(String filename, VerificationPolicy policy)
            throws IOException {
        Context test = InstrumentationRegistry.getInstrumentation().getContext();
        File snapshot;
        // Gradle maps the official fixture directory to the root of test assets.
        try (InputStream input = test.getAssets().open(filename)) {
            snapshot = Snapshot.copy(input, snapshotDirectory);
        }
        return QuantifyVerifier.verify(snapshot, policy);
    }

    private static VerificationPolicy trustedFixturePolicy() {
        return new VerificationPolicy(CLASSICAL_PIN, PQ_PIN);
    }

    private static void assertVerifiedHybrid(VerificationReport report) {
        assertEquals(report.toJson(), "VERIFIED_HYBRID", report.signatureStatus);
        assertTrue(report.toJson(), report.api37Verified);
        assertTrue(report.toJson(), report.hybridVerified);
    }

    private static void assertReferenceInvalid(VerificationReport report) {
        assertEquals(report.toJson(), "VERIFICATION_FAILED", report.signatureStatus);
        assertFalse(report.toJson(), report.api37Verified);
        assertFalse(report.toJson(), report.hybridVerified);
        assertFalse(report.toJson(), report.accepted);
        assertFalse("Reference-invalid fixture must produce a verification diagnostic",
                report.issues.isEmpty());
    }
}
