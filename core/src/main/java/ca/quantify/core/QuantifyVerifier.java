package ca.quantify.core;

import com.android.apksig.ApkVerifier;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.List;
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo;

/** Calls actual upstream signature verification; never promotes header detection to a pass. */
public final class QuantifyVerifier {
    public static final String UPSTREAM_COMMIT = "179f60df00d242f6bb22acf828b0884eac2d5f72";
    private QuantifyVerifier() {}

    public static synchronized VerificationReport verify(File snapshot, VerificationPolicy policy) {
        List<String> issues = new ArrayList<>();
        String hash = "", provider = "", classical = "", pq = "", algorithm = "";
        String status = "UNABLE_TO_VERIFY", trust = "UNENROLLED", legacy = "NOT_ASSESSED";
        long size = snapshot == null ? 0 : snapshot.length();
        boolean api37 = false, hybrid = false;
        try {
            if (policy == null) throw new IllegalArgumentException("A policy is required.");
            if (snapshot == null || !snapshot.isFile() || size == 0 || size > Snapshot.MAX_BYTES) {
                issues.add("INPUT_REJECTED: one non-empty APK of at most 64 MiB is required.");
                status = "INPUT_REJECTED";
            } else {
                hash = sha256(snapshot);
                ApkInputGuard.inspect(snapshot);
                provider = CryptoEnvironment.prepare();
                ApkVerifier.Result result = new ApkVerifier.Builder(snapshot)
                        .setMinCheckedPlatformVersion(37).setMaxCheckedPlatformVersion(37)
                        .build().verify();
                api37 = result.isVerified();
                hybrid = api37 && result.isVerifiedUsingV32Scheme();
                for (ApkVerifier.IssueWithParams issue : result.getAllErrors()) {
                    if (issues.size() >= 32) break;
                    issues.add(issue.getIssue().name());
                }
                if (hybrid) {
                    ApkVerifier.Result.V32SchemeSignerInfo signer = result.getV32SchemeSigner();
                    if (signer == null || signer.getClassicalSignerInfo() == null
                            || signer.getPqcSignerInfo() == null) {
                        throw new GeneralSecurityException("Verified result has no complete hybrid signer.");
                    }
                    X509Certificate c = signer.getClassicalSignerInfo().getCertificate();
                    X509Certificate p = signer.getPqcSignerInfo().getCertificate();
                    String oid = SubjectPublicKeyInfo.getInstance(p.getPublicKey().getEncoded())
                            .getAlgorithm().getAlgorithm().getId();
                    if ("2.16.840.1.101.3.4.3.18".equals(oid)) algorithm = "ML-DSA-65";
                    else if ("2.16.840.1.101.3.4.3.19".equals(oid)) algorithm = "ML-DSA-87";
                    else {
                        hybrid = false;
                        status = "UNSUPPORTED_PQ_ALGORITHM";
                        issues.add("PQ_KEY_ALGORITHM_NOT_IN_PROFILE");
                    }
                    if (hybrid) {
                        classical = hex(MessageDigest.getInstance("SHA-256").digest(c.getEncoded()));
                        pq = hex(MessageDigest.getInstance("SHA-256").digest(p.getEncoded()));
                        status = "VERIFIED_HYBRID";
                        if (policy.hasBothPins()) {
                            trust = classical.equals(policy.classicalCertSha256)
                                    && pq.equals(policy.pqCertSha256)
                                    ? "MATCHED_BOTH_PINS" : "PIN_MISMATCH";
                        }
                    }
                } else {
                    status = api37 ? "NO_VERIFIED_PQ_SIGNATURE" : "VERIFICATION_FAILED";
                }
                if (snapshot.length() != size || !hash.equals(sha256(snapshot))) {
                    status = "INPUT_CHANGED";
                    api37 = hybrid = false;
                    trust = "UNENROLLED";
                    issues.add("SNAPSHOT_CHANGED_DURING_INSPECTION");
                }
            }
        } catch (GeneralSecurityException e) {
            status = "UNSUPPORTED_ENVIRONMENT";
            api37 = hybrid = false;
            trust = "UNENROLLED";
            issues.add("CRYPTO_PROVIDER_OR_KEY_ERROR: " + e.getClass().getSimpleName());
        } catch (ApkInputGuard.InputLimitException e) {
            status = "INPUT_REJECTED";
            api37 = hybrid = false;
            trust = "UNENROLLED";
            issues.add(e.issue);
        } catch (IOException e) {
            status = "UNABLE_TO_READ_INPUT";
            api37 = hybrid = false;
            trust = "UNENROLLED";
            issues.add("INPUT_IO_ERROR");
        } catch (Exception e) {
            status = "UNABLE_TO_VERIFY";
            api37 = hybrid = false;
            trust = "UNENROLLED";
            issues.add("VERIFIER_ERROR: " + e.getClass().getSimpleName());
        }
        return new VerificationReport(status, trust, hash, size, api37, hybrid, legacy,
                classical, pq, algorithm, provider, issues);
    }

    static String sha256(File file) throws IOException, GeneralSecurityException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] buffer = new byte[65536];
        long total = 0;
        try (FileInputStream input = new FileInputStream(file)) {
            int count;
            while ((count = input.read(buffer)) != -1) {
                if (Thread.currentThread().isInterrupted()) throw new IOException("Inspection cancelled.");
                total += count;
                if (total > Snapshot.MAX_BYTES) throw new IOException("Input grew beyond the limit.");
                digest.update(buffer, 0, count);
            }
        }
        return hex(digest.digest());
    }

    static String hex(byte[] value) {
        final char[] digits = "0123456789abcdef".toCharArray();
        char[] result = new char[value.length*2];
        for (int i=0;i<value.length;i++) {
            result[i*2] = digits[(value[i]&255)>>>4];
            result[i*2+1] = digits[value[i]&15];
        }
        return new String(result);
    }
}
