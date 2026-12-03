package ca.quantify.core;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/** A record of this inspection, not a certificate of app or device safety. */
public final class VerificationReport {
    public static final String VERSION = "0.1.0-alpha.1";
    public static final String SCOPE = "Single APK inspection. Checks signatures and protected content; "
            + "does not assess malware, app behavior, message encryption, or device security. "
            + "The full-file digest identifies inspected bytes, including metadata outside signature coverage. "
            + "No installation, automatic key rotation, or persisted rollback protection is implemented.";

    public final String signatureStatus;
    public final String publisherTrust;
    public final boolean accepted;
    public final String apkSha256;
    public final long inputBytes;
    public final boolean api37Verified;
    public final boolean hybridVerified;
    public final String api34Compatibility;
    public final String classicalCertificateSha256;
    public final String pqCertificateSha256;
    public final String pqAlgorithm;
    public final String provider;
    public final List<String> issues;

    VerificationReport(String signatureStatus, String publisherTrust, String apkSha256,
            long inputBytes, boolean api37Verified, boolean hybridVerified,
            String api34Compatibility, String classicalCertificateSha256,
            String pqCertificateSha256, String pqAlgorithm, String provider, List<String> issues) {
        this.signatureStatus = signatureStatus;
        this.publisherTrust = publisherTrust;
        this.accepted = "VERIFIED_HYBRID".equals(signatureStatus)
                && "MATCHED_BOTH_PINS".equals(publisherTrust) && api37Verified && hybridVerified;
        this.apkSha256 = apkSha256;
        this.inputBytes = inputBytes;
        this.api37Verified = api37Verified;
        this.hybridVerified = hybridVerified;
        this.api34Compatibility = api34Compatibility;
        this.classicalCertificateSha256 = classicalCertificateSha256;
        this.pqCertificateSha256 = pqCertificateSha256;
        this.pqAlgorithm = pqAlgorithm;
        this.provider = provider;
        this.issues = Collections.unmodifiableList(new ArrayList<>(issues));
    }

    public String summary() {
        StringBuilder out = new StringBuilder();
        out.append("Signatures: ").append(signatureStatus).append('\n');
        out.append("Publisher: ").append(publisherTrust).append('\n');
        out.append("Inspection policy: ").append(accepted ? "MATCHED" : "NOT MATCHED").append('\n');
        out.append("API 37 software verification: ").append(api37Verified).append('\n');
        out.append("Hybrid v3.2 verified: ").append(hybridVerified).append('\n');
        out.append("API 34 compatibility model: ").append(api34Compatibility).append('\n');
        out.append("PQ algorithm: ").append(pqAlgorithm).append('\n');
        out.append("Provider: ").append(provider).append('\n');
        out.append("Inspected bytes: ").append(inputBytes).append('\n');
        out.append("APK SHA-256: ").append(apkSha256).append('\n');
        out.append("Classical certificate SHA-256: ").append(classicalCertificateSha256).append('\n');
        out.append("PQ certificate SHA-256: ").append(pqCertificateSha256).append('\n');
        for (String issue : issues) out.append("Issue: ").append(issue).append('\n');
        return out.append('\n').append(SCOPE).toString();
    }

    public String toJson() {
        StringBuilder out = new StringBuilder("{\n");
        out.append("  \"schema_version\": 1,\n");
        field(out, "verifier_version", VERSION);
        field(out, "upstream_commit", QuantifyVerifier.UPSTREAM_COMMIT);
        field(out, "signature_status", signatureStatus);
        field(out, "publisher_trust", publisherTrust);
        out.append("  \"accepted\": ").append(accepted).append(",\n");
        field(out, "apk_sha256", apkSha256);
        out.append("  \"input_bytes\": ").append(inputBytes).append(",\n");
        out.append("  \"checked_api\": 37,\n");
        out.append("  \"api37_verified\": ").append(api37Verified).append(",\n");
        out.append("  \"hybrid_verified\": ").append(hybridVerified).append(",\n");
        field(out, "api34_compatibility_model", api34Compatibility);
        field(out, "classical_certificate_sha256", classicalCertificateSha256);
        field(out, "pq_certificate_sha256", pqCertificateSha256);
        field(out, "pq_algorithm", pqAlgorithm);
        field(out, "provider", provider);
        field(out, "rollback_protection", "NOT_IMPLEMENTED");
        field(out, "installation", "NOT_IMPLEMENTED");
        out.append("  \"issues\": [");
        for (int i=0; i<issues.size(); i++) {
            if (i>0) out.append(", ");
            out.append(quote(issues.get(i)));
        }
        out.append("],\n  \"scope\": ").append(quote(SCOPE)).append("\n}\n");
        return out.toString();
    }

    private static void field(StringBuilder out, String key, String value) {
        out.append("  ").append(quote(key)).append(": ").append(quote(value)).append(",\n");
    }

    static String quote(String value) {
        StringBuilder out = new StringBuilder("\"");
        for (int i=0; i<value.length(); i++) {
            char c = value.charAt(i);
            switch (c) {
                case '\\': out.append("\\\\"); break;
                case '"': out.append("\\\""); break;
                case '\n': out.append("\\n"); break;
                case '\r': out.append("\\r"); break;
                case '\t': out.append("\\t"); break;
                default:
                    if (c < 0x20) out.append(String.format("\\u%04x", (int)c));
                    else out.append(c);
            }
        }
        return out.append('"').toString();
    }
}
