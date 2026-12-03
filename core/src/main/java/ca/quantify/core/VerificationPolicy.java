package ca.quantify.core;

import java.util.Locale;

/** Exact current certificate pins; no automatic enrollment or key rotation. */
public final class VerificationPolicy {
    public final String classicalCertSha256;
    public final String pqCertSha256;

    public VerificationPolicy(String classicalCertSha256, String pqCertSha256) {
        this.classicalCertSha256 = normalize(classicalCertSha256);
        this.pqCertSha256 = normalize(pqCertSha256);
    }

    public boolean hasBothPins() {
        return !classicalCertSha256.isEmpty() && !pqCertSha256.isEmpty();
    }

    private static String normalize(String value) {
        if (value == null) return "";
        String result = value.replace(":", "").replaceAll("\\s", "")
                .toLowerCase(Locale.ROOT);
        if (!result.isEmpty() && !result.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("A certificate fingerprint must contain exactly 64 hexadecimal digits.");
        }
        return result;
    }
}
