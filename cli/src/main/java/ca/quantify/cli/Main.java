package ca.quantify.cli;

import ca.quantify.core.QuantifyVerifier;
import ca.quantify.core.Snapshot;
import ca.quantify.core.VerificationPolicy;
import ca.quantify.core.VerificationReport;
import java.io.File;
import java.io.FileInputStream;
import java.nio.file.Files;

/** Exit 0: verified with both expected pins; 2: inspected but policy not met; 3: input error. */
public final class Main {
    public static void main(String[] args) throws Exception {
        if (args.length != 1 && args.length != 3) {
            System.err.println("Usage: quantify APK [EXPECTED_CLASSICAL_CERT_SHA256 EXPECTED_PQ_CERT_SHA256]");
            System.exit(3);
        }
        File temporary = Files.createTempDirectory("quantify-").toFile();
        File snapshot = null;
        int exit = 3;
        try {
            VerificationPolicy policy = new VerificationPolicy(args.length==3 ? args[1] : "",
                    args.length==3 ? args[2] : "");
            try (FileInputStream input = new FileInputStream(args[0])) {
                snapshot = Snapshot.copy(input, temporary);
            }
            VerificationReport report = QuantifyVerifier.verify(snapshot, policy);
            System.out.print(report.toJson());
            exit = report.accepted ? 0 : 2;
        } catch (Exception e) {
            System.err.println("Inspection could not complete: " + e.getClass().getSimpleName());
        } finally {
            if (snapshot != null) snapshot.delete();
            temporary.delete();
        }
        System.exit(exit);
    }
}
