package ca.quantify.core;

import java.io.File;
import java.io.IOException;
import java.util.Enumeration;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Rejects ZIP metadata outside this milestone's narrow input profile before apksig runs.
 * No entry is opened or decompressed here. These are admission limits, not a bound on
 * all memory or CPU consumed by the ZIP implementation or the downstream verifier.
 */
final class ApkInputGuard {
    static final long MAX_MANIFEST_BYTES = 2L * 1024 * 1024;
    static final long MAX_ENTRY_BYTES = 64L * 1024 * 1024;
    static final long MAX_TOTAL_BYTES = 256L * 1024 * 1024;
    static final int MAX_ENTRIES = 4096;

    private ApkInputGuard() {}

    static void inspect(File file) throws IOException {
        int count = 0;
        int manifestCount = 0;
        long total = 0;
        try (ZipFile archive = new ZipFile(file)) {
            Enumeration<? extends ZipEntry> entries = archive.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                if (++count > MAX_ENTRIES) throw new InputLimitException("ZIP_ENTRY_COUNT_LIMIT");

                long size = entry.getSize();
                if (size < 0 || entry.getCompressedSize() < 0) {
                    throw new InputLimitException("ZIP_ENTRY_SIZE_UNKNOWN");
                }
                if (size > MAX_ENTRY_BYTES) throw new InputLimitException("ZIP_ENTRY_SIZE_LIMIT");
                // Subtract before adding so a hostile advertised size cannot overflow the sum.
                if (size > MAX_TOTAL_BYTES - total) {
                    throw new InputLimitException("ZIP_TOTAL_INFLATED_SIZE_LIMIT");
                }
                total += size;

                if ("AndroidManifest.xml".equals(entry.getName())) {
                    if (++manifestCount > 1) throw new InputLimitException("DUPLICATE_ANDROID_MANIFEST");
                    if (size == 0) throw new InputLimitException("EMPTY_ANDROID_MANIFEST");
                    if (size > MAX_MANIFEST_BYTES) {
                        throw new InputLimitException("ANDROID_MANIFEST_SIZE_LIMIT");
                    }
                }
            }
        }
        if (manifestCount != 1) throw new InputLimitException("MISSING_ANDROID_MANIFEST");
    }

    static final class InputLimitException extends IOException {
        final String issue;

        InputLimitException(String issue) {
            super(issue);
            this.issue = issue;
        }
    }
}
