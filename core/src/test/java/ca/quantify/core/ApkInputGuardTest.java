package ca.quantify.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.CRC32;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

class ApkInputGuardTest {
    private static final String MANIFEST = "AndroidManifest.xml";
    private static final long MIB = 1024L * 1024;
    @TempDir Path temporary;

    @Test
    void exactAdvertisedByteLimitsPassPreflightWithoutReadingEntryPayloads() throws Exception {
        File archive = zip(new Entry(MANIFEST, 2 * MIB), new Entry("one", 64 * MIB),
                new Entry("two", 64 * MIB), new Entry("three", 64 * MIB),
                new Entry("four", 62 * MIB));

        assertTrue(archive.length() < 2048);
        // Every actual payload is one byte, deliberately inconsistent with its metadata.
        // Preflight must not inflate or interpret it. This is NOT a valid signed APK.
        assertDoesNotThrow(() -> ApkInputGuard.inspect(archive));
    }

    @Test
    void advertisedManifestBeyondTwoMiBIsRejectedBeforeAnyInflation() throws Exception {
        reject(zip(new Entry(MANIFEST, 2 * MIB + 1)), "ANDROID_MANIFEST_SIZE_LIMIT");
    }

    @Test
    void advertisedSingleEntryBeyond64MiBIsRejected() throws Exception {
        reject(zip(new Entry(MANIFEST, 1), new Entry("payload", 64 * MIB + 1)),
                "ZIP_ENTRY_SIZE_LIMIT");
    }

    @Test
    void advertisedTotalBeyond256MiBIsRejected() throws Exception {
        reject(zip(new Entry(MANIFEST, 1), new Entry("one", 64 * MIB),
                new Entry("two", 64 * MIB), new Entry("three", 64 * MIB),
                new Entry("four", 64 * MIB)), "ZIP_TOTAL_INFLATED_SIZE_LIMIT");
    }

    @Test
    void only4096EntriesAreAdmitted() throws Exception {
        List<Entry> entries = new ArrayList<>();
        entries.add(new Entry(MANIFEST, 1));
        for (int i = 1; i < 4096; i++) entries.add(new Entry("entry-" + i, 0));
        File boundary = zip(entries.toArray(new Entry[0]));
        assertDoesNotThrow(() -> ApkInputGuard.inspect(boundary));

        entries.add(new Entry("entry-4096", 0));
        reject(zip(entries.toArray(new Entry[0])), "ZIP_ENTRY_COUNT_LIMIT");
    }

    @ParameterizedTest
    @CsvSource({
        "missing, MISSING_ANDROID_MANIFEST",
        "duplicate, DUPLICATE_ANDROID_MANIFEST",
        "empty, EMPTY_ANDROID_MANIFEST"
    })
    void requiresExactlyOneNonemptyManifest(String kind, String issue) throws Exception {
        File archive;
        if (kind.equals("missing")) archive = zip(new Entry("other", 1));
        else if (kind.equals("duplicate")) archive = zip(new Entry(MANIFEST, 1), new Entry(MANIFEST, 1));
        else archive = zip(new Entry(MANIFEST, 0));

        reject(archive, issue);
    }

    @Test
    void forgedInflatedMetadataCannotProduceAVerificationResult() throws Exception {
        File archive = zip(new Entry(MANIFEST, 2 * MIB + 1));
        VerificationReport report = QuantifyVerifier.verify(archive, new VerificationPolicy("", ""));

        assertAll(
                () -> assertEquals("INPUT_REJECTED", report.signatureStatus),
                () -> assertTrue(report.issues.contains("ANDROID_MANIFEST_SIZE_LIMIT")),
                () -> assertFalse(report.api37Verified),
                () -> assertFalse(report.hybridVerified),
                () -> assertFalse(report.accepted),
                () -> assertEquals("UNENROLLED", report.publisherTrust),
                () -> assertEquals("", report.provider));
    }

    private static void reject(File archive, String issue) {
        ApkInputGuard.InputLimitException error = assertThrows(ApkInputGuard.InputLimitException.class,
                () -> ApkInputGuard.inspect(archive));
        assertEquals(issue, error.issue);
    }

    /** Tiny ZIPs with independently controllable advertised central-directory sizes. */
    private File zip(Entry... entries) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        List<Integer> offsets = new ArrayList<>();
        CRC32 crc = new CRC32();
        crc.update('x');
        for (Entry entry : entries) {
            offsets.add(out.size());
            byte[] name = entry.name.getBytes(StandardCharsets.UTF_8);
            u32(out, 0x04034b50L);
            u16(out, 20); u16(out, 0); u16(out, 0); u16(out, 0); u16(out, 0);
            u32(out, crc.getValue()); u32(out, 1); u32(out, 1);
            u16(out, name.length); u16(out, 0);
            out.write(name); out.write('x');
        }
        int centralOffset = out.size();
        for (int i = 0; i < entries.length; i++) {
            Entry entry = entries[i];
            byte[] name = entry.name.getBytes(StandardCharsets.UTF_8);
            u32(out, 0x02014b50L);
            u16(out, 20); u16(out, 20); u16(out, 0); u16(out, 0); u16(out, 0); u16(out, 0);
            u32(out, crc.getValue()); u32(out, 1); u32(out, entry.advertisedSize);
            u16(out, name.length); u16(out, 0); u16(out, 0); u16(out, 0); u16(out, 0);
            u32(out, 0); u32(out, offsets.get(i)); out.write(name);
        }
        int centralSize = out.size() - centralOffset;
        u32(out, 0x06054b50L);
        u16(out, 0); u16(out, 0); u16(out, entries.length); u16(out, entries.length);
        u32(out, centralSize); u32(out, centralOffset); u16(out, 0);
        Path path = Files.createTempFile(temporary, "metadata-", ".apk");
        Files.write(path, out.toByteArray());
        return path.toFile();
    }

    private static void u16(ByteArrayOutputStream out, long value) {
        out.write((int) value & 255); out.write((int) (value >>> 8) & 255);
    }

    private static void u32(ByteArrayOutputStream out, long value) {
        u16(out, value); u16(out, value >>> 16);
    }

    private static final class Entry {
        final String name;
        final long advertisedSize;
        Entry(String name, long advertisedSize) {
            this.name = name;
            this.advertisedSize = advertisedSize;
        }
    }
}
