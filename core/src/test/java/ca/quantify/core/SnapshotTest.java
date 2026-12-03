package ca.quantify.core;

import static org.junit.jupiter.api.Assertions.*;

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests the actual stream boundary and failure cleanup rather than trusting reported size. */
class SnapshotTest {
    @TempDir Path temporary;

    @Test
    void copiesExactBytesEvenWhenAvailableReportsZeroAndABulkReadMakesNoProgress() throws Exception {
        byte[] bytes = new byte[131075];
        for (int i = 0; i < bytes.length; i++) bytes[i] = (byte) (i * 31);
        InputStream input = new ByteArrayInputStream(bytes) {
            boolean returnZero = true;
            @Override public int available() { return 0; }
            @Override public synchronized int read(byte[] buffer, int offset, int length) {
                if (returnZero) { returnZero = false; return 0; }
                return super.read(buffer, offset, length);
            }
        };

        File snapshot = Snapshot.copy(input, temporary.toFile());

        assertEquals(bytes.length, snapshot.length());
        assertArrayEquals(bytes, Files.readAllBytes(snapshot.toPath()));
    }

    @Test
    void acceptsExactly64MiBWithoutAllocatingAnInputSizedArray() throws Exception {
        CountingStream input = new CountingStream(64L * 1024 * 1024);

        File snapshot = Snapshot.copy(input, temporary.toFile());

        assertEquals(64L * 1024 * 1024, input.emitted);
        assertEquals(input.emitted, snapshot.length());
    }

    @Test
    void rejectsTheFirstByteBeyond64MiBAndRemovesThePartialSnapshot() throws Exception {
        CountingStream input = new CountingStream(64L * 1024 * 1024 + 1);

        assertThrows(IOException.class, () -> Snapshot.copy(input, temporary.toFile()));

        assertEquals(64L * 1024 * 1024 + 1, input.emitted);
        assertDirectoryEmpty();
    }

    @Test
    void rejectsEmptyInputAndRemovesTheTemporaryFile() throws Exception {
        assertThrows(IOException.class,
                () -> Snapshot.copy(new ByteArrayInputStream(new byte[0]), temporary.toFile()));

        assertDirectoryEmpty();
    }

    @Test
    void readFailureAfterPartialProgressRemovesTheTemporaryFile() throws Exception {
        InputStream input = new InputStream() {
            boolean firstRead = true;
            @Override public int read() throws IOException { throw new IOException("synthetic failure"); }
            @Override public int read(byte[] buffer, int offset, int length) throws IOException {
                if (!firstRead) throw new IOException("synthetic failure");
                firstRead = false;
                Arrays.fill(buffer, offset, offset + 19, (byte) 7);
                return 19;
            }
        };

        assertThrows(IOException.class, () -> Snapshot.copy(input, temporary.toFile()));

        assertDirectoryEmpty();
    }

    @Test
    void cancellationDoesNotLeaveAnApparentlyCompleteSnapshot() throws Exception {
        try {
            Thread.currentThread().interrupt();
            assertThrows(IOException.class, () -> Snapshot.copy(
                    new ByteArrayInputStream(new byte[] {1, 2, 3}), temporary.toFile()));
        } finally {
            Thread.interrupted(); // Do not leak an interrupt to the JUnit runner.
        }

        assertDirectoryEmpty();
    }

    private void assertDirectoryEmpty() throws IOException {
        try (Stream<Path> children = Files.list(temporary)) {
            assertEquals(0L, children.count(), "Failed import retained a partial snapshot");
        }
    }

    private static final class CountingStream extends InputStream {
        private long remaining;
        long emitted;

        CountingStream(long length) { remaining = length; }

        @Override public int available() { return 0; }

        @Override public int read() {
            if (remaining == 0) return -1;
            remaining--;
            emitted++;
            return 0x5a;
        }

        @Override public int read(byte[] buffer, int offset, int length) {
            if (length == 0) return 0;
            if (remaining == 0) return -1;
            int count = (int) Math.min(remaining, length);
            Arrays.fill(buffer, offset, offset + count, (byte) 0x5a);
            remaining -= count;
            emitted += count;
            return count;
        }
    }
}
