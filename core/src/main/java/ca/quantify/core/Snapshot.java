package ca.quantify.core;

import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;

/** Copies a granted input once; no extension, filename, or reported size is trusted. */
public final class Snapshot {
    public static final long MAX_BYTES = 64L * 1024 * 1024;
    private Snapshot() {}

    public static File copy(InputStream input, File directory) throws IOException {
        if (input == null) throw new IOException("The selected file could not be opened.");
        if (!directory.isDirectory() && !directory.mkdirs()) {
            throw new IOException("Cannot create private snapshot directory.");
        }
        File target = File.createTempFile("quantify-", ".apk", directory);
        boolean complete = false;
        try {
            long total = 0;
            byte[] buffer = new byte[65536];
            try (FileOutputStream output = new FileOutputStream(target)) {
                int count;
                while ((count = input.read(buffer)) != -1) {
                    if (Thread.currentThread().isInterrupted()) throw new IOException("Import cancelled.");
                    if (count == 0) {
                        int next = input.read();
                        if (next == -1) break;
                        if (++total > MAX_BYTES) throw new IOException("Input exceeds the 64 MiB limit.");
                        output.write(next);
                    } else {
                        total += count;
                        if (total > MAX_BYTES) throw new IOException("Input exceeds the 64 MiB limit.");
                        output.write(buffer, 0, count);
                    }
                }
                output.getFD().sync();
            }
            if (total == 0) throw new IOException("The selected file is empty.");
            if (!target.setReadOnly()) throw new IOException("Cannot make snapshot read-only.");
            complete = true;
            return target;
        } finally {
            if (!complete && target.exists() && !target.delete()) target.deleteOnExit();
        }
    }
}
