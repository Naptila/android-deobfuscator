package me.naptila.deobfuscator.io;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;

public final class OutputFiles {
    private OutputFiles() {}

    public static Path checkNew(Path path) throws IOException {
        Path normalized = path.toAbsolutePath().normalize();
        if (Files.exists(normalized, LinkOption.NOFOLLOW_LINKS)) {
            throw new IOException("Refusing to overwrite: " + normalized);
        }
        Path parent = normalized.getParent();
        if (parent == null || !Files.isDirectory(parent)) {
            throw new IOException("Output directory does not exist: " + parent);
        }
        return normalized;
    }

    public static void writeText(Path path, String text) throws IOException {
        Path normalized = checkNew(path);
        Path temporary = Files.createTempFile(normalized.getParent(), ".deobfuscator-", ".json");
        try {
            Files.writeString(temporary, text);
            Files.move(temporary, normalized);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
