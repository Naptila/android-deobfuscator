package me.naptila.deobfuscator.io;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import me.naptila.deobfuscator.dex.CodeGraph;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.writer.pool.DexPool;

public final class DexFiles {
    private DexFiles() {}

    public static DexFile read(Path input) throws IOException {
        try (InputStream stream = Files.newInputStream(input)) {
            if (!Arrays.equals(stream.readNBytes(4), new byte[]{'d', 'e', 'x', '\n'})) {
                throw new IllegalArgumentException("Expected standalone DEX; use DeobfuscationRunner.runInput for APK input");
            }
        }
        return DexFileFactory.loadDexFile(input.toFile(), null);
    }

    public static void write(Path output, DexFile dex) throws IOException {
        Path normalized = OutputFiles.checkNew(output);
        Path temporary = Files.createTempFile(normalized.getParent(), ".deobfuscator-", ".dex");
        try {
            DexPool.writeTo(temporary.toString(), dex);
            CodeGraph.validateAll(DexFileFactory.loadDexFile(temporary.toFile(), null));
            Files.move(temporary, normalized);
        } finally {
            Files.deleteIfExists(temporary);
        }
    }
}
