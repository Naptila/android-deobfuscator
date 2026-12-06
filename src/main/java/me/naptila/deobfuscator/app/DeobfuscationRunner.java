package me.naptila.deobfuscator.app;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.io.ApkArchive;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.io.OutputFiles;
import me.naptila.deobfuscator.report.JsonReport;

/** File-based DEX and APK processing workflow. */
public final class DeobfuscationRunner {
    private static final byte[] DEX_MAGIC = {'d', 'e', 'x', '\n'};
    private static final byte[] ZIP_MAGIC = {'P', 'K', 3, 4};

    private final Deobfuscator deobfuscator;

    public DeobfuscationRunner(Deobfuscator deobfuscator) {
        this.deobfuscator = deobfuscator;
    }

    public FileRunResult runInput(RunConfiguration config) throws IOException {
        if (config.input() == null) throw new IllegalArgumentException("input is required");
        byte[] magic;
        try (var stream = Files.newInputStream(config.input())) {
            magic = stream.readNBytes(4);
        }
        if (Arrays.equals(magic, DEX_MAGIC)) {
            return new FileRunResult(false, List.of(), Map.of(), List.of(), run(config));
        }
        if (!Arrays.equals(magic, ZIP_MAGIC)) {
            throw new IOException("Input must be a DEX or APK file");
        }
        Paths paths = validate(config);
        try (ApkArchive apk = new ApkArchive(paths.input())) {
            var result = deobfuscator.transform(apk.combined(), config.transformers(), config.maxRounds());
            var fileResult = new FileRunResult(true, apk.dexNames(), apk.classOwners(), apk.removedSignatures(), result);
            if (!config.dryRun()) apk.write(paths.output(), result.dex());
            if (paths.report() != null) OutputFiles.writeText(paths.report(), JsonReport.write(fileResult, config.dryRun()));
            return fileResult;
        }
    }

    public DexEngine.Result run(RunConfiguration config) throws IOException {
        Paths paths = validate(config);
        var dex = DexFiles.read(paths.input());
        DexEngine.Result result = deobfuscator.transform(dex, config.transformers(), config.maxRounds());
        if (!config.dryRun()) DexFiles.write(paths.output(), result.dex());
        if (paths.report() != null) OutputFiles.writeText(paths.report(), JsonReport.write(result, config.dryRun()));
        return result;
    }

    private static Paths validate(RunConfiguration config) throws IOException {
        if (config.input() == null) throw new IllegalArgumentException("input is required");
        if (!config.dryRun() && config.output() == null) {
            throw new IllegalArgumentException("output is required unless dryRun");
        }
        Path input = absolute(config.input());
        Path output = absolute(config.output());
        Path report = absolute(config.report());
        if (!config.dryRun()) OutputFiles.checkNew(output);
        if (report != null) {
            OutputFiles.checkNew(report);
            if (report.equals(input) || report.equals(output)) {
                throw new IllegalArgumentException("Report path must be distinct");
            }
        }
        return new Paths(input, output, report);
    }

    private static Path absolute(Path path) {
        return path == null ? null : path.toAbsolutePath().normalize();
    }

    private record Paths(Path input, Path output, Path report) {}
}
