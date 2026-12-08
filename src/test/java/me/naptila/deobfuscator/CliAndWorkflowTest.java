package me.naptila.deobfuscator;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import java.util.zip.ZipOutputStream;
import me.naptila.deobfuscator.app.DeobfuscationRunner;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.cli.Main;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.config.YamlConfiguration;
import me.naptila.deobfuscator.core.Pass;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.core.Pipeline;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.io.ApkArchive;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.strings.XorStringDecoder;
import me.naptila.deobfuscator.transform.TransformerProvider;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import me.naptila.deobfuscator.transformers.cleanup.ConstantSwitchTransformer;
import me.naptila.deobfuscator.transformers.cleanup.UnreachableCodeTransformer;
import me.naptila.deobfuscator.transformers.np.controlflow.DispatcherTransformer;
import me.naptila.deobfuscator.transformers.np.numbers.NumberTransformer;
import me.naptila.deobfuscator.transformers.strings.StringDecryptTransformer;
import org.jf.dexlib2.DexFileFactory;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction10t;
import org.jf.dexlib2.writer.pool.DexPool;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

/** End-to-end tests for CLI, YAML config, APK/multi-DEX rewriting, SPI discovery, scheduling, and pipeline rollback. */
public class CliAndWorkflowTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();

    /** Test SPI provider loaded via META-INF/services to verify plugin discovery and fresh instantiation. */
    public static final class ExampleProvider implements TransformerProvider {
        @Override public String id() { return "test.constant"; }
        @Override public String description() { return "Test configurable transformer"; }

        @Override
        public DexPass create(TransformerOptions options) {
            options.requireOnly("value", "failPrepare");
            int value = (Integer) options.values().getOrDefault("value", 42);
            boolean fail = (Boolean) options.values().getOrDefault("failPrepare", false);
            return new DexPass() {
                private boolean prepared;
                @Override public String id() { return "test.constant"; }
                @Override public void prepare(DexContext context) {
                    if (prepared) throw new IllegalStateException("Transformer instance reused across runs");
                    prepared = true;
                    if (fail) throw new IllegalStateException("Preparation failed");
                }
                @Override public PassResult run(MethodContext context) {
                    if (!prepared) throw new IllegalStateException("Missing preparation");
                    Instruction first = context.code().getInstructions().get(0);
                    if (first.getOpcode() != Opcode.CONST) return PassResult.unchanged();
                    if (((NarrowLiteralInstruction) first).getNarrowLiteral() == value) return PassResult.unchanged();
                    context.code().replaceInstruction(0, new BuilderInstruction31i(Opcode.CONST, 0, value));
                    return PassResult.changed(1);
                }
            };
        }
    }

    private Path root() {
        return directory.getRoot().toPath();
    }

    private byte[] dexBytes(String type, int value) throws Exception {
        var code = new MethodImplementationBuilder(1);
        code.addInstruction(new BuilderInstruction31i(Opcode.CONST, 0, value));
        code.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        var method = new ImmutableMethod(type, "value", List.of(), "I", 9, Set.of(), Set.of(), code.getMethodImplementation());
        var cls = new ImmutableClassDef(type, 1, "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(method));
        Path file = root().resolve(UUID.randomUUID() + ".dex");
        DexFiles.write(file, new ImmutableDexFile(Opcodes.forApi(28), List.of(cls)));
        return Files.readAllBytes(file);
    }

    private Path buildApk(String filename, Map<String, byte[]> code) throws Exception {
        Path file = root().resolve(filename);
        try (ZipOutputStream out = new ZipOutputStream(Files.newOutputStream(file))) {
            putZip(out, "AndroidManifest.xml", new byte[] {1, 2, 3}, true);
            putZip(out, "resources.arsc", new byte[] {4, 5, 6, 7}, true);
            putZip(out, "lib/arm64-v8a/libfixture.so", new byte[] {9, 8, 7}, true);
            putZip(out, "assets/中文.txt", "中文\nresource".getBytes(StandardCharsets.UTF_8), false);
            putZip(out, "META-INF/services/fixture", new byte[] {42}, false);
            putZip(out, "META-INF/CERT.RSA", new byte[] {0}, false);
            putZip(out, "META-INF/CERT.SF", new byte[] {0}, false);
            putZip(out, "META-INF/MANIFEST.MF", new byte[] {0}, false);
            for (var entry : code.entrySet()) {
                putZip(out, entry.getKey(), entry.getValue(), entry.getKey().equals("classes.dex"));
            }
        }
        return file;
    }

    private static void putZip(ZipOutputStream out, String name, byte[] data, boolean stored) throws IOException {
        ZipEntry entry = new ZipEntry(name);
        if (stored) {
            CRC32 crc = new CRC32();
            crc.update(data);
            entry.setMethod(ZipEntry.STORED);
            entry.setSize(data.length);
            entry.setCrc(crc.getValue());
        }
        out.putNextEntry(entry);
        out.write(data);
        out.closeEntry();
    }

    private RunConfiguration config(Path input, String output, boolean preview, List<TransformerSpec> specs) {
        return new RunConfiguration(input, root().resolve(output), root().resolve(output + ".json"), preview, 20, specs);
    }

    private DeobfuscationRunner runner() {
        return new DeobfuscationRunner(new Deobfuscator(TransformerRegistry.discover()));
    }

    private static int u16(byte[] bytes, int offset) {
        return (bytes[offset] & 255) | (bytes[offset + 1] & 255) << 8;
    }

    // --- YAML & Runner ---

    @Test
    public void yamlConfigurationReadsUnicodePathsOrderAndOptions() throws Exception {
        Path yaml = root().resolve("configuration.yml");
        Files.writeString(yaml, """
                input: "输入 ' #.dex"
                report: "报告.json"
                dryRun: true
                maxRounds: 37
                transformers:
                  - id: strings.decrypt
                    options:
                      xorMethods:
                        - 'Lx;->a(I)V'
                  - id: np.cleanup
                    options:
                      assumeClosedWorld: false
                      removeProtectedStringCalls: true
                """);
        var expected = new RunConfiguration(
                root().resolve("输入 ' #.dex").toAbsolutePath().normalize(),
                null,
                root().resolve("报告.json").toAbsolutePath().normalize(),
                true,
                37,
                List.of(
                        new TransformerSpec("strings.decrypt",
                                new TransformerOptions(Map.of("xorMethods", List.of("Lx;->a(I)V")))),
                        new TransformerSpec("np.cleanup",
                                new TransformerOptions(Map.of("assumeClosedWorld", false, "removeProtectedStringCalls", true)))));
        assertEquals(expected, YamlConfiguration.read(yaml));

        Files.writeString(yaml, "dryRun: false\nmaxRounds: 1\ntransformers: []\n");
        assertEquals(new RunConfiguration(null, null, null, false, 1, List.of()), YamlConfiguration.read(yaml));
    }

    @Test
    public void runnerWritesDexAndReportRefusesOverwriteAndSupportsDryRun() throws Exception {
        Path input = root().resolve("input.dex");
        Path output = root().resolve("output.dex");
        Path report = root().resolve("report.json");
        DexFiles.write(input, new ImmutableDexFile(Opcodes.forApi(28), List.of()));

        var cfg = new RunConfiguration(input, output, report, false, 1, List.of());
        runner().runInput(cfg);
        assertTrue(Files.exists(output));
        assertTrue(Files.exists(report));

        byte[] previous = Files.readAllBytes(output);
        assertThrows(IOException.class, () -> runner().runInput(cfg));
        assertArrayEquals(previous, Files.readAllBytes(output));

        Path unwritten = root().resolve("preview.dex");
        runner().runInput(new RunConfiguration(input, unwritten, null, true, 1, List.of()));
        assertFalse(Files.exists(unwritten));
    }

    // --- CLI, Pipeline, Rollback, SPI & Scheduling ---

    @Test
    public void cliWritesReadableDexAndReportAndNeverOverwritesInput() throws Exception {
        Path input = root().resolve("input.dex");
        Path output = root().resolve("output.dex");
        Path report = root().resolve("report.json");
        DexPool.writeTo(input.toString(), Fixtures.npDex(Fixtures.flattened(true, false, false)));
        byte[] original = Files.readAllBytes(input);
        ByteArrayOutputStream messages = new ByteArrayOutputStream();
        PrintStream log = new PrintStream(messages);
        assertEquals(messages.toString(), 0, Main.run(new String[] {
                "--input", input.toString(), "--output", output.toString(), "--report", report.toString(),
                "--transformers", "np.numbers,np.dispatcher,dex.constant-switch,dex.unreachable"}, log, log));
        assertTrue(Files.readString(report).contains("\"changedMethods\": 1"));
        assertEquals("yes".hashCode(), Fixtures.execute(Fixtures.first(DexFileFactory.loadDexFile(output.toFile(), null)), 1));
        assertEquals(1, Main.run(new String[] {"--input", input.toString(), "--output", input.toString()}, log, log));
        assertArrayEquals(original, Files.readAllBytes(input));
        assertEquals(1, Main.run(new String[] {"--input", input.toString(), "--output", output.toString()}, log, log));
        Path dryOutput = root().resolve("dry.dex");
        assertEquals(0, Main.run(new String[] {"--input", input.toString(), "--output", dryOutput.toString(), "--dry-run"}, log, log));
        assertFalse(Files.exists(dryOutput));
        assertEquals(1, Main.run(new String[] {"--input", input.toString(), "--dry-run", "--passes", "not-a-pass"}, log, log));
        ByteArrayOutputStream versionOut = new ByteArrayOutputStream();
        assertEquals(0, Main.run(new String[] {"--version"}, new PrintStream(versionOut), log));
        assertTrue(versionOut.toString(StandardCharsets.UTF_8).trim().startsWith("deobfuscator 0.2.0"));
    }

    @Test
    public void pipelineReportsIterationLimitDuplicateIdsAndIsolatesRollback() {
        Pass<int[]> forever = new Pass<>() {
            @Override public String id() { return "test.forever"; }
            @Override public PassResult run(int[] value) { value[0]++; return PassResult.changed(1); }
        };
        Pipeline.Result res = new Pipeline<>(List.of(forever), 3).run(new int[1]);
        assertFalse(res.converged());
        assertEquals(3, res.edits());
        assertThrows(IllegalArgumentException.class, () -> new Pipeline<>(List.of(forever, forever), 3));

        DexPass broken = new DexPass() {
            @Override public String id() { return "test.failure"; }
            @Override public PassResult run(MethodContext context) {
                context.code().replaceInstruction(0, new BuilderInstruction10x(Opcode.NOP));
                throw new IllegalStateException("test rollback");
            }
        };
        Method original = Fixtures.flattened(false, false, false);
        DexEngine.Result result = new DexEngine(List.of(broken), 2).transform(Fixtures.dex(original));
        assertEquals(1, result.failedMethods());
        assertEquals(0, result.changedMethods());
        assertEquals(Fixtures.execute(original, 1), Fixtures.execute(Fixtures.first(result.dex()), 1));
    }

    @Test
    public void spiDiscoversCustomProvidersSchedulesCleanupOnceAndValidatesOptions() {
        TransformerRegistry registry = TransformerRegistry.discover();
        assertTrue(registry.providers().stream().anyMatch(p -> p.id().equals("test.constant")));
        assertFalse(RunConfiguration.defaults().transformers().stream().anyMatch(s -> s.id().startsWith("test.")));

        var strings = new TransformerSpec("np.strings", new TransformerOptions(Map.of("removeProtectedStringCalls", true)));
        var auto = registry.scheduled(List.of(new TransformerSpec("np.numbers"), strings));
        assertEquals(1, auto.stream().filter(s -> s.id().equals("np.cleanup")).count());
        assertTrue(auto.stream().filter(s -> s.id().equals("np.cleanup")).findFirst().orElseThrow()
                .options().bool("removeProtectedStringCalls"));

        var explicit = new TransformerSpec("np.cleanup", new TransformerOptions(Map.of("removeProtectedStringCalls", false)));
        var scheduled = registry.scheduled(List.of(strings, explicit));
        assertEquals(explicit, scheduled.get(1));
        assertEquals(1, scheduled.stream().filter(s -> s.id().equals("np.cleanup")).count());
        assertThrows(IllegalArgumentException.class, () -> registry.create(List.of(
                new TransformerSpec("np.strings", new TransformerOptions(Map.of("removeProtectedStringCalls", "true"))))));

        var b = new MethodImplementationBuilder(1);
        Fixtures.integer(b, 0, 1);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method constant = Fixtures.method("value", List.of(), "I", b.getMethodImplementation());
        Deobfuscator app = new Deobfuscator(registry);
        var specs = List.of(new TransformerSpec("test.constant", new TransformerOptions(Map.of("value", 123))));
        for (int run = 0; run < 2; run++) {
            var result = app.transform(Fixtures.dex(constant), specs, 5);
            assertEquals(0, result.failedMethods());
            assertEquals(123, Fixtures.execute(Fixtures.first(result.dex()), 0));
        }
    }

    @Test
    public void stringAndControlFlowPassesCooperateAndRoundTripIdempotently() throws Exception {
        List<DexPass> passes = List.of(
                new StringDecryptTransformer(List.of(new XorStringDecoder(Fixtures.DECODE))),
                new NumberTransformer(),
                new DispatcherTransformer(),
                new ConstantSwitchTransformer(),
                new UnreachableCodeTransformer());
        for (boolean expanded : new boolean[] {false, true}) {
            for (boolean fallthrough : new boolean[] {false, true}) {
                Method original = Fixtures.flattened(expanded, fallthrough, false, true);
                DexEngine.Result res = new DexEngine(passes, 20).transform(Fixtures.npDex(original));
                assertEquals(0, res.failedMethods());
                assertTrue(res.methods().stream().allMatch(DexEngine.MethodReport::converged));
                Method restored = Fixtures.first(res.dex());
                for (int input : new int[] {Integer.MIN_VALUE, -1, 0, 1, Integer.MAX_VALUE}) {
                    assertEquals(Fixtures.execute(original, input), Fixtures.execute(restored, input));
                }
                for (Instruction insn : restored.getImplementation().getInstructions()) {
                    assertFalse(CodeGraph.isSwitch(insn.getOpcode()));
                }
                Path dex = root().resolve("result-" + expanded + "-" + fallthrough + ".dex");
                DexPool.writeTo(dex.toString(), Fixtures.npDex(restored));
                Method reread = Fixtures.first(DexFileFactory.loadDexFile(dex.toFile(), null));
                assertEquals(Fixtures.execute(original, 42), Fixtures.execute(reread, 42));
                assertEquals(0, new DexEngine(passes, 20).transform(Fixtures.npDex(reread)).changedMethods());
            }
        }
        // Without a configured decoder, unknown state prevents dispatcher folding.
        Method encrypted = Fixtures.flattened(true, true, false, true);
        assertEquals(0, new DexEngine(List.of(new DispatcherTransformer(), new ConstantSwitchTransformer()), 20)
                .transform(Fixtures.npDex(encrypted)).changedMethods());
    }

    // --- APK & Multi-DEX ---

    @Test
    public void multidexIsAnalyzedTogetherAndWrittenBackToOriginalOwners() throws Exception {
        Path input = buildApk("input.apk", Map.of(
                "classes.dex", dexBytes("Lprimary/Test;", 7),
                "classes2.dex", dexBytes("Lsecondary/Test;", 9)));
        boolean[] prepared = {false};
        var registry = new TransformerRegistry(List.of(new TransformerProvider() {
            @Override public String id() { return "test.cross-dex"; }
            @Override public String description() { return "Requires both original DEX classes"; }
            @Override public DexPass create(TransformerOptions options) {
                return new DexPass() {
                    @Override public String id() { return "test.cross-dex"; }
                    @Override public void prepare(DexContext context) {
                        assertFalse(prepared[0]);
                        prepared[0] = true;
                        assertEquals(Set.of("Lprimary/Test;", "Lsecondary/Test;"), context.classes().keySet());
                    }
                    @Override public PassResult run(MethodContext context) {
                        var first = context.code().getInstructions().get(0);
                        if (((NarrowLiteralInstruction) first).getNarrowLiteral() == 73) return PassResult.unchanged();
                        context.code().replaceInstruction(0, new BuilderInstruction31i(Opcode.CONST, 0, 73));
                        return PassResult.changed(1);
                    }
                };
            }
        }));
        var cfg = config(input, "output.apk", false, List.of(new TransformerSpec("test.cross-dex")));
        var result = new DeobfuscationRunner(new Deobfuscator(registry)).runInput(cfg);
        assertTrue(prepared[0]);
        assertTrue(result.apk());
        assertEquals(2, result.result().changedMethods());
        assertEquals(List.of("classes.dex", "classes2.dex"), result.dexEntries());
        try (ApkArchive output = new ApkArchive(cfg.output())) {
            assertEquals(result.classOwners(), output.classOwners());
            for (var cls : output.combined().getClasses()) {
                for (var method : cls.getMethods()) assertEquals(73, Fixtures.execute(method, 0));
            }
        }
        String report = Files.readString(cfg.report());
        assertTrue(report.contains("\"outputSigning\": \"unsigned\""));
        assertTrue(report.contains("classes2.dex"));
    }

    @Test
    public void apkPreservesResourcesAlignmentStripsSignaturesAndRejectsMalformedInputs() throws Exception {
        Path input = buildApk("input.apk", Map.of("classes.dex", dexBytes("Lsample/Test;", 1)));
        var cfg = config(input, "output.apk", false, List.of());
        runner().runInput(cfg);
        try (ZipFile before = new ZipFile(input.toFile()); ZipFile after = new ZipFile(cfg.output().toFile())) {
            for (String name : List.of(
                    "AndroidManifest.xml", "resources.arsc", "lib/arm64-v8a/libfixture.so",
                    "assets/中文.txt", "META-INF/services/fixture")) {
                try (InputStream a = before.getInputStream(before.getEntry(name));
                     InputStream b = after.getInputStream(after.getEntry(name))) {
                    assertArrayEquals(a.readAllBytes(), b.readAllBytes());
                }
                assertEquals(before.getEntry(name).getMethod(), after.getEntry(name).getMethod());
            }
            assertNull(after.getEntry("META-INF/CERT.RSA"));
            assertNull(after.getEntry("META-INF/CERT.SF"));
            assertNull(after.getEntry("META-INF/MANIFEST.MF"));
            byte[] raw = Files.readAllBytes(cfg.output());
            int offset = 0;
            while (u16(raw, offset) == 0x4b50 && u16(raw, offset + 2) == 0x0403) {
                int nameLen = u16(raw, offset + 26);
                int extraLen = u16(raw, offset + 28);
                String name = new String(raw, offset + 30, nameLen, StandardCharsets.UTF_8);
                int start = offset + 30 + nameLen + extraLen;
                ZipEntry entry = after.getEntry(name);
                if (entry.getMethod() == ZipEntry.STORED) {
                    assertEquals(name, 0, start % (name.endsWith(".so") ? 16384 : 4));
                }
                offset = start + (int) entry.getCompressedSize() + ((u16(raw, offset + 6) & 8) != 0 ? 16 : 0);
            }
        }

        // Preview mode & overwrite guard
        var preview = config(input, "preview.apk", true, List.of());
        runner().runInput(preview);
        assertFalse(Files.exists(preview.output()));
        assertTrue(Files.readString(preview.report()).contains("not-written"));
        var blocked = config(input, "blocked.apk", false, List.of());
        Files.writeString(blocked.output(), "keep");
        assertThrows(IOException.class, () -> runner().runInput(blocked));
        assertEquals("keep", Files.readString(blocked.output()));
        assertFalse(Files.exists(blocked.report()));

        // Duplicate classes and malformed secondary DEX abort cleanly
        byte[] dex = dexBytes("Lsample/Test;", 1);
        for (Path bad : List.of(
                buildApk("dup.apk", Map.of("classes.dex", dex, "classes2.dex", dex)),
                buildApk("bad.apk", Map.of("classes.dex", dex, "classes2.dex", new byte[] {1, 2, 3})))) {
            var badCfg = config(bad, bad.getFileName() + ".out.apk", false, List.of());
            assertThrows(Exception.class, () -> runner().runInput(badCfg));
            assertFalse(Files.exists(badCfg.output()));
            assertFalse(Files.exists(badCfg.report()));
        }

        // Unknown generated class or invalid secondary output cleans staging without publishing
        Path outUnknown = root().resolve("unknown.apk");
        try (ApkArchive apk = new ApkArchive(input)) {
            Path other = root().resolve("other.dex");
            Files.write(other, dexBytes("Lunknown/Test;", 2));
            assertThrows(IOException.class, () -> apk.write(outUnknown, DexFiles.read(other)));
        }
        assertFalse(Files.exists(outUnknown));

        Path multi = buildApk("multi.apk", Map.of(
                "classes.dex", dexBytes("Lprimary/Test;", 1),
                "classes2.dex", dexBytes("Lsecondary/Test;", 2)));
        Path outInvalid = root().resolve("invalid.apk");
        try (ApkArchive apk = new ApkArchive(multi)) {
            var invalidCode = new ImmutableMethodImplementation(
                    0, List.of(new ImmutableInstruction10t(Opcode.GOTO, 127)), List.of(), List.of());
            var method = new ImmutableMethod("Lsecondary/Test;", "broken", List.of(), "V", 9, Set.of(), Set.of(), invalidCode);
            var invalidCls = new ImmutableClassDef("Lsecondary/Test;", 1, "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(method));
            var primary = apk.combined().getClasses().stream().filter(c -> c.getType().equals("Lprimary/Test;")).findFirst().orElseThrow();
            assertThrows(Exception.class, () -> apk.write(outInvalid, new ImmutableDexFile(apk.combined().getOpcodes(), List.of(primary, invalidCls))));
        }
        assertFalse(Files.exists(outInvalid));
        try (var files = Files.list(root())) {
            assertFalse(files.anyMatch(p -> p.getFileName().toString().startsWith(".deobfuscator-apk-")));
        }
    }
}
