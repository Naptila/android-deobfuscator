package me.naptila.deobfuscator;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import me.naptila.deobfuscator.app.DeobfuscationRunner;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.config.YamlConfiguration;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public class CliWorkflowTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();

    @Test public void yamlConfigurationReadsUnicodePathsOrderAndOptions() throws Exception {
        Path root = directory.getRoot().toPath();
        Path yaml = root.resolve("configuration.yml");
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
                root.resolve("输入 ' #.dex").toAbsolutePath().normalize(),
                null,
                root.resolve("报告.json").toAbsolutePath().normalize(),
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

    @Test public void runnerWritesDexAndReportRefusesOverwriteAndSupportsDryRun() throws Exception {
        Path root = directory.getRoot().toPath();
        Path input = root.resolve("input.dex");
        Path output = root.resolve("output.dex");
        Path report = root.resolve("report.json");
        DexFiles.write(input, new ImmutableDexFile(Opcodes.forApi(28), List.of()));

        var runner = new DeobfuscationRunner(new Deobfuscator(TransformerRegistry.discover()));
        var config = new RunConfiguration(input, output, report, false, 1, List.of());
        runner.runInput(config);
        assertTrue(Files.exists(output));
        assertTrue(Files.exists(report));

        byte[] previous = Files.readAllBytes(output);
        assertThrows(IOException.class, () -> runner.runInput(config));
        assertArrayEquals(previous, Files.readAllBytes(output));

        Path unwritten = root.resolve("preview.dex");
        runner.runInput(new RunConfiguration(input, unwritten, null, true, 1, List.of()));
        assertFalse(Files.exists(unwritten));
    }
}
