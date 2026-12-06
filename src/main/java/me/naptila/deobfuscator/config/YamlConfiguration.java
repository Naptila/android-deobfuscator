package me.naptila.deobfuscator.config;

import java.io.IOException;
import java.io.Reader;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

/** Strict data-only YAML loader; top-level file paths resolve relative to the YAML file. */
public final class YamlConfiguration {
    private YamlConfiguration() {}

    public static RunConfiguration read(Path file) throws IOException {
        LoaderOptions options = new LoaderOptions();
        options.setAllowDuplicateKeys(false);
        options.setMaxAliasesForCollections(0);
        options.setCodePointLimit(1_000_000);
        Map<String, Object> root;
        try (Reader reader = Files.newBufferedReader(file)) {
            root = map(new Yaml(new SafeConstructor(options)).load(reader), "configuration");
        }
        TransformerOptions.requireOnlyKeys(root.keySet(), "Unknown configuration keys: ",
                "input", "output", "report", "dryRun", "maxRounds", "transformers");
        RunConfiguration defaults = RunConfiguration.defaults();
        List<TransformerSpec> specs = defaults.transformers();
        if (root.containsKey("transformers")) {
            if (!(root.get("transformers") instanceof List<?> list)) {
                throw new IllegalArgumentException("transformers must be an ordered list");
            }
            specs = new ArrayList<>();
            for (Object item : list) {
                if (item instanceof String id) {
                    specs.add(new TransformerSpec(id));
                } else {
                    Map<String, Object> spec = map(item, "transformer");
                    TransformerOptions.requireOnlyKeys(spec.keySet(), "Unknown configuration keys: ", "id", "options");
                    specs.add(new TransformerSpec(
                            string(spec.get("id"), "transformer.id"),
                            new TransformerOptions(spec.containsKey("options")
                                    ? map(spec.get("options"), "transformer.options")
                                    : Map.of())));
                }
            }
        }
        Object rounds = root.getOrDefault("maxRounds", defaults.maxRounds());
        if (!(rounds instanceof Integer count)) throw new IllegalArgumentException("maxRounds must be an integer");
        Object dryRun = root.getOrDefault("dryRun", false);
        if (!(dryRun instanceof Boolean dry)) throw new IllegalArgumentException("dryRun must be a boolean");
        Path base = file.toAbsolutePath().normalize().getParent();
        return new RunConfiguration(path(root, "input", base), path(root, "output", base), path(root, "report", base),
                dry, count, specs);
    }

    private static Path path(Map<String, Object> values, String key, Path base) {
        return values.containsKey(key) ? base.resolve(string(values.get(key), key)).normalize() : null;
    }

    private static String string(Object value, String name) {
        if (!(value instanceof String text) || text.isBlank()) {
            throw new IllegalArgumentException(name + " must be a nonempty string");
        }
        return text;
    }

    private static Map<String, Object> map(Object value, String name) {
        if (!(value instanceof Map<?, ?> map)) throw new IllegalArgumentException(name + " must be a mapping");
        Map<String, Object> result = new LinkedHashMap<>();
        map.forEach((key, v) -> result.put(string(key, name + " key"), v));
        return result;
    }
}
