package me.naptila.deobfuscator.transform;

import java.util.List;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.DexPass;

/** ServiceLoader extension point. Create a fresh transformer instance for each run. */
public interface TransformerProvider {
    String id();
    String description();
    DexPass create(TransformerOptions options);

    /** Automatic cleanup scheduled once after the selected features; explicit legacy rules take precedence. */
    default List<TransformerSpec> cleanup(TransformerOptions options) {
        return List.of();
    }

    default boolean internal() {
        return false;
    }
}
