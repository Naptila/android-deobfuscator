package me.naptila.deobfuscator.app;

import java.util.List;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import org.jf.dexlib2.iface.DexFile;

/** In-memory DEX transformation entry point. */
public final class Deobfuscator {
    private final TransformerRegistry registry;

    public Deobfuscator(TransformerRegistry registry) {
        this.registry = registry;
    }

    public DexEngine.Result transform(DexFile input, List<TransformerSpec> transformers, int maxRounds) {
        return new DexEngine(registry.create(transformers), maxRounds).transform(input);
    }
}
