package me.naptila.deobfuscator.transformers.np.controlflow;

import java.util.Set;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.ComparisonDispatchers;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.DispatcherRecovery;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.transformers.np.NpTransformer;

public final class FlowerTransformer extends NpTransformer {
    @Override
    public String id() {
        return "np.flower";
    }

    @Override
    public PassResult run(MethodContext context) {
        var graph = context.graph();
        Set<Integer> switches = FlowerPatterns.find(graph, model);
        var match = ComparisonDispatchers.find(graph, insn -> NpDispatcherStrategy.isNpHashCall(model, insn));
        return switches.isEmpty() && match.comparisons().isEmpty()
                ? PassResult.unchanged()
                : new DispatcherRecovery(new NpDispatcherStrategy(model), true, true)
                        .run(context, switches, match.comparisons(), match.defaultExits());
    }

    public static final class Provider extends NpTransformer.Provider {
        @Override public String id() { return "np.flower"; }
        @Override public String description() {
            return "Recover XOR/hash dispatchers, including switches and comparison chains.";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new FlowerTransformer();
        }
    }
}
