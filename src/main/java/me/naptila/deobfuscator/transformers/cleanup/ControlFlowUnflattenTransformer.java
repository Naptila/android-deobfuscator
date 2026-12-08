package me.naptila.deobfuscator.transformers.cleanup;

import java.util.List;
import java.util.Set;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ComparisonDispatchers;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.DispatcherRecovery;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.SwitchDispatchers;
import me.naptila.deobfuscator.transform.TransformerProvider;

/**
 * Generic OLLVM / BlackObfuscator control-flow unflattening pass.
 * Rewires proven constant, String.hashCode(), and arithmetic state transitions across switch and comparison dispatchers.
 */
public final class ControlFlowUnflattenTransformer implements DexPass {
    @Override
    public String id() {
        return "dex.unflatten";
    }

    @Override
    public PassResult run(MethodContext context) {
        CodeGraph graph = context.graph();
        Set<Integer> switches = SwitchDispatchers.find(graph);
        ComparisonDispatchers.Match match = ComparisonDispatchers.find(graph);
        if (switches.isEmpty() && match.comparisons().isEmpty()) {
            return PassResult.unchanged();
        }
        return new DispatcherRecovery(DispatcherRecovery.GENERIC, false, true)
                .run(context, switches, match.comparisons(), match.defaultExits());
    }

    public static final class Provider implements TransformerProvider {
        @Override
        public String id() {
            return "dex.unflatten";
        }

        @Override
        public String description() {
            return "Unflatten generic switch and comparison-tree control-flow state dispatchers (e.g. BlackObfuscator/OLLVM)";
        }

        @Override
        public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new ControlFlowUnflattenTransformer();
        }

        @Override
        public List<TransformerSpec> cleanup(TransformerOptions options) {
            return List.of(
                    new TransformerSpec("dex.constant-switch"),
                    new TransformerSpec("dex.unreachable"),
                    new TransformerSpec("dex.cfg-simplify"));
        }
    }
}
