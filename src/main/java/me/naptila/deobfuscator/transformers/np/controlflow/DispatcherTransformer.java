package me.naptila.deobfuscator.transformers.np.controlflow;

import java.util.HashSet;
import java.util.Set;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.DispatcherRecovery;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.SwitchDispatchers;
import me.naptila.deobfuscator.transformers.np.NpTransformer;

/** Specialize proven NP dispatcher edges, preserving traversed operations by cloning their prefix. */
public final class DispatcherTransformer extends NpTransformer {
    @Override
    public String id() {
        return "np.dispatcher";
    }

    @Override
    public PassResult run(MethodContext context) {
        CodeGraph graph = context.graph();
        // Earlier features can remove every helper reference before the dispatcher
        // is restored. Keep the original method's NP evidence for later rounds.
        if (!applies(context, graph) && !applies(context, context.originalGraph())) return PassResult.unchanged();
        Set<Integer> dispatchers = new HashSet<>();
        for (int i = 0; i + 1 < graph.size(); i++) {
            if (CodeGraph.isSwitch(graph.at(i).getOpcode()) && SwitchDispatchers.isLoopingDefault(graph, i)) {
                dispatchers.add(i);
            }
        }
        if (dispatchers.isEmpty()) return PassResult.unchanged();
        return new DispatcherRecovery(new NpDispatcherStrategy(model), false, false).run(context, dispatchers);
    }

    public static final class Provider extends NpTransformer.Provider {
        @Override public String id() { return "np.dispatcher"; }
        @Override public String description() {
            return "Restore switch dispatcher paths while preserving exception order and application operations.";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new DispatcherTransformer();
        }
    }
}
