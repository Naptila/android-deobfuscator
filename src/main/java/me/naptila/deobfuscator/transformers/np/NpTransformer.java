package me.naptila.deobfuscator.transformers.np;

import java.util.List;
import java.util.Objects;
import java.util.Set;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.transform.TransformerProvider;
import me.naptila.deobfuscator.transformers.np.analysis.NpAnalysis;
import me.naptila.deobfuscator.transformers.np.analysis.NpModel;

public abstract class NpTransformer implements DexPass {
    /** Feature providers own their cleanup; the registry deduplicates shared cleanup across features. */
    public abstract static class Provider implements TransformerProvider {
        @Override
        public List<TransformerSpec> cleanup(TransformerOptions options) {
            return List.of(
                    new TransformerSpec("dex.constant-switch"),
                    new TransformerSpec("dex.unreachable"),
                    new TransformerSpec("np.cleanup"));
        }
    }

    protected NpModel model;
    private final boolean closedWorld;
    private final Set<String> assumed;

    protected NpTransformer() {
        this(false, Set.of());
    }

    protected NpTransformer(boolean closedWorld, Set<String> assumed) {
        this.closedWorld = closedWorld;
        this.assumed = Set.copyOf(assumed);
    }

    /** Supply facts for bounded helper analysis on scratch methods; does not register cleanup evidence. */
    public final void prepareModel(NpModel model) {
        this.model = Objects.requireNonNull(model);
    }

    @Override
    public final void prepare(DexContext context) {
        this.model = NpAnalysis.withAssumedTables(context, NpAnalysis.model(context, closedWorld), assumed);
    }

    protected boolean applies(MethodContext context, CodeGraph graph) {
        if (model == null) throw new IllegalStateException("NP transformers require DexEngine preparation");
        return !model.helpers().owners().contains(context.original().getDefiningClass()) && model.relevant(graph);
    }
}
