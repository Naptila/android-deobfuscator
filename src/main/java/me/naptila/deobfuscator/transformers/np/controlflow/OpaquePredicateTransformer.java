package me.naptila.deobfuscator.transformers.np.controlflow;

import java.util.ArrayList;
import java.util.List;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantBranches;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.NpTransformer;
import me.naptila.deobfuscator.transformers.np.analysis.NpHelpers;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Expose known helper results without removing calls; fold proven integer branches. */
public final class OpaquePredicateTransformer extends NpTransformer {
    @Override
    public String id() {
        return "np.opaque-predicates";
    }

    @Override
    public PassResult run(MethodContext context) {
        CodeGraph graph = context.graph();
        if (!applies(context, graph)) return PassResult.unchanged();
        ConstantAnalysis facts = model.analyze(graph);
        List<Edits.Edit> edits = new ArrayList<>();
        for (int i = 0; i < graph.size(); i++) {
            Constants state = facts.before(i);
            if (state == null) continue;
            Instruction insn = graph.at(i);
            Boolean decision = ConstantBranches.decision(insn, state);
            if (decision != null) {
                edits.add(new Edits.Edit(i, false, List.of(decision
                        ? Edits.jump(context.code(), graph.successors(i).get(0))
                        : new BuilderInstruction10x(Opcode.NOP))));
            } else if (i + 1 < graph.size() && CodeGraph.isStaticInvoke(insn.getOpcode())
                    && insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m
                    && (model.helpers().hashes().contains(Signatures.of(m)) || model.helpers().guards().containsKey(Signatures.of(m)))
                    && graph.at(i + 1).getOpcode() == Opcode.MOVE_RESULT && !graph.leaders().contains(i + 1)) {
                model.step(insn, state);
                if (state.result() instanceof Integer n) {
                    edits.add(new Edits.Edit(i + 1, false, List.of(Edits.constant(NpHelpers.reg(graph.at(i + 1)), n))));
                }
            }
        }
        Edits.apply(context.code(), edits);
        return PassResult.changed(edits.size());
    }

    public static final class Provider extends NpTransformer.Provider {
        @Override public String id() { return "np.opaque-predicates"; }
        @Override public String description() { return "Evaluate verified helpers and simplify proven conditions."; }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new OpaquePredicateTransformer();
        }
    }
}
