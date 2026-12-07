package me.naptila.deobfuscator.transformers.cleanup;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.BranchThreading;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantBranches;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DeadArrayAllocations;
import me.naptila.deobfuscator.dex.DeadAssignments;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.ExceptionEdits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.UnreachableInstructions;
import me.naptila.deobfuscator.transform.TransformerProvider;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;

/** Generic constant-branch/switch folding, jump threading, and dead-code cleanup. */
public final class ControlFlowSimplifyTransformer implements DexPass {
    @Override
    public String id() {
        return "dex.cfg-simplify";
    }

    @Override
    public PassResult run(MethodContext context) {
        int folded = foldConstants(context);
        int threaded = BranchThreading.threadJumps(context);
        int unreachable = UnreachableInstructions.remove(context);
        int dead = folded > 0 || unreachable > 0
                ? DeadArrayAllocations.remove(context) + DeadAssignments.remove(context)
                : 0;
        return PassResult.changed(folded + threaded + unreachable + dead);
    }

    private static int foldConstants(MethodContext context) {
        CodeGraph graph = context.graph();
        boolean hasBranchOrSwitch = false;
        for (int i = 0; i < graph.size(); i++) {
            Opcode op = graph.at(i).getOpcode();
            if (CodeGraph.isIf(op) || CodeGraph.isSwitch(op)) {
                hasBranchOrSwitch = true;
                break;
            }
        }
        if (!hasBranchOrSwitch) return 0;
        ConstantAnalysis facts = new ConstantAnalysis(graph, ConstantEvaluator::step, true, false);
        List<Edits.Edit> edits = new ArrayList<>();
        BitSet foldedFalse = new BitSet();
        for (int i = 0; i < graph.size(); i++) {
            Constants state = facts.before(i);
            if (state == null) continue;
            Instruction insn = graph.at(i);
            Boolean decision = ConstantBranches.decision(insn, state);
            if (decision != null) {
                if (decision) {
                    edits.add(new Edits.Edit(i, false, List.of(Edits.jump(context.code(), graph.successors(i).get(0)))));
                } else {
                    edits.add(new Edits.Edit(i, false, List.of(new BuilderInstruction10x(Opcode.NOP))));
                    foldedFalse.set(i);
                }
            } else if (CodeGraph.isSwitch(insn.getOpcode())) {
                Object key = state.get(((OneRegisterInstruction) insn).getRegisterA());
                if (key instanceof Integer n) {
                    int target = graph.switchTarget(i, n);
                    if (target != i) {
                        edits.add(new Edits.Edit(i, false, List.of(Edits.jump(context.code(), target))));
                    }
                }
            }
        }
        if (edits.isEmpty()) return 0;
        Edits.apply(context.code(), edits);
        if (!foldedFalse.isEmpty()) {
            ExceptionEdits.remove(context, foldedFalse);
        }
        return edits.size();
    }

    public static final class Provider implements TransformerProvider {
        @Override public String id() { return "dex.cfg-simplify"; }
        @Override public String description() {
            return "Fold proven constant branches/switches, thread redundant jumps, and prune dead code";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new ControlFlowSimplifyTransformer();
        }
    }
}
