package me.naptila.deobfuscator.transformers.cleanup;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.BlockLayout;
import me.naptila.deobfuscator.dex.BranchThreading;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConditionalCopies;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantBranches;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DeadArrayAllocations;
import me.naptila.deobfuscator.dex.DeadAssignments;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.ExceptionEdits;
import me.naptila.deobfuscator.dex.HandlerEntries;
import me.naptila.deobfuscator.dex.HandlerLiteralRegisters;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.RedundantMoves;
import me.naptila.deobfuscator.dex.SharedConditionalRegions;
import me.naptila.deobfuscator.dex.SpecializedTails;
import me.naptila.deobfuscator.dex.SwitchDefaultEdges;
import me.naptila.deobfuscator.dex.SwitchDefaults;
import me.naptila.deobfuscator.dex.SwitchDispatchers;
import me.naptila.deobfuscator.dex.UnreachableInstructions;
import me.naptila.deobfuscator.transform.TransformerProvider;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;

/** Generic constant-branch/switch folding, jump threading, dead-code cleanup, and post-unflatten CFG restoration. */
public final class ControlFlowSimplifyTransformer implements DexPass {
    @Override
    public String id() {
        return "dex.cfg-simplify";
    }

    @Override
    public PassResult run(MethodContext context) {
        int folded = foldConstants(context);
        boolean flattened = SwitchDispatchers.hasFlatteningEvidence(context.originalGraph());
        int threaded = BranchThreading.threadJumps(context);
        int unreachable = UnreachableInstructions.remove(context);
        int dead = folded > 0 || unreachable > 0 || flattened
                ? DeadArrayAllocations.remove(context) + DeadAssignments.remove(context)
                : 0;
        int total = folded + threaded + unreachable + dead;
        if (flattened) {
            total += cleanupFlattened(context, total);
        }
        return PassResult.changed(total);
    }

    private static int cleanupFlattened(MethodContext context, int priorEdits) {
        int total = RedundantMoves.run(context);
        for (int iter = 0; iter < 16; iter++) {
            int step = BranchThreading.run(context);
            step += SwitchDefaults.run(context);
            step += SwitchDefaultEdges.run(context);
            step += HandlerEntries.run(context);
            step += SharedConditionalRegions.run(context, true);
            step += HandlerLiteralRegisters.run(context);
            step += UnreachableInstructions.remove(context);
            step += DeadAssignments.remove(context);
            if (step == 0) break;
            step += RedundantMoves.run(context);
            total += step;
        }
        if (priorEdits + total == 0) {
            for (int iter = 0; iter < 16; iter++) {
                int c = ConditionalCopies.run(context);
                if (c == 0) break;
                total += c;
                total += RedundantMoves.run(context);
                total += BranchThreading.run(context);
            }
        }
        if (priorEdits + total == 0) total += ConditionalCopies.runLiterals(context);
        if (priorEdits + total == 0) total += SpecializedTails.run(context);
        if (priorEdits + total == 0) total += BlockLayout.run(context);
        return total;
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
