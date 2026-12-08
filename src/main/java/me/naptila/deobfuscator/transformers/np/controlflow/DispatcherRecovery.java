package me.naptila.deobfuscator.transformers.np.controlflow;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantBranches;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.analysis.NpHelpers;
import me.naptila.deobfuscator.transformers.np.analysis.NpModel;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

final class DispatcherRecovery {
    private final NpModel model;
    private final boolean allowDefault;
    private final boolean integerPrefix;

    DispatcherRecovery(NpModel model, boolean allowDefault, boolean integerPrefix) {
        this.model = model;
        this.allowDefault = allowDefault;
        this.integerPrefix = integerPrefix;
    }

    PassResult run(MethodContext context, Set<Integer> dispatchers) {
        return run(context, dispatchers, Set.of());
    }

    PassResult run(MethodContext context, Set<Integer> dispatchers, Set<Integer> comparisons) {
        return run(context, dispatchers, comparisons, Set.of());
    }

    PassResult run(MethodContext context, Set<Integer> dispatchers, Set<Integer> comparisons, Set<Integer> defaultExits) {
        CodeGraph graph = context.graph();
        ConstantAnalysis facts = model.analyze(graph);
        List<Edits.Edit> edits = new ArrayList<>();
        int unresolved = 0;
        Set<String> notes = new LinkedHashSet<>();

        for (int source = 0; source < graph.size(); source++) {
            if (graph.isPayload(source)) continue;
            Instruction insn = graph.at(source);
            boolean jump = CodeGraph.isGoto(insn.getOpcode());
            int target = jump ? graph.successors(source).get(0) : (insn.getOpcode().canContinue() ? source + 1 : -1);
            if (target < 0 || target >= graph.size() || !jump && !graph.leaders().contains(target)) continue;
            Constants state = facts.before(source);
            if (state == null) continue;

            model.step(insn, state);
            List<BuilderInstruction> route = specialize(context, graph, source, target, dispatchers, comparisons, defaultExits, state, notes);
            if (route == null) {
                if (dispatchers.contains(target)) unresolved++;
            } else {
                edits.add(new Edits.Edit(jump ? source : target, !jump, route));
            }
        }

        Edits.apply(context.code(), edits);
        if (unresolved != 0) notes.add("unresolved NP dispatcher edges: " + unresolved);
        return new PassResult(edits.size(), List.copyOf(notes));
    }

    private List<BuilderInstruction> specialize(MethodContext context, CodeGraph graph, int source, int start,
                                                Set<Integer> dispatchers, Set<Integer> comparisons,
                                                Set<Integer> defaultExits, Constants state, Set<String> notes) {
        List<BuilderInstruction> prefix = new ArrayList<>();
        Set<Integer> visited = new HashSet<>();
        int pc = start;
        boolean passedComparison = false;

        for (int budget = 0; budget < ComparisonDispatchers.PATH_LIMIT && pc < graph.size() && visited.add(pc); budget++) {
            if (passedComparison && allowDefault && defaultExits.contains(pc)) {
                prefix.add(Edits.jump(context.code(), pc));
                return prefix;
            }
            Instruction insn = graph.at(pc);
            Opcode op = insn.getOpcode();
            if (comparisons.contains(pc)) {
                passedComparison = true;
                Boolean take = ConstantBranches.decision(insn, state);
                if (take == null) return null;
                if (take) {
                    int destination = graph.successors(pc).get(0);
                    if (visited.contains(destination)) return null;
                    prefix.add(Edits.jump(context.code(), destination));
                    return prefix;
                }
                pc++;
                continue;
            }
            if (dispatchers.contains(pc)) {
                if (!(state.get(NpHelpers.reg(insn)) instanceof Integer key)) return null;
                int destination = graph.switchTarget(pc, key);
                if (destination != pc && (allowDefault || destination != pc + 1) && !visited.contains(destination)) {
                    prefix.add(Edits.jump(context.code(), destination));
                    return prefix;
                }
                return null;
            }
            if (CodeGraph.isGoto(op)) {
                pc = graph.successors(pc).get(0);
                continue;
            }
            if (op == Opcode.NOP) {
                pc++;
                continue;
            }

            boolean allowed = op.name.startsWith("const") && op != Opcode.CONST_CLASS
                    || CodeGraph.isMove(op)
                    || op == Opcode.MOVE_RESULT;
            if (op == Opcode.MOVE_RESULT
                    && (prefix.isEmpty() || !prefix.get(prefix.size() - 1).getOpcode().name.startsWith("invoke-"))) {
                return null;
            }
            if (op == Opcode.SGET && insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f) {
                allowed = model.fields().containsKey(Signatures.of(f));
            }
            if (CodeGraph.isStaticInvoke(op) && insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
                String sig = Signatures.of(m);
                allowed = model.helpers().hashes().contains(sig) || model.helpers().guards().containsKey(sig);
            }
            if (integerPrefix && ComparisonDispatchers.isXor(op)) allowed = true;

            // Shared arithmetic tails lose operand correlations at the global join.
            // Evaluate each incoming edge separately, including overflowing int math.
            // Unknown operands and division by zero must keep the original route.
            Integer integerValue = constantIntegerArithmetic(insn, state);
            if (integerValue != null) allowed = true;
            if (!allowed) return null;

            if (op.canThrow() && !graph.protection(pc).equals(graph.protection(source))) {
                notes.add("NP route retained: throwing instruction would change exception handlers");
                return null;
            }

            model.step(insn, state);
            if (integerValue != null) {
                prefix.add(Edits.constant(NpHelpers.reg(insn), integerValue));
            } else if (integerPrefix && ComparisonDispatchers.isXor(op) && state.get(NpHelpers.reg(insn)) instanceof Integer value) {
                prefix.add(Edits.constant(NpHelpers.reg(insn), value));
            } else {
                prefix.add(Edits.copy(insn));
            }
            pc++;
        }
        return null;
    }

    private static Integer constantIntegerArithmetic(Instruction instruction, Constants state) {
        if (!instruction.getOpcode().name.contains("-int")) return null;
        Constants trial = state.copy();
        return ConstantEvaluator.step(instruction, trial) && trial.get(NpHelpers.reg(instruction)) instanceof Integer value
                ? value : null;
    }
}
