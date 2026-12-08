package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;

/** Specializes proven incoming edges to flattened switch and comparison-chain dispatchers. */
public final class DispatcherRecovery {
    public interface Strategy {
        ConstantAnalysis analyze(CodeGraph graph);

        void step(Instruction instruction, Constants state);

        default boolean allowExtraPrefix(Instruction instruction) {
            return false;
        }
    }

    public static final Strategy GENERIC = new Strategy() {
        @Override
        public ConstantAnalysis analyze(CodeGraph graph) {
            return new ConstantAnalysis(graph, ConstantEvaluator::step, true, true);
        }

        @Override
        public void step(Instruction instruction, Constants state) {
            ConstantEvaluator.step(instruction, state);
        }
    };

    private final Strategy strategy;
    private final boolean allowDefault;
    private final boolean integerPrefix;

    public DispatcherRecovery(Strategy strategy, boolean allowDefault, boolean integerPrefix) {
        this.strategy = strategy;
        this.allowDefault = allowDefault;
        this.integerPrefix = integerPrefix;
    }

    public me.naptila.deobfuscator.core.PassResult run(MethodContext context, Set<Integer> dispatchers) {
        return run(context, dispatchers, Set.of(), Set.of());
    }

    public me.naptila.deobfuscator.core.PassResult run(MethodContext context, Set<Integer> dispatchers,
                                                       Set<Integer> comparisons, Set<Integer> defaultExits) {
        CodeGraph graph = context.graph();
        ConstantAnalysis facts = strategy.analyze(graph);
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

            strategy.step(insn, state);
            List<BuilderInstruction> route = specialize(context, graph, source, target, dispatchers, comparisons, defaultExits, state, notes);
            if (route == null) {
                if (dispatchers.contains(target)) unresolved++;
            } else {
                edits.add(new Edits.Edit(jump ? source : target, !jump, route));
            }
        }

        Edits.apply(context.code(), edits);
        if (unresolved != 0) notes.add("unresolved dispatcher edges: " + unresolved);
        return new me.naptila.deobfuscator.core.PassResult(edits.size(), List.copyOf(notes));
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
                if (!(state.get(((OneRegisterInstruction) insn).getRegisterA()) instanceof Integer key)) return null;
                int destination = graph.switchTarget(pc, key);
                boolean allowedTarget = allowDefault || destination != pc + 1
                        || !SwitchDispatchers.isLoopingDefault(graph, pc);
                if (destination != pc && allowedTarget && !visited.contains(destination)) {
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

            // Fold pure String.hashCode() on a proven non-null String literal directly into a constant.
            // Because the constant never throws, this safely crosses try-catch boundaries.
            if (ConstantEvaluator.isStringHash(insn)) {
                int[] args = ConstantEvaluator.arguments(insn);
                if (args.length != 1 || !(state.get(args[0]) instanceof String literal)) return null;
                int hash = literal.hashCode();
                strategy.step(insn, state);
                if (pc + 1 < graph.size()
                        && graph.at(pc + 1).getOpcode() == Opcode.MOVE_RESULT
                        && !graph.leaders().contains(pc + 1)) {
                    Instruction moveRes = graph.at(pc + 1);
                    int dest = ((OneRegisterInstruction) moveRes).getRegisterA();
                    if (dest > 255) return null;
                    strategy.step(moveRes, state);
                    prefix.add(Edits.constant(dest, hash));
                    visited.add(pc + 1);
                    pc += 2;
                    continue;
                }
                pc++;
                continue;
            }

            boolean allowed = op.name.startsWith("const") && op != Opcode.CONST_CLASS
                    || CodeGraph.isMove(op)
                    || op == Opcode.MOVE_RESULT
                    || strategy.allowExtraPrefix(insn);
            if (op == Opcode.MOVE_RESULT
                    && (prefix.isEmpty() || !prefix.get(prefix.size() - 1).getOpcode().name.startsWith("invoke-"))) {
                return null;
            }
            if (integerPrefix && ComparisonDispatchers.isXor(op)) allowed = true;

            // Shared arithmetic tails lose operand correlations at the global join.
            // Evaluate each incoming edge separately, including overflowing int math.
            // Unknown operands and division by zero must keep the original route.
            Integer integerValue = constantIntegerArithmetic(insn, state);
            if (integerValue != null) allowed = true;
            if (!allowed) return null;

            boolean replacedWithConstant = integerValue != null && reg(insn) <= 255;
            if (!replacedWithConstant && op.canThrow() && !graph.protection(pc).equals(graph.protection(source))) {
                notes.add("dispatcher route retained: throwing instruction would change exception handlers");
                return null;
            }

            strategy.step(insn, state);
            if (replacedWithConstant) {
                prefix.add(Edits.constant(reg(insn), integerValue));
            } else if (integerPrefix && ComparisonDispatchers.isXor(op)
                    && reg(insn) <= 255
                    && state.get(reg(insn)) instanceof Integer value) {
                prefix.add(Edits.constant(reg(insn), value));
            } else {
                prefix.add(Edits.copy(insn));
            }
            pc++;
        }
        return null;
    }

    private static int reg(Instruction instruction) {
        return ((OneRegisterInstruction) instruction).getRegisterA();
    }

    private static Integer constantIntegerArithmetic(Instruction instruction, Constants state) {
        if (!instruction.getOpcode().name.contains("-int")) return null;
        Constants trial = state.copy();
        return ConstantEvaluator.step(instruction, trial) && trial.get(reg(instruction)) instanceof Integer value
                ? value : null;
    }
}
