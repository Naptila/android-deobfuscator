package me.naptila.deobfuscator.dex;

import java.util.BitSet;
import java.util.HashSet;
import java.util.Set;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;

/** Recognizes generic control-flow flattening switch dispatchers (looping defaults and String.hashCode selectors). */
public final class SwitchDispatchers {
    private static final int BACKWARD_LIMIT = 32;

    private SwitchDispatchers() {}

    public static Set<Integer> find(CodeGraph graph) {
        Set<Integer> result = new HashSet<>();
        for (int i = 0; i < graph.size(); i++) {
            if (!CodeGraph.isSwitch(graph.at(i).getOpcode())) continue;
            if (isLoopingDefault(graph, i) || isStringHashFed(graph, i)) {
                result.add(i);
            }
        }
        return result;
    }

    /** Fast check for any generic switch or comparison-chain flattening evidence in the graph. */
    public static boolean hasFlatteningEvidence(CodeGraph graph) {
        for (int i = 0; i < graph.size(); i++) {
            if (CodeGraph.isSwitch(graph.at(i).getOpcode())
                    && (isLoopingDefault(graph, i) || isStringHashFed(graph, i))) {
                return true;
            }
        }
        return !ComparisonDispatchers.find(graph).comparisons().isEmpty();
    }

    public static boolean isLoopingDefault(CodeGraph graph, int dispatcher) {
        return isAliasLoopingDefault(graph, dispatcher) || isComputedLoopingDefault(graph, dispatcher);
    }

    /**
     * Original alias-preserving default backedge: default flows through moves/constants/gotos back to the switch
     * without clobbering the selector alias.
     */
    public static boolean isAliasLoopingDefault(CodeGraph graph, int dispatcher) {
        if (dispatcher + 1 >= graph.size()) return false;
        int selector = ((OneRegisterInstruction) graph.at(dispatcher)).getRegisterA();
        BitSet aliases = new BitSet();
        aliases.set(selector);
        Set<Integer> visited = new HashSet<>();
        int cursor = dispatcher + 1;
        for (int budget = 0; budget < ComparisonDispatchers.PATH_LIMIT; budget++) {
            if (cursor == dispatcher) return aliases.get(selector);
            if (cursor >= graph.size() || graph.isPayload(cursor) || !visited.add(cursor)) return false;
            Opcode op = graph.at(cursor).getOpcode();
            if (CodeGraph.isGoto(op)) {
                cursor = graph.successors(cursor).get(0);
                continue;
            }
            boolean copy = CodeGraph.isMove(op);
            boolean stringConst = op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO;
            if ((op.canThrow() && !stringConst) || op != Opcode.NOP && !op.name.startsWith("const") && !copy) {
                return false;
            }
            boolean low = false;
            boolean high = false;
            if (copy) {
                var move = (TwoRegisterInstruction) graph.at(cursor);
                low = aliases.get(move.getRegisterB());
                high = op.setsWideRegister() && aliases.get(move.getRegisterB() + 1);
            }
            aliases.andNot(RegisterLiveness.writes(graph.at(cursor)));
            if (copy) {
                int target = ((TwoRegisterInstruction) graph.at(cursor)).getRegisterA();
                aliases.set(target, low);
                if (op.setsWideRegister()) aliases.set(target + 1, high);
            }
            cursor++;
        }
        return false;
    }

    /**
     * Computed-header looping default (BlackObfuscator / OLLVM): default jumps back to a pure header block
     * computing the switch selector via String.hashCode() and/or pure integer arithmetic before the switch.
     */
    private static boolean isComputedLoopingDefault(CodeGraph graph, int dispatcher) {
        if (dispatcher + 1 >= graph.size() || !CodeGraph.isGoto(graph.at(dispatcher + 1).getOpcode())) {
            return false;
        }
        int start = graph.successors(dispatcher + 1).get(0);
        if (start < 0 || start >= dispatcher || dispatcher - start > BACKWARD_LIMIT) {
            return false;
        }
        int selector = ((OneRegisterInstruction) graph.at(dispatcher)).getRegisterA();
        boolean writesSelector = false;
        boolean hasCompute = false;
        for (int pc = start; pc < dispatcher; pc++) {
            Instruction insn = graph.at(pc);
            Opcode op = insn.getOpcode();
            if (ConstantEvaluator.isStringHash(insn)) {
                if (pc + 1 >= dispatcher || graph.at(pc + 1).getOpcode() != Opcode.MOVE_RESULT
                        || graph.leaders().contains(pc + 1)) {
                    return false;
                }
                int dest = ((OneRegisterInstruction) graph.at(pc + 1)).getRegisterA();
                if (dest == selector) writesSelector = true;
                hasCompute = true;
                pc++;
                continue;
            }
            if (ComparisonDispatchers.isPureIntOp(op)) {
                if (((OneRegisterInstruction) insn).getRegisterA() == selector) writesSelector = true;
                hasCompute = true;
                continue;
            }
            if (op == Opcode.NOP || CodeGraph.isMove(op) || (op.name.startsWith("const") && op != Opcode.CONST_CLASS)) {
                if (RegisterLiveness.writes(insn).get(selector)) writesSelector = true;
                continue;
            }
            return false;
        }
        return writesSelector && hasCompute;
    }

    /**
     * Switch whose selector is derived within the same basic block from String.hashCode() transformed by
     * integer arithmetic (e.g. XOR mask). Plain Java/Kotlin string switches use raw String.hashCode()
     * without arithmetic transformation or a looping default and are intentionally excluded.
     */
    public static boolean isStringHashFed(CodeGraph graph, int dispatcher) {
        int selector = ((OneRegisterInstruction) graph.at(dispatcher)).getRegisterA();
        BitSet tracked = new BitSet(graph.registers());
        tracked.set(selector);
        boolean transformed = false;
        int floor = Math.max(1, dispatcher - BACKWARD_LIMIT);
        for (int n = dispatcher - 1; n >= floor && !graph.leaders().contains(n + 1); n--) {
            Instruction insn = graph.at(n);
            Opcode op = insn.getOpcode();
            if (op == Opcode.MOVE_RESULT) {
                int dst = ((OneRegisterInstruction) insn).getRegisterA();
                return transformed && tracked.get(dst) && ConstantEvaluator.isStringHash(graph.at(n - 1));
            }
            if (op == Opcode.NOP) continue;
            if (CodeGraph.isMove(op) || ComparisonDispatchers.isPureIntOp(op)
                    || (op.name.startsWith("const") && op != Opcode.CONST_CLASS)) {
                BitSet writes = RegisterLiveness.writes(insn);
                if (writes.intersects(tracked)) {
                    if (ComparisonDispatchers.isPureIntOp(op)) transformed = true;
                    tracked.andNot(writes);
                    tracked.or(RegisterLiveness.reads(insn));
                    if (tracked.isEmpty()) return false;
                }
                continue;
            }
            return false;
        }
        return false;
    }
}
