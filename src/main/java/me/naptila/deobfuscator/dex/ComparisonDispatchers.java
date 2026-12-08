package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Predicate;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;

/** Recognizes bounded XOR, self-looping, and hash-fed comparison dispatchers. */
public final class ComparisonDispatchers {
    public static final int PATH_LIMIT = 128;

    public record Match(Set<Integer> comparisons, Set<Integer> defaultExits) {}

    private ComparisonDispatchers() {}

    public static Match find(CodeGraph graph) {
        return find(graph, null);
    }

    public static Match find(CodeGraph graph, Predicate<Instruction> extraHashCall) {
        Set<Integer> result = new HashSet<>();
        Set<Integer> defaultExits = new HashSet<>();
        findXorChains(graph, result);
        findLoopingChains(graph, result);
        Predicate<Instruction> isHash = extraHashCall == null
                ? ConstantEvaluator::isStringHash
                : insn -> ConstantEvaluator.isStringHash(insn) || extraHashCall.test(insn);
        findHashChains(graph, isHash, result, defaultExits);
        return new Match(result, defaultExits);
    }

    private static void findXorChains(CodeGraph graph, Set<Integer> result) {
        for (int start = 0; start < graph.size(); start++) {
            if (!isXor(graph.at(start).getOpcode())) continue;
            int selector = ((OneRegisterInstruction) graph.at(start)).getRegisterA();
            BitSet aliases = new BitSet(graph.registers());
            aliases.set(selector);
            List<Integer> comparisons = new ArrayList<>();
            Set<Integer> path = new HashSet<>();
            path.add(start);
            int pc = start + 1;
            int budget = 0;
            boolean copiedState = false;

            while (pc < graph.size() && budget++ < PATH_LIMIT && path.add(pc)) {
                Instruction instruction = graph.at(pc);
                Opcode op = instruction.getOpcode();
                if (op == Opcode.NOP) {
                    pc++;
                } else if (isConstant(op)) {
                    if (RegisterLiveness.writes(instruction).get(selector) && !copiedState) break;
                    aliases.andNot(RegisterLiveness.writes(instruction));
                    pc++;
                } else if (CodeGraph.isMove(op) || op == Opcode.SGET) {
                    // Register shuffling and stable field reads can sit between
                    // comparisons. Recovery separately proves their values and
                    // preserves throwing instructions and exception coverage.
                    // Integer copies may also carry the selector into later
                    // comparisons or copy it back; overwrites end that alias.
                    boolean selectorCopy = CodeGraph.isIntMove(op)
                            && aliases.get(((TwoRegisterInstruction) instruction).getRegisterB());
                    if (stateCopy(instruction, graph.at(start), selector, aliases)) {
                        if (comparisons.size() < 2) break;
                        copiedState = true;
                    }
                    if (RegisterLiveness.writes(instruction).get(selector) && !copiedState && !selectorCopy) break;
                    aliases.andNot(RegisterLiveness.writes(instruction));
                    if (selectorCopy) aliases.set(((TwoRegisterInstruction) instruction).getRegisterA());
                    pc++;
                } else if (isAliasComparison(instruction, aliases)) {
                    if (copiedState) break;
                    comparisons.add(pc);
                    pc++;
                } else if (CodeGraph.isGoto(op)) {
                    int back = graph.successors(pc).get(0);
                    if (xorEntry(graph, back, start, selector)) {
                        if (comparisons.size() >= 2 && comparisonsExitChain(graph, comparisons, path, back, start)) {
                            result.addAll(comparisons);
                        }
                        break;
                    }
                    pc = back;
                } else {
                    break;
                }
            }
            // Some layouts place the default XOR after the comparisons. Following
            // their default edges returns to it by fallthrough rather than a goto.
            if (pc == start && comparisons.size() >= 2
                    && comparisons.stream().noneMatch(branch -> path.contains(graph.successors(branch).get(0)))) {
                result.addAll(comparisons);
            }
        }
    }

    private static void findLoopingChains(CodeGraph graph, Set<Integer> result) {
        for (int start : graph.leaders()) {
            // Find the first if-eq/if-eqz along a pure header prefix from start to identify selector candidates.
            int probe = start;
            int probeBudget = 0;
            Set<Integer> seen = new HashSet<>();
            Instruction firstCmp = null;
            while (probe < graph.size() && probeBudget++ < 16 && seen.add(probe)) {
                Instruction insn = graph.at(probe);
                Opcode op = insn.getOpcode();
                if (op == Opcode.IF_EQ || op == Opcode.IF_EQZ) {
                    firstCmp = insn;
                    break;
                }
                if (op == Opcode.NOP || isConstant(op) || CodeGraph.isMove(op) || op == Opcode.SGET) {
                    probe++;
                } else {
                    break;
                }
            }
            if (firstCmp == null) continue;
            int[] candidates = firstCmp instanceof TwoRegisterInstruction two
                    ? new int[] {two.getRegisterA(), two.getRegisterB()}
                    : new int[] {((OneRegisterInstruction) firstCmp).getRegisterA()};
            for (int selector : candidates) {
                BitSet aliases = new BitSet(graph.registers());
                aliases.set(selector);
                List<Integer> comparisons = new ArrayList<>();
                Set<Integer> path = new HashSet<>();
                int pc = start;
                int budget = 0;
                while (pc < graph.size() && budget++ < PATH_LIMIT && path.add(pc)) {
                    Instruction insn = graph.at(pc);
                    Opcode op = insn.getOpcode();
                    if (op == Opcode.NOP) {
                        pc++;
                    } else if (isConstant(op) || CodeGraph.isMove(op) || op == Opcode.SGET) {
                        if (RegisterLiveness.writes(insn).get(selector)) break;
                        aliases.andNot(RegisterLiveness.writes(insn));
                        pc++;
                    } else if (isAliasComparison(insn, aliases)) {
                        comparisons.add(pc);
                        pc++;
                    } else if (CodeGraph.isGoto(op)) {
                        int back = graph.successors(pc).get(0);
                        if (back == start && comparisons.size() >= 2
                                && comparisons.stream().noneMatch(b -> path.contains(graph.successors(b).get(0)))) {
                            result.addAll(comparisons);
                        }
                        break;
                    } else {
                        break;
                    }
                }
            }
        }
    }

    private static void findHashChains(CodeGraph graph, Predicate<Instruction> isHashCall,
                                       Set<Integer> result, Set<Integer> defaultExits) {
        for (int start = 0; start + 2 < graph.size(); start++) {
            Instruction invoke = graph.at(start);
            if (!isHashCall.test(invoke)) continue;
            boolean plainStringHash = ConstantEvaluator.isStringHash(invoke);
            Instruction moveRes = graph.at(start + 1);
            if (moveRes.getOpcode() != Opcode.MOVE_RESULT || graph.leaders().contains(start + 1)) continue;
            int selector = ((OneRegisterInstruction) moveRes).getRegisterA();
            BitSet aliases = new BitSet(graph.registers());
            aliases.set(selector);
            List<Integer> comparisons = new ArrayList<>();
            Set<Integer> path = new HashSet<>();
            path.add(start);
            path.add(start + 1);
            int pc = start + 2;
            int budget = 0;
            boolean looped = false;
            boolean transformed = false;
            while (pc < graph.size() && budget++ < PATH_LIMIT && path.add(pc)) {
                Instruction insn = graph.at(pc);
                Opcode op = insn.getOpcode();
                if (op == Opcode.NOP) {
                    pc++;
                } else if (isConstant(op) || CodeGraph.isMove(op) || op == Opcode.SGET) {
                    boolean selectorCopy = CodeGraph.isIntMove(op)
                            && aliases.get(((TwoRegisterInstruction) insn).getRegisterB());
                    if (RegisterLiveness.writes(insn).get(selector) && !selectorCopy) break;
                    aliases.andNot(RegisterLiveness.writes(insn));
                    if (selectorCopy) aliases.set(((TwoRegisterInstruction) insn).getRegisterA());
                    pc++;
                } else if (comparisons.isEmpty() && isPureIntOp(op) && insn instanceof OneRegisterInstruction one) {
                    int dst = one.getRegisterA();
                    boolean touchesAlias = usesAny(insn, aliases);
                    aliases.clear(dst);
                    if (touchesAlias) {
                        selector = dst;
                        aliases.set(dst);
                        transformed = true;
                    }
                    pc++;
                } else if (isAliasComparison(insn, aliases)) {
                    comparisons.add(pc);
                    pc++;
                } else if (CodeGraph.isGoto(op)) {
                    int back = graph.successors(pc).get(0);
                    if (back == start) looped = true;
                    break;
                } else {
                    break;
                }
            }
            if (plainStringHash && !looped && !transformed) {
                continue;
            }
            if (comparisons.size() >= 2
                    && comparisons.stream().noneMatch(b -> path.contains(graph.successors(b).get(0)))) {
                result.addAll(comparisons);
                int last = comparisons.get(comparisons.size() - 1);
                if (!looped && last + 1 < graph.size()) {
                    defaultExits.add(last + 1);
                }
            }
        }
    }

    private static boolean usesAny(Instruction instruction, BitSet aliases) {
        BitSet reads = RegisterLiveness.reads(instruction);
        return reads.intersects(aliases);
    }

    static boolean isPureIntOp(Opcode op) {
        return !op.canThrow() && op.setsRegister() && op.name.contains("-int");
    }

    private static boolean isAliasComparison(Instruction instruction, BitSet aliases) {
        Opcode op = instruction.getOpcode();
        if (op == Opcode.IF_EQ && instruction instanceof TwoRegisterInstruction two) {
            return aliases.get(two.getRegisterA()) || aliases.get(two.getRegisterB());
        }
        return op == Opcode.IF_EQZ && aliases.get(((OneRegisterInstruction) instruction).getRegisterA());
    }

    private static boolean comparisonsExitChain(CodeGraph graph, List<Integer> comparisons,
                                                Set<Integer> path, int back, int start) {
        for (int branch : comparisons) {
            int target = graph.successors(branch).get(0);
            if (path.contains(target) || target >= back && target <= start) return false;
        }
        return true;
    }

    /** The decoded selector is copied back to the separate XOR state input on the default edge. */
    private static boolean stateCopy(Instruction instruction, Instruction xor, int selector, BitSet aliases) {
        if (!CodeGraph.isIntMove(instruction.getOpcode())) return false;
        TwoRegisterInstruction copy = (TwoRegisterInstruction) instruction;
        if (copy.getRegisterA() == selector || !aliases.get(copy.getRegisterB())) return false;
        if (xor instanceof ThreeRegisterInstruction three) {
            return copy.getRegisterA() == three.getRegisterB() || copy.getRegisterA() == three.getRegisterC();
        }
        return copy.getRegisterA() == ((TwoRegisterInstruction) xor).getRegisterB();
    }

    private static boolean xorEntry(CodeGraph graph, int target, int xor, int selector) {
        if (target > xor || xor - target > 4) return false;
        for (int i = target; i < xor; i++) {
            Instruction instruction = graph.at(i);
            if (instruction.getOpcode() != Opcode.NOP
                    && (!isConstant(instruction.getOpcode()) || ((OneRegisterInstruction) instruction).getRegisterA() == selector)) {
                return false;
            }
        }
        return true;
    }

    public static boolean isXor(Opcode op) {
        return op == Opcode.XOR_INT || op == Opcode.XOR_INT_2ADDR || op == Opcode.XOR_INT_LIT8 || op == Opcode.XOR_INT_LIT16;
    }

    private static boolean isConstant(Opcode op) {
        return CodeGraph.isNarrowConst(op) || CodeGraph.isWideConst(op);
    }
}
