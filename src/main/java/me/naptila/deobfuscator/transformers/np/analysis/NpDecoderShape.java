package me.naptila.deobfuscator.transformers.np.analysis;

import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.dex.Signatures;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.TypeReference;

/** Proves the short-array XOR decoder loop, including stride, bounds, and absence of unmodeled effects. */
final class NpDecoderShape {
    private enum Token { TABLE, START, LENGTH, KEY, INDEX, CHARS, SHORT, STRING, ONE }
    private record Char(Object value) {}
    private record Sum(Map<Object, Integer> terms) {}
    private record Xor(Set<Object> terms) {}

    private static final class State {
        final Map<Integer, Object> values = new HashMap<>();
        int allocations, loads, stores;
        boolean allocatedString, constructed;

        State() {}
        State(State other) { values.putAll(other.values); }
        Object get(int r) { return values.get(r); }

        boolean put(int r, Object value) {
            if (value == null) return false;
            values.put(r, value);
            return true;
        }
    }

    private NpDecoderShape() {}

    static boolean matches(Method method) {
        if (!Signatures.proto(method).equals("([SIII)Ljava/lang/String;")) return false;
        CodeGraph graph = new CodeGraph(method.getImplementation());
        if (graph.size() > 128 || !method.getImplementation().getTryBlocks().isEmpty()) return false;

        int first = graph.registers() - 4;
        State entry = new State();
        entry.values.put(first, Token.TABLE);
        entry.values.put(first + 1, Token.START);
        entry.values.put(first + 2, Token.LENGTH);
        entry.values.put(first + 3, Token.KEY);

        int header = walk(graph, 0, -1, entry, 0);
        if (header < 0 || entry.allocations != 1 || !(graph.at(header) instanceof TwoRegisterInstruction condition)) {
            return false;
        }
        Opcode op = graph.at(header).getOpcode();
        if ((op != Opcode.IF_GE && op != Opcode.IF_LT)
                || !Objects.equals(entry.get(condition.getRegisterA()), 0)
                || entry.get(condition.getRegisterB()) != Token.LENGTH) {
            return false;
        }

        int index = condition.getRegisterA();
        entry.values.put(index, Token.INDEX);
        State body = new State(entry);
        int target = graph.successors(header).get(0);
        int bodyStart = op == Opcode.IF_GE ? header + 1 : target;
        int exitStart = op == Opcode.IF_GE ? target : header + 1;
        if (walk(graph, bodyStart, header, body, 1) != header
                || body.loads != 1
                || body.stores != 1
                || !Objects.equals(body.get(index), add(Token.INDEX, 1, 1))) {
            return false;
        }

        RegisterLiveness live = new RegisterLiveness(graph);
        for (int r = 0; r < graph.registers(); r++) {
            if (r != index && live.liveBefore(header, r) && (entry.get(r) == null || !entry.get(r).equals(body.get(r)))) {
                return false;
            }
        }

        State exit = new State(entry);
        int end = walk(graph, exitStart, -1, exit, 2);
        return end >= 0
                && graph.at(end).getOpcode() == Opcode.RETURN_OBJECT
                && exit.constructed
                && exit.get(NpHelpers.reg(graph.at(end))) == Token.STRING;
    }

    private static int walk(CodeGraph graph, int pc, int stop, State state, int phase) {
        Set<Integer> seen = new HashSet<>();
        for (int budget = 0; budget < 128; budget++) {
            if (pc == stop) return pc;
            if (pc < 0 || pc >= graph.size() || !seen.add(pc) || graph.isPayload(pc)) return -1;
            Instruction insn = graph.at(pc);
            Opcode op = insn.getOpcode();
            if (CodeGraph.isIf(op) || CodeGraph.isReturn(op)) return pc;
            if (CodeGraph.isGoto(op)) {
                pc = graph.successors(pc).get(0);
            } else {
                if (!step(insn, state, phase)) return -1;
                pc++;
            }
        }
        return -1;
    }

    private static boolean step(Instruction insn, State state, int phase) {
        Opcode op = insn.getOpcode();
        if (op == Opcode.NOP) return true;
        int[] r = NpHelpers.registers(insn);
        if (CodeGraph.isNarrowConst(op)) {
            state.values.put(r[0], ((NarrowLiteralInstruction) insn).getNarrowLiteral());
            return true;
        }
        if (CodeGraph.isIntMove(op) || CodeGraph.isObjectMove(op)) {
            return state.put(r[0], state.get(r[1]));
        }
        if (op == Opcode.NEW_ARRAY && phase == 0 && state.allocations++ == 0
                && reference(insn).equals("[C") && state.get(r[1]) == Token.LENGTH) {
            return state.put(r[0], Token.CHARS);
        }
        if (op == Opcode.AGET_SHORT && phase == 1 && state.loads++ == 0
                && state.get(r[1]) == Token.TABLE && Objects.equals(state.get(r[2]), add(Token.START, Token.INDEX, 1))) {
            return state.put(r[0], Token.SHORT);
        }
        if (op == Opcode.INT_TO_CHAR && phase == 1 && state.get(r[1]) != null) {
            return state.put(r[0], new Char(state.get(r[1])));
        }
        if (op == Opcode.APUT_CHAR && phase == 1 && state.stores++ == 0) {
            return state.get(r[1]) == Token.CHARS
                    && state.get(r[2]) == Token.INDEX
                    && new Char(xor(Token.SHORT, Token.KEY)).equals(state.get(r[0]));
        }
        if (op == Opcode.NEW_INSTANCE && phase == 2 && !state.allocatedString && reference(insn).equals("Ljava/lang/String;")) {
            state.allocatedString = true;
            return state.put(r[0], Token.STRING);
        }
        if ((op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_DIRECT_RANGE)
                && phase == 2 && !state.constructed
                && reference(insn).equals("Ljava/lang/String;-><init>([C)V")
                && r.length == 2 && state.get(r[0]) == Token.STRING && state.get(r[1]) == Token.CHARS) {
            state.constructed = true;
            return true;
        }

        String name = op.name;
        if (!name.startsWith("add-int") && !name.startsWith("sub-int") && !name.startsWith("rsub-int") && !name.startsWith("xor-int")) {
            return false;
        }
        Object a, b;
        if (insn instanceof NarrowLiteralInstruction n) {
            a = state.get(r[1]);
            b = n.getNarrowLiteral();
        } else if (r.length == 2) {
            a = state.get(r[0]);
            b = state.get(r[1]);
        } else {
            a = state.get(r[1]);
            b = state.get(r[2]);
        }
        if (a == null || b == null) return false;
        Object result = name.startsWith("xor") ? xor(a, b)
                : name.startsWith("rsub") ? add(b, a, -1)
                : add(a, b, name.startsWith("sub") ? -1 : 1);
        return state.put(r[0], result);
    }

    private static String reference(Instruction insn) {
        Reference ref = ((ReferenceInstruction) insn).getReference();
        return ref instanceof TypeReference t ? t.getType() : ref instanceof MethodReference m ? Signatures.of(m) : "";
    }

    private static Object add(Object a, Object b, int sign) {
        Map<Object, Integer> terms = new HashMap<>();
        terms(a, 1, terms);
        terms(b, sign, terms);
        terms.values().removeIf(n -> n == 0);
        if (terms.isEmpty()) return 0;
        if (terms.size() == 1) {
            if (terms.containsKey(Token.ONE)) return terms.get(Token.ONE);
            Map.Entry<Object, Integer> term = terms.entrySet().iterator().next();
            if (term.getValue() == 1) return term.getKey();
        }
        return new Sum(Map.copyOf(terms));
    }

    private static void terms(Object x, int sign, Map<Object, Integer> out) {
        if (x instanceof Sum sum) {
            sum.terms().forEach((key, count) -> out.merge(key, sign * count, Integer::sum));
        } else if (x instanceof Integer n) {
            out.merge(Token.ONE, sign * n, Integer::sum);
        } else {
            out.merge(x, sign, Integer::sum);
        }
    }

    private static Object xor(Object a, Object b) {
        return new Xor(new HashSet<>(List.of(a, b)));
    }
}
