package me.naptila.deobfuscator.transformers.np.analysis;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.BiFunction;
import me.naptila.deobfuscator.dex.CodeGraph;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction;

/** Symbolic integer expressions shared by instruction simplification and helper-shape proofs. */
public final class IntegerExpressions {
    private static final Set<Opcode> OPERATIONS = EnumSet.noneOf(Opcode.class);
    private static final List<String> BITWISE_OPS = List.of("and", "or", "xor");
    private static final Set<String> BITWISE_SET = Set.copyOf(BITWISE_OPS);

    static {
        for (Opcode op : Opcode.values()) {
            if (op.name.matches("(?:add|sub|rsub|and|or|xor|neg|not)-(?:int|long)(?:/.*)?")) {
                OPERATIONS.add(op);
            }
        }
    }

    public sealed interface Expr permits Var, Literal, Binary {
        int bits();
    }

    public record Var(int register, int bits) implements Expr {}

    public record Literal(long value, int bits) implements Expr {
        public Literal {
            value = truncate(value, bits);
        }
    }

    public record Binary(String op, Expr left, Expr right, int bits) implements Expr {}

    private record Slot(int register, int bits) {}

    private final Map<Slot, Expr> values = new HashMap<>();
    private final BitSet touched = new BitSet();
    private final BiFunction<Integer, Integer, Literal> initial;
    private int operations;
    private boolean seeded;

    public IntegerExpressions(BiFunction<Integer, Integer, Literal> initial) {
        this.initial = initial;
    }

    public int operations() { return operations; }
    public boolean seeded() { return seeded; }

    void symbolicInt(int register, int identity) {
        values.keySet().removeIf(k -> k.register() <= register && register < k.register() + k.bits() / 32);
        touched.set(register);
        values.put(new Slot(register, 32), new Var(identity, 32));
    }

    Expr readInt(int register) {
        return get(register, 32);
    }

    private Expr get(int register, int bits) {
        Slot key = new Slot(register, bits);
        Expr existing = values.get(key);
        if (existing != null) return existing;
        if (touched.get(register) || bits == 64 && touched.get(register + 1)) return null;
        Expr value = initial.apply(register, bits);
        if (value != null) seeded = true;
        else value = new Var(register, bits);
        values.put(key, value);
        return value;
    }

    public Expr step(Instruction instruction) {
        if (!(instruction instanceof OneRegisterInstruction one)) return null;
        Opcode op = instruction.getOpcode();
        int a = one.getRegisterA();
        int bits = op.setsWideRegister() ? 64 : 32;
        Expr value;
        if (CodeGraph.isNarrowConst(op)) {
            value = new Literal(((NarrowLiteralInstruction) instruction).getNarrowLiteral(), 32);
        } else if (CodeGraph.isWideConst(op)) {
            value = new Literal(((WideLiteralInstruction) instruction).getWideLiteral(), 64);
        } else if (CodeGraph.isIntMove(op) || CodeGraph.isWideMove(op)) {
            value = get(((TwoRegisterInstruction) instruction).getRegisterB(), bits);
        } else {
            if (!OPERATIONS.contains(op)) return null;
            String name = op.name;
            String operation = name.substring(0, name.indexOf('-'));
            Expr left;
            Expr right;
            if (operation.equals("neg") || operation.equals("not")) {
                Expr operand = get(((TwoRegisterInstruction) instruction).getRegisterB(), bits);
                if (operation.equals("neg")) {
                    left = new Literal(0L, bits);
                    right = operand;
                    operation = "sub";
                } else {
                    left = operand;
                    right = new Literal(-1L, bits);
                    operation = "xor";
                }
            } else if (instruction instanceof ThreeRegisterInstruction r) {
                left = get(r.getRegisterB(), bits);
                right = get(r.getRegisterC(), bits);
            } else if (instruction instanceof NarrowLiteralInstruction literal) {
                left = get(((TwoRegisterInstruction) instruction).getRegisterB(), bits);
                right = new Literal(literal.getNarrowLiteral(), bits);
            } else if (name.endsWith("/2addr")) {
                left = get(a, bits);
                right = get(((TwoRegisterInstruction) instruction).getRegisterB(), bits);
            } else {
                return null;
            }
            if (operation.equals("rsub")) {
                Expr old = left;
                left = right;
                right = old;
                operation = "sub";
            }
            if (left == null || right == null) return null;
            value = new Binary(operation, left, right, bits);
            operations++;
        }
        if (value == null) return null;
        int words = bits / 32;
        values.keySet().removeIf(k -> k.register() < a + words && k.register() + k.bits() / 32 > a);
        touched.set(a, a + words);
        values.put(new Slot(a, bits), value);
        return value;
    }

    public static Expr simplify(Expr expression) {
        int bits = expression.bits();
        Map<Var, Long> terms = new LinkedHashMap<>();
        long[] constant = {0L};
        if (linear(expression, 1L, terms, constant)) {
            terms.replaceAll((k, v) -> truncate(v, bits));
            terms.values().removeIf(v -> v == 0L);
            List<Var> positive = new ArrayList<>();
            List<Var> negative = new ArrayList<>();
            for (Map.Entry<Var, Long> entry : terms.entrySet()) {
                if (entry.getValue() == 1L) positive.add(entry.getKey());
                else if (entry.getValue() == -1L) negative.add(entry.getKey());
                else return null;
            }
            long value = truncate(constant[0], bits);
            if (terms.isEmpty()) return new Literal(value, bits);
            if (terms.size() == 1 && positive.size() == 1) {
                return value == 0L ? positive.get(0) : new Binary("add", positive.get(0), new Literal(value, bits), bits);
            }
            if (terms.size() == 1 && negative.size() == 1) {
                return new Binary("sub", new Literal(value, bits), negative.get(0), bits);
            }
            if (value != 0L) return null;
            if (positive.size() == 2 && negative.isEmpty()) return new Binary("add", positive.get(0), positive.get(1), bits);
            return positive.size() == 1 && negative.size() == 1 ? new Binary("sub", positive.get(0), negative.get(0), bits) : null;
        }

        Set<Var> inputs = new LinkedHashSet<>();
        if (!bitwise(expression, inputs) || inputs.size() > 2) return null;
        List<Var> vars = new ArrayList<>(inputs);
        if (vars.isEmpty()) return new Literal(evaluateBits(expression, vars, 0), bits);
        Var a = vars.get(0);
        long[] table = new long[1 << vars.size()];
        for (int assignment = 0; assignment < table.length; assignment++) {
            table[assignment] = evaluateBits(expression, vars, assignment);
        }
        if (vars.size() == 1) {
            long zero = table[0];
            long ones = table[1];
            if (zero == ones) return new Literal(zero, bits);
            if (ones == truncate(~zero, bits)) return zero == 0L ? a : new Binary("xor", a, new Literal(zero, bits), bits);
            if (zero == 0L) return new Binary("and", a, new Literal(ones, bits), bits);
            if (ones == -1L) return new Binary("or", a, new Literal(zero, bits), bits);
            return null;
        }
        for (String op : BITWISE_OPS) {
            Expr candidate = new Binary(op, a, vars.get(1), bits);
            boolean equal = true;
            for (int assignment = 0; assignment < 4; assignment++) {
                equal &= table[assignment] == evaluateBits(candidate, vars, assignment);
            }
            if (equal) return candidate;
        }
        return null;
    }

    private static boolean linear(Expr e, long sign, Map<Var, Long> terms, long[] constant) {
        if (e instanceof Var v) {
            terms.merge(v, sign, Long::sum);
            return true;
        }
        if (e instanceof Literal v) {
            constant[0] += sign * v.value();
            return true;
        }
        Binary b = (Binary) e;
        if (!b.op().equals("add") && !b.op().equals("sub")) return false;
        return linear(b.left(), sign, terms, constant)
                && linear(b.right(), b.op().equals("add") ? sign : -sign, terms, constant);
    }

    private static boolean bitwise(Expr e, Set<Var> vars) {
        if (e instanceof Var v) {
            vars.add(v);
            return true;
        }
        if (e instanceof Literal) return true;
        Binary b = (Binary) e;
        return BITWISE_SET.contains(b.op()) && bitwise(b.left(), vars) && bitwise(b.right(), vars);
    }

    private static long evaluateBits(Expr e, List<Var> vars, int assignment) {
        if (e instanceof Literal v) return v.value();
        if (e instanceof Var v) return (assignment & (1 << vars.indexOf(v))) == 0 ? 0L : -1L;
        Binary b = (Binary) e;
        long left = evaluateBits(b.left(), vars, assignment);
        long right = evaluateBits(b.right(), vars, assignment);
        return truncate(switch (b.op()) {
            case "and" -> left & right;
            case "or" -> left | right;
            case "xor" -> left ^ right;
            default -> throw new IllegalArgumentException();
        }, e.bits());
    }

    static long truncate(long value, int bits) {
        return bits == 32 ? (int) value : value;
    }
}
