package me.naptila.deobfuscator.dex;

import java.util.*;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;

/** Reusable liveness cleanup; protected throwing instructions and all unknown calls stay. */
public final class DeadAssignments {
    private DeadAssignments() {}
    private static final Set<Opcode> PURE = EnumSet.noneOf(Opcode.class);
    static { for (Opcode opcode : Opcode.values()) if (pureOpcode(opcode)) PURE.add(opcode); }
    public static int remove(MethodContext context) {
        return remove(context, false);
    }
    /** Post-layout cleanup must keep potentially throwing definitions even when their values are dead. */
    public static int removeNonThrowing(MethodContext context) {
        return remove(context, true);
    }
    private static int remove(MethodContext context, boolean nonThrowing) {
        int count = 0;
        while (true) {
            CodeGraph graph = context.graph(); RegisterLiveness live = new RegisterLiveness(graph);
            ConstantAnalysis constants = null;
            BitSet remove = new BitSet();
            for (int i = 0; i < graph.size(); i++) {
                Instruction instruction = graph.at(i);
                Opcode op = instruction.getOpcode();
                if (ConstantEvaluator.isStringHash(instruction)) {
                    if (constants == null) constants = new ConstantAnalysis(graph);
                    Constants state = constants.before(i);
                    int[] args = ConstantEvaluator.arguments(instruction);
                    if (state != null && args.length == 1 && state.get(args[0]) instanceof String) {
                        boolean hasResult = i + 1 < graph.size() && graph.at(i + 1).getOpcode() == Opcode.MOVE_RESULT;
                        boolean unused = !hasResult
                                || !graph.leaders().contains(i + 1) && live.deadAfter(i + 1, graph.at(i + 1));
                        if (unused) {
                            remove.set(i);
                            if (hasResult) remove.set(i + 1);
                        }
                    }
                    continue;
                }
                boolean safeDivRem = false;
                if (!nonThrowing && isIntDivRem(op)) {
                    if (constants == null) constants = new ConstantAnalysis(graph);
                    safeDivRem = isProvenNonThrowingDivRem(instruction, constants.before(i));
                }
                if (!safeDivRem && op.canThrow() && (nonThrowing || !graph.protection(i).isEmpty())) continue;
                if ((isPure(instruction) || safeDivRem) && live.deadAfter(i, instruction)) remove.set(i);
            }
            if (remove.isEmpty()) return count;
            ExceptionEdits.remove(context, remove); count += remove.cardinality();
        }
    }
    public static boolean isPure(Instruction i) {
        return PURE.contains(i.getOpcode());
    }
    public static boolean isProvenNonThrowingDivRem(Instruction instruction, Constants state) {
        if (state == null) return false;
        Object divisor = switch (instruction.getOpcode()) {
            case DIV_INT, REM_INT -> state.get(((ThreeRegisterInstruction) instruction).getRegisterC());
            case DIV_INT_2ADDR, REM_INT_2ADDR -> state.get(((TwoRegisterInstruction) instruction).getRegisterB());
            case DIV_INT_LIT16, REM_INT_LIT16, DIV_INT_LIT8, REM_INT_LIT8 ->
                    ((NarrowLiteralInstruction) instruction).getNarrowLiteral();
            default -> null;
        };
        return divisor instanceof Integer d && d != 0;
    }
    private static boolean isIntDivRem(Opcode opcode) {
        return switch (opcode) {
            case DIV_INT, DIV_INT_2ADDR, DIV_INT_LIT16, DIV_INT_LIT8,
                 REM_INT, REM_INT_2ADDR, REM_INT_LIT16, REM_INT_LIT8 -> true;
            default -> false;
        };
    }
    private static boolean pureOpcode(Opcode opcode) {
        return switch (opcode) {
            case CONST_4, CONST_16, CONST, CONST_HIGH16, CONST_WIDE_16, CONST_WIDE_32, CONST_WIDE, CONST_WIDE_HIGH16,
                 CONST_STRING, CONST_STRING_JUMBO,
                 MOVE, MOVE_FROM16, MOVE_16, MOVE_OBJECT, MOVE_OBJECT_FROM16, MOVE_OBJECT_16,
                 MOVE_WIDE, MOVE_WIDE_FROM16, MOVE_WIDE_16,
                 MOVE_RESULT, MOVE_RESULT_OBJECT, MOVE_RESULT_WIDE -> true;
            default -> {
                String name = opcode.name;
                // Explicit pure numeric families, including conversions; division/remainder stay.
                yield !opcode.canThrow() && opcode.setsRegister()
                        && (name.matches("(?:add|sub|rsub|mul|and|or|xor|shl|shr|ushr|neg|not)-(?:int|long|float|double)(?:/.*)?")
                        || name.matches("(?:int|long|float|double)-to-(?:int|long|float|double|byte|char|short)")
                        || name.matches("cmp(?:l|g)?-(?:long|float|double)"));
            }
        };
    }
}
