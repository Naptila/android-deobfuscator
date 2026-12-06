package me.naptila.deobfuscator.dex;

import java.util.Arrays;
import java.util.stream.IntStream;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.reference.TypeReference;

/** Non-executing DEX constant step function; unknown instructions invalidate their outputs. */
public final class ConstantEvaluator {
    private ConstantEvaluator() {}

    public static int[] arguments(Instruction instruction) {
        if (instruction instanceof FiveRegisterInstruction f) {
            int[] all = {f.getRegisterC(), f.getRegisterD(), f.getRegisterE(), f.getRegisterF(), f.getRegisterG()};
            return Arrays.copyOf(all, f.getRegisterCount());
        }
        if (instruction instanceof RegisterRangeInstruction r) {
            return IntStream.range(r.getStartRegister(), r.getStartRegister() + r.getRegisterCount()).toArray();
        }
        return new int[0];
    }

    public static boolean isStringHash(Instruction instruction) {
        Opcode op = instruction.getOpcode();
        return (op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_VIRTUAL_RANGE)
                && instruction instanceof ReferenceInstruction ref && ref.getReference() instanceof MethodReference method
                && Signatures.of(method).equals("Ljava/lang/String;->hashCode()I") && arguments(instruction).length == 1;
    }

    /** Returns true only for fully understood, side-effect-free instructions with known outputs. */
    public static boolean step(Instruction instruction, Constants state) {
        Opcode op = instruction.getOpcode();
        Object pending = state.result();
        state.result(null);
        if (op == Opcode.NOP) return true;
        if (isStringHash(instruction)) {
            Object receiver = state.get(arguments(instruction)[0]);
            if (receiver instanceof String s) {
                state.result(s.hashCode());
                return true;
            }
            return false;
        }
        Object value = null;
        boolean understood = true;
        switch (op) {
            case CONST_4, CONST_16, CONST, CONST_HIGH16 ->
                    value = ((NarrowLiteralInstruction) instruction).getNarrowLiteral();
            case CONST_STRING, CONST_STRING_JUMBO ->
                    value = ((StringReference) ((ReferenceInstruction) instruction).getReference()).getString();
            case MOVE, MOVE_FROM16, MOVE_16, MOVE_OBJECT, MOVE_OBJECT_FROM16, MOVE_OBJECT_16 ->
                    value = state.get(((TwoRegisterInstruction) instruction).getRegisterB());
            case MOVE_RESULT, MOVE_RESULT_OBJECT -> value = pending;
            case CHECK_CAST -> {
                // Preserve a literal through the String casts introduced by proxy expansion.
                // The instruction and its exception edges remain in the method.
                Object operand = state.get(((OneRegisterInstruction) instruction).getRegisterA());
                if (operand instanceof String && ((TypeReference) ((ReferenceInstruction) instruction).getReference())
                        .getType().equals("Ljava/lang/String;")) {
                    value = operand;
                }
            }
            case NEG_INT, NOT_INT -> {
                Object operand = state.get(((TwoRegisterInstruction) instruction).getRegisterB());
                if (operand instanceof Integer n) value = op == Opcode.NEG_INT ? -n : ~n;
            }
            case ADD_INT, ADD_INT_2ADDR, ADD_INT_LIT16, ADD_INT_LIT8,
                 SUB_INT, SUB_INT_2ADDR,
                 RSUB_INT, RSUB_INT_LIT8,
                 MUL_INT, MUL_INT_2ADDR, MUL_INT_LIT16, MUL_INT_LIT8,
                 DIV_INT, DIV_INT_2ADDR, DIV_INT_LIT16, DIV_INT_LIT8,
                 REM_INT, REM_INT_2ADDR, REM_INT_LIT16, REM_INT_LIT8,
                 AND_INT, AND_INT_2ADDR, AND_INT_LIT16, AND_INT_LIT8,
                 OR_INT, OR_INT_2ADDR, OR_INT_LIT16, OR_INT_LIT8,
                 XOR_INT, XOR_INT_2ADDR, XOR_INT_LIT16, XOR_INT_LIT8,
                 SHL_INT, SHL_INT_2ADDR, SHL_INT_LIT8,
                 SHR_INT, SHR_INT_2ADDR, SHR_INT_LIT8,
                 USHR_INT, USHR_INT_2ADDR, USHR_INT_LIT8 -> value = evalBinaryInt(op, instruction, state);
            default -> understood = false;
        }
        if (op.setsRegister() && instruction instanceof OneRegisterInstruction one) {
            state.put(one.getRegisterA(), value);
            if (op.setsWideRegister()) state.put(one.getRegisterA() + 1, null);
        }
        return understood && value != null;
    }

    private static Integer evalBinaryInt(Opcode op, Instruction instruction, Constants state) {
        int leftRegister;
        Object right;
        if (instruction instanceof ThreeRegisterInstruction three) {
            leftRegister = three.getRegisterB();
            right = state.get(three.getRegisterC());
        } else if (instruction instanceof NarrowLiteralInstruction literal && instruction instanceof TwoRegisterInstruction two) {
            leftRegister = two.getRegisterB();
            right = literal.getNarrowLiteral();
        } else if (instruction instanceof TwoRegisterInstruction two) {
            leftRegister = two.getRegisterA();
            right = state.get(two.getRegisterB());
        } else {
            return null;
        }
        if (!(state.get(leftRegister) instanceof Integer a) || !(right instanceof Integer b)) return null;
        return switch (op) {
            case ADD_INT, ADD_INT_2ADDR, ADD_INT_LIT16, ADD_INT_LIT8 -> a + b;
            case SUB_INT, SUB_INT_2ADDR -> a - b;
            case RSUB_INT, RSUB_INT_LIT8 -> b - a;
            case MUL_INT, MUL_INT_2ADDR, MUL_INT_LIT16, MUL_INT_LIT8 -> a * b;
            case DIV_INT, DIV_INT_2ADDR, DIV_INT_LIT16, DIV_INT_LIT8 -> b != 0 ? a / b : null;
            case REM_INT, REM_INT_2ADDR, REM_INT_LIT16, REM_INT_LIT8 -> b != 0 ? a % b : null;
            case AND_INT, AND_INT_2ADDR, AND_INT_LIT16, AND_INT_LIT8 -> a & b;
            case OR_INT, OR_INT_2ADDR, OR_INT_LIT16, OR_INT_LIT8 -> a | b;
            case XOR_INT, XOR_INT_2ADDR, XOR_INT_LIT16, XOR_INT_LIT8 -> a ^ b;
            case SHL_INT, SHL_INT_2ADDR, SHL_INT_LIT8 -> a << b;
            case SHR_INT, SHR_INT_2ADDR, SHR_INT_LIT8 -> a >> b;
            case USHR_INT, USHR_INT_2ADDR, USHR_INT_LIT8 -> a >>> b;
            default -> null;
        };
    }
}
