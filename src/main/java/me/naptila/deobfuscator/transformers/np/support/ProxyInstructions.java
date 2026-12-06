package me.naptila.deobfuscator.transformers.np.support;

import java.util.Arrays;
import java.util.function.IntUnaryOperator;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Edits;
import org.jf.dexlib2.Format;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.VariableRegisterInstruction;
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;

/**
 * Register-aware instruction copies shared by method hiding and reflection recovery.
 * Supports only formats used by verified branch-free proxy bodies, without silent register truncation.
 */
public final class ProxyInstructions {
    private ProxyInstructions() {}

    public static boolean wide(String type) {
        return type.equals("J") || type.equals("D");
    }

    public static BuilderInstruction move(int dest, int source, String type) {
        Opcode op = wide(type) ? Opcode.MOVE_WIDE_16
                : type.startsWith("L") || type.startsWith("[") ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16;
        return new BuilderInstruction32x(op, dest, source);
    }

    public static BuilderInstruction copy(Instruction insn, int base) {
        return copy(insn, r -> r + base);
    }

    public static BuilderInstruction copy(Instruction insn, IntUnaryOperator registers) {
        Opcode op = insn.getOpcode();
        int a = insn instanceof OneRegisterInstruction one ? registers.applyAsInt(one.getRegisterA()) : 0;
        if (a > 255) return null;
        if (insn instanceof VariableRegisterInstruction) {
            int[] args = Arrays.stream(ConstantEvaluator.arguments(insn)).map(registers).toArray();
            Reference ref = ((ReferenceInstruction) insn).getReference();
            Opcode ordinary = switch (op) {
                case INVOKE_STATIC, INVOKE_STATIC_RANGE -> Opcode.INVOKE_STATIC;
                case INVOKE_VIRTUAL, INVOKE_VIRTUAL_RANGE -> Opcode.INVOKE_VIRTUAL;
                case INVOKE_INTERFACE, INVOKE_INTERFACE_RANGE -> Opcode.INVOKE_INTERFACE;
                case INVOKE_DIRECT, INVOKE_DIRECT_RANGE -> Opcode.INVOKE_DIRECT;
                default -> null;
            };
            if (ordinary == null) return null;
            if (args.length <= 5 && Arrays.stream(args).allMatch(r -> r < 16)) {
                int[] padded = Arrays.copyOf(args, 5);
                return new BuilderInstruction35c(ordinary, args.length,
                        padded[0], padded[1], padded[2], padded[3], padded[4], ref);
            }
            for (int n = 1; n < args.length; n++) {
                if (args[n] != args[0] + n) return null;
            }
            Opcode range = switch (ordinary) {
                case INVOKE_STATIC -> Opcode.INVOKE_STATIC_RANGE;
                case INVOKE_VIRTUAL -> Opcode.INVOKE_VIRTUAL_RANGE;
                case INVOKE_INTERFACE -> Opcode.INVOKE_INTERFACE_RANGE;
                case INVOKE_DIRECT -> Opcode.INVOKE_DIRECT_RANGE;
                default -> throw new IllegalStateException();
            };
            return new BuilderInstruction3rc(range, args.length == 0 ? 0 : args[0], args.length, ref);
        }
        if (CodeGraph.isWideConst(op)) {
            return new BuilderInstruction51l(Opcode.CONST_WIDE, a, ((WideLiteralInstruction) insn).getWideLiteral());
        }
        if (CodeGraph.isNarrowConst(op)) {
            return Edits.constant(a, ((NarrowLiteralInstruction) insn).getNarrowLiteral());
        }
        if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
            return Edits.constant(a, ((StringReference) ((ReferenceInstruction) insn).getReference()).getString());
        }
        if (insn instanceof TwoRegisterInstruction two) {
            int b = registers.applyAsInt(two.getRegisterB());
            if (CodeGraph.isMove(op)) {
                return move(a, b, CodeGraph.isWideMove(op) ? "J" : CodeGraph.isObjectMove(op) ? "Ljava/lang/Object;" : "I");
            }
            if (insn instanceof ReferenceInstruction ref && op.format == Format.Format22c && a < 16 && b < 16) {
                return new BuilderInstruction22c(op, a, b, ref.getReference());
            }
            return null;
        }
        if (insn instanceof ReferenceInstruction ref && op.format == Format.Format21c) {
            return new BuilderInstruction21c(op, a, ref.getReference());
        }
        if (insn instanceof OneRegisterInstruction && op.format == Format.Format11x) {
            return new BuilderInstruction11x(op, a);
        }
        if (op == Opcode.NOP || op == Opcode.RETURN_VOID) {
            return new BuilderInstruction10x(op);
        }
        return null;
    }
}
