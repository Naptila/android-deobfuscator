package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import org.jf.dexlib2.Format;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;

/** Separate short unprotected scalar definitions from locals still used by exception handlers. */
public final class HandlerValueRegisters {
    private HandlerValueRegisters() {}

    public static int run(MethodContext context) {
        if (context.code().getTryBlocks().isEmpty()) return 0;
        CodeGraph g = context.graph();
        RegisterLiveness live = new RegisterLiveness(g);
        BitSet handlerLive = live.handlerLive(context, g);
        for (int start = 0; start < g.size(); start++) {
            Instruction def = g.at(start);
            Opcode op = def.getOpcode();
            if (!(def instanceof OneRegisterInstruction one) || !op.setsRegister() || op.setsWideRegister()
                    || !g.protection(start).isEmpty() || definition(def, one.getRegisterA()) == null) {
                continue;
            }
            int old = one.getRegisterA();
            if (!handlerLive.get(old) || RegisterLiveness.reads(def).get(old)) continue;
            List<Integer> uses = new ArrayList<>();
            int end = -1;
            for (int i = start + 1; i < Math.min(g.size(), start + 64); i++) {
                if (g.leaders().contains(i) || !g.protection(i).isEmpty() || RegisterLiveness.writes(g.at(i)).get(old)) {
                    break;
                }
                if (RegisterLiveness.reads(g.at(i)).get(old)) {
                    // Staging moves are the only consumers we rename; no range-call contiguity assumptions.
                    Opcode useOp = g.at(i).getOpcode();
                    if (!(g.at(i) instanceof TwoRegisterInstruction move)
                            || !(CodeGraph.isIntMove(useOp) || CodeGraph.isObjectMove(useOp))
                            || move.getRegisterB() != old) {
                        break;
                    }
                    uses.add(i);
                }
                if (!live.liveAfter(i, old)) {
                    if (!uses.isEmpty()) end = i;
                    break;
                }
                if (!g.successors(i).equals(List.of(i + 1))) break;
            }
            if (end < 0) continue;
            int scratch = -1;
            for (int r = 0; r < Math.min(256, g.registers()); r++) {
                if (r == old || handlerLive.get(r)) continue;
                boolean available = true;
                for (int i = start; i <= end; i++) {
                    if (live.liveBefore(i, r) || live.liveAfter(i, r) || RegisterLiveness.writes(g.at(i)).get(r)) {
                        available = false;
                        break;
                    }
                }
                if (available) {
                    scratch = r;
                    break;
                }
            }
            if (scratch < 0) continue;
            context.code().replaceInstruction(start, definition(def, scratch));
            for (int at : uses) {
                var move = (TwoRegisterInstruction) g.at(at);
                Opcode code = CodeGraph.isObjectMove(g.at(at).getOpcode()) ? Opcode.MOVE_OBJECT_16 : Opcode.MOVE_16;
                context.code().replaceInstruction(at, new BuilderInstruction32x(code, move.getRegisterA(), scratch));
            }
            return 1;
        }
        return 0;
    }

    private static BuilderInstruction definition(Instruction insn, int dest) {
        Opcode op = insn.getOpcode();
        if (op.name.startsWith("sget") && op != Opcode.SGET_WIDE && op.format == Format.Format21c) {
            return new BuilderInstruction21c(op, dest, ((ReferenceInstruction) insn).getReference());
        }
        if (op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_OBJECT) {
            return new BuilderInstruction11x(op, dest);
        }
        if (op.name.startsWith("aget") && op != Opcode.AGET_WIDE) {
            var r = (ThreeRegisterInstruction) insn;
            return new BuilderInstruction23x(op, dest, r.getRegisterB(), r.getRegisterC());
        }
        if (CodeGraph.isNarrowConst(op) && insn instanceof NarrowLiteralInstruction n) {
            return Edits.constant(dest, n.getNarrowLiteral());
        }
        return null;
    }
}
