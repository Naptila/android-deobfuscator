package me.naptila.deobfuscator.dex;

import java.util.BitSet;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.formats.ArrayPayload;
import org.jf.dexlib2.iface.reference.TypeReference;

/**
 * Eliminate dead, non-escaping primitive array allocations and their in-bounds element writes
 * (fill-array-data / aput-*), followed by unreachable payload and dead-constant cleanup.
 */
public final class DeadArrayAllocations {
    private static final int MAX_LEN = 65_536;

    private DeadArrayAllocations() {}

    public static int remove(MethodContext context) {
        int total = 0;
        while (true) {
            CodeGraph graph = context.graph();
            boolean hasNewArray = false;
            for (int i = 0; i < graph.size(); i++) {
                if (graph.at(i).getOpcode() == Opcode.NEW_ARRAY) {
                    hasNewArray = true;
                    break;
                }
            }
            if (!hasNewArray) return total;

            ConstantAnalysis constants = ConstantAnalysis.withExceptionLocals(graph);
            RegisterLiveness live = new RegisterLiveness(graph);
            BitSet remove = new BitSet();
            for (int i = 0; i < graph.size(); i++) {
                if (graph.at(i).getOpcode() != Opcode.NEW_ARRAY || remove.get(i)) continue;
                BitSet candidate = deadArrayRegion(graph, constants, live, i);
                if (candidate != null) remove.or(candidate);
            }
            if (remove.isEmpty()) return total;
            ExceptionEdits.remove(context, remove);
            int removed = remove.cardinality();
            removed += UnreachableInstructions.remove(context);
            removed += DeadAssignments.remove(context);
            total += removed;
        }
    }

    private static BitSet deadArrayRegion(CodeGraph graph, ConstantAnalysis constants, RegisterLiveness live, int alloc) {
        Instruction insn = graph.at(alloc);
        var two = (TwoRegisterInstruction) insn;
        String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
        if (!isPrimitiveArray(type)) return null;
        Constants state = constants.before(alloc);
        if (state == null || !(state.get(two.getRegisterB()) instanceof Integer len) || len < 0 || len > MAX_LEN) {
            return null;
        }
        int reg = two.getRegisterA();
        if (liveInHandlers(graph, live, alloc, reg)) return null;

        BitSet region = new BitSet();
        region.set(alloc);
        if (!live.liveAfter(alloc, reg)) return region;

        for (int j = alloc + 1; j < graph.size(); j++) {
            if (graph.leaders().contains(j)) {
                return live.liveBefore(j, reg) ? null : region;
            }
            Instruction cur = graph.at(j);
            Opcode op = cur.getOpcode();
            if (op == Opcode.FILL_ARRAY_DATA && ((OneRegisterInstruction) cur).getRegisterA() == reg) {
                int payloadIdx = graph.index(graph.address(j) + ((OffsetInstruction) cur).getCodeOffset());
                if (!(graph.at(payloadIdx) instanceof ArrayPayload payload)
                        || payload.getArrayElements().size() > len) {
                    return null;
                }
                if (liveInHandlers(graph, live, j, reg)) return null;
                region.set(j);
                if (!live.liveAfter(j, reg)) return region;
                continue;
            }
            if (isPrimitiveAput(op) && ((ThreeRegisterInstruction) cur).getRegisterB() == reg) {
                var t = (ThreeRegisterInstruction) cur;
                if (t.getRegisterA() == reg || t.getRegisterC() == reg) return null;
                Constants cState = constants.before(j);
                if (cState == null || !(cState.get(t.getRegisterC()) instanceof Integer idx)
                        || idx < 0 || idx >= len) {
                    return null;
                }
                if (liveInHandlers(graph, live, j, reg)) return null;
                region.set(j);
                if (!live.liveAfter(j, reg)) return region;
                continue;
            }
            if (RegisterLiveness.reads(cur).get(reg)) return null;
            if (liveInHandlers(graph, live, j, reg)) return null;
            if (RegisterLiveness.writes(cur).get(reg)) {
                return region;
            }
            if (!op.canContinue() || CodeGraph.isGoto(op) || CodeGraph.isIf(op) || CodeGraph.isSwitch(op)) {
                for (int succ : graph.successors(j)) {
                    if (live.liveBefore(succ, reg)) return null;
                }
                return region;
            }
        }
        return region;
    }

    private static boolean liveInHandlers(CodeGraph graph, RegisterLiveness live, int index, int reg) {
        for (int handler : graph.handlers(index)) {
            if (live.liveBefore(handler, reg)) return true;
        }
        return false;
    }

    private static boolean isPrimitiveArray(String type) {
        return switch (type) {
            case "[B", "[C", "[S", "[I", "[J", "[Z", "[F", "[D" -> true;
            default -> false;
        };
    }

    private static boolean isPrimitiveAput(Opcode op) {
        return switch (op) {
            case APUT, APUT_WIDE, APUT_BOOLEAN, APUT_BYTE, APUT_CHAR, APUT_SHORT -> true;
            default -> false;
        };
    }
}
