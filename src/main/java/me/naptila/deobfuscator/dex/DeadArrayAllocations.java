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
        BitSet aliases = new BitSet(graph.registers());
        aliases.set(reg);
        if (anyLiveInHandlers(graph, live, alloc, aliases)) return null;

        BitSet region = new BitSet();
        region.set(alloc);
        if (!anyLiveAfter(live, alloc, aliases)) return region;

        for (int j = alloc + 1; j < graph.size(); j++) {
            if (graph.leaders().contains(j)) {
                return anyLiveBefore(live, j, aliases) ? null : region;
            }
            Instruction cur = graph.at(j);
            Opcode op = cur.getOpcode();
            if (CodeGraph.isObjectMove(op)) {
                var move = (TwoRegisterInstruction) cur;
                int dst = move.getRegisterA();
                int src = move.getRegisterB();
                if (aliases.get(src)) {
                    aliases.set(dst);
                    if (anyLiveInHandlers(graph, live, j, aliases)) return null;
                    region.set(j);
                    if (!anyLiveAfter(live, j, aliases)) return region;
                    continue;
                }
                if (aliases.get(dst)) {
                    if (anyLiveInHandlers(graph, live, j, aliases)) return null;
                    aliases.clear(dst);
                    if (aliases.isEmpty() || !anyLiveAfter(live, j, aliases)) return region;
                    continue;
                }
            }
            if (op == Opcode.FILL_ARRAY_DATA && aliases.get(((OneRegisterInstruction) cur).getRegisterA())) {
                int payloadIdx = graph.index(graph.address(j) + ((OffsetInstruction) cur).getCodeOffset());
                if (!(graph.at(payloadIdx) instanceof ArrayPayload payload)
                        || payload.getArrayElements().size() > len) {
                    return null;
                }
                if (anyLiveInHandlers(graph, live, j, aliases)) return null;
                region.set(j);
                if (!anyLiveAfter(live, j, aliases)) return region;
                continue;
            }
            if (isPrimitiveAput(op) && aliases.get(((ThreeRegisterInstruction) cur).getRegisterB())) {
                var t = (ThreeRegisterInstruction) cur;
                if (aliases.get(t.getRegisterA()) || aliases.get(t.getRegisterC())) return null;
                Constants cState = constants.before(j);
                if (cState == null || !(cState.get(t.getRegisterC()) instanceof Integer idx)
                        || idx < 0 || idx >= len) {
                    return null;
                }
                if (anyLiveInHandlers(graph, live, j, aliases)) return null;
                region.set(j);
                if (!anyLiveAfter(live, j, aliases)) return region;
                continue;
            }
            if (RegisterLiveness.reads(cur).intersects(aliases)) return null;
            if (anyLiveInHandlers(graph, live, j, aliases)) return null;
            BitSet writes = RegisterLiveness.writes(cur);
            if (writes.intersects(aliases)) {
                aliases.andNot(writes);
                if (aliases.isEmpty() || !anyLiveAfter(live, j, aliases)) return region;
            }
            if (!op.canContinue() || CodeGraph.isGoto(op) || CodeGraph.isIf(op) || CodeGraph.isSwitch(op)) {
                for (int succ : graph.successors(j)) {
                    if (anyLiveBefore(live, succ, aliases)) return null;
                }
                return region;
            }
        }
        return region;
    }

    private static boolean anyLiveAfter(RegisterLiveness live, int index, BitSet regs) {
        for (int r = regs.nextSetBit(0); r >= 0; r = regs.nextSetBit(r + 1)) {
            if (live.liveAfter(index, r)) return true;
        }
        return false;
    }

    private static boolean anyLiveBefore(RegisterLiveness live, int index, BitSet regs) {
        for (int r = regs.nextSetBit(0); r >= 0; r = regs.nextSetBit(r + 1)) {
            if (live.liveBefore(index, r)) return true;
        }
        return false;
    }

    private static boolean anyLiveInHandlers(CodeGraph graph, RegisterLiveness live, int index, BitSet regs) {
        for (int handler : graph.handlers(index)) {
            if (anyLiveBefore(live, handler, regs)) return true;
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
