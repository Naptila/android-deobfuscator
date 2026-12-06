package me.naptila.deobfuscator.dex;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.List;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.VariableRegisterInstruction;

/** Backward register-word liveness; wide values occupy two words, invoke lists include both. */
public final class RegisterLiveness {
    private static final byte[] READ_START;
    private static final byte[] WIDE_READ_MASK;

    static {
        Opcode[] opcodes = Opcode.values();
        READ_START = new byte[opcodes.length];
        WIDE_READ_MASK = new byte[opcodes.length];
        for (Opcode op : opcodes) {
            String name = op.name;
            int ord = op.ordinal();
            READ_START[ord] = (byte) (op.setsRegister() && !name.endsWith("/2addr") && op != Opcode.CHECK_CAST ? 1 : 0);
            int mask = 0;
            for (int n = 0; n < 3; n++) {
                boolean wide;
                if (name.contains("-to-")) {
                    wide = name.startsWith("long-to-") || name.startsWith("double-to-");
                } else if (name.startsWith("aget") || name.startsWith("iget")) {
                    wide = false;
                } else if (name.startsWith("aput") || name.startsWith("iput")) {
                    wide = name.endsWith("-wide") && n == 0;
                } else if (name.startsWith("shl-long") || name.startsWith("shr-long") || name.startsWith("ushr-long")) {
                    wide = n == (name.endsWith("/2addr") ? 0 : 1);
                } else {
                    wide = name.contains("wide") || name.endsWith("-long") || name.contains("-long/")
                            || name.endsWith("-double") || name.contains("-double/");
                }
                if (wide) mask |= 1 << n;
            }
            WIDE_READ_MASK[ord] = (byte) mask;
        }
    }

    private final BitSet[] after;
    private final BitSet[] before;

    public RegisterLiveness(CodeGraph graph) {
        int size = graph.size();
        before = new BitSet[size];
        after = new BitSet[size];
        BitSet[] reads = new BitSet[size];
        BitSet[] writes = new BitSet[size];
        List<List<Integer>> predecessors = new ArrayList<>(size);
        for (int i = 0; i < size; i++) {
            before[i] = new BitSet();
            after[i] = new BitSet();
            reads[i] = reads(graph.at(i));
            writes[i] = writes(graph.at(i));
            predecessors.add(new ArrayList<>());
        }
        for (int i = 0; i < size; i++) {
            for (int next : graph.successors(i)) predecessors.get(next).add(i);
            for (int next : graph.handlers(i)) predecessors.get(next).add(i);
        }
        ArrayDeque<Integer> work = new ArrayDeque<>();
        boolean[] queued = new boolean[size];
        for (int i = size - 1; i >= 0; i--) {
            work.add(i);
            queued[i] = true;
        }
        while (!work.isEmpty()) {
            int i = work.removeFirst();
            queued[i] = false;
            BitSet normal = new BitSet();
            BitSet exceptional = new BitSet();
            for (int next : graph.successors(i)) normal.or(before[next]);
            for (int next : graph.handlers(i)) exceptional.or(before[next]);
            after[i] = (BitSet) normal.clone();
            after[i].or(exceptional);
            normal.andNot(writes[i]);
            // A throwing instruction need not have written its destination at the handler.
            normal.or(exceptional);
            normal.or(reads[i]);
            if (!normal.equals(before[i])) {
                before[i] = normal;
                for (int previous : predecessors.get(i)) {
                    if (!queued[previous]) {
                        queued[previous] = true;
                        work.add(previous);
                    }
                }
            }
        }
    }

    public boolean deadAfter(int index, Instruction instruction) {
        BitSet defined = writes(instruction);
        return !defined.isEmpty() && !after[index].intersects(defined);
    }

    public boolean liveBefore(int index, int register) { return before[index].get(register); }
    public boolean liveAfter(int index, int register) { return after[index].get(register); }

    public BitSet handlerLive(MethodContext context, CodeGraph graph) {
        BitSet result = new BitSet();
        for (var block : context.code().getTryBlocks()) {
            result.or(before[graph.index(block.exceptionHandler.getHandlerCodeAddress())]);
        }
        return result;
    }

    public static BitSet writes(Instruction insn) {
        BitSet result = new BitSet();
        if (insn.getOpcode().setsRegister() && insn instanceof OneRegisterInstruction one) {
            result.set(one.getRegisterA());
            if (insn.getOpcode().setsWideRegister()) result.set(one.getRegisterA() + 1);
        }
        return result;
    }

    public static BitSet reads(Instruction insn) {
        BitSet result = new BitSet();
        if (insn instanceof VariableRegisterInstruction) {
            for (int register : ConstantEvaluator.arguments(insn)) result.set(register);
            return result;
        }
        int ord = insn.getOpcode().ordinal();
        int start = READ_START[ord];
        int wideMask = WIDE_READ_MASK[ord];
        int count = insn instanceof ThreeRegisterInstruction ? 3
                : insn instanceof TwoRegisterInstruction ? 2
                : insn instanceof OneRegisterInstruction ? 1 : 0;
        for (int n = start; n < count; n++) {
            int reg = switch (n) {
                case 0 -> ((OneRegisterInstruction) insn).getRegisterA();
                case 1 -> ((TwoRegisterInstruction) insn).getRegisterB();
                default -> ((ThreeRegisterInstruction) insn).getRegisterC();
            };
            result.set(reg);
            if ((wideMask & (1 << n)) != 0) result.set(reg + 1);
        }
        return result;
    }
}
