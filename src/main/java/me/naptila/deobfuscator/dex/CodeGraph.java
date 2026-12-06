package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.MethodImplementation;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.PayloadInstruction;
import org.jf.dexlib2.iface.instruction.SwitchElement;
import org.jf.dexlib2.iface.instruction.SwitchPayload;
import org.jf.dexlib2.immutable.instruction.ImmutableInstruction;

/** Instruction-level CFG; payload offsets are relative to the referring switch. */
public final class CodeGraph {
    private final List<Instruction> instructions = new ArrayList<>();
    private final List<Integer> addresses = new ArrayList<>();
    private final Map<Integer, Integer> indices = new HashMap<>();
    private final List<List<Integer>> successors = new ArrayList<>();
    private final List<List<Integer>> handlers = new ArrayList<>();

    /** Ordered typed handlers, including coverage of non-throwing instructions. */
    public record Handler(String type, int target) {}

    private final List<List<Handler>> protection = new ArrayList<>();
    private final Set<Integer> leaders = new TreeSet<>();
    private final int registers;

    public CodeGraph(MethodImplementation code) {
        registers = code.getRegisterCount();
        int address = 0;
        for (Instruction insn : code.getInstructions()) {
            indices.put(address, instructions.size());
            addresses.add(address);
            instructions.add(ImmutableInstruction.of(insn));
            address += insn.getCodeUnits();
            successors.add(new ArrayList<>());
            handlers.add(new ArrayList<>());
            protection.add(new ArrayList<>());
        }
        if (!instructions.isEmpty()) leaders.add(0);
        for (int i = 0; i < size(); i++) {
            Instruction insn = at(i);
            Opcode op = insn.getOpcode();
            if (isPayload(i)) {
                leaders.add(i);
                if (i + 1 < size()) leaders.add(i + 1);
                continue;
            }
            List<Integer> next = successors.get(i);
            if (isGoto(op) || isIf(op)) {
                next.add(index(address(i) + ((OffsetInstruction) insn).getCodeOffset()));
                leaders.addAll(next);
            } else if (isSwitch(op)) {
                for (SwitchElement element : payload(i).getSwitchElements()) {
                    next.add(index(address(i) + element.getOffset()));
                }
                leaders.addAll(next);
            }
            if (op.canContinue() && i + 1 < size()) next.add(i + 1);
            if ((isGoto(op) || isIf(op) || isSwitch(op) || !op.canContinue()) && i + 1 < size()) {
                leaders.add(i + 1);
            }
        }
        for (var block : code.getTryBlocks()) {
            int start = Collections.binarySearch(addresses, block.getStartCodeAddress());
            if (start < 0) start = -start - 1;
            int end = block.getStartCodeAddress() + block.getCodeUnitCount();
            for (var handler : block.getExceptionHandlers()) {
                int target = index(handler.getHandlerCodeAddress());
                leaders.add(target);
                for (int i = start; i < size() && address(i) < end; i++) {
                    protection.get(i).add(new Handler(handler.getExceptionType(), target));
                    if (at(i).getOpcode().canThrow()) handlers.get(i).add(target);
                }
            }
        }
    }

    public static void validateAll(DexFile dex) {
        for (ClassDef cls : dex.getClasses()) {
            for (Method method : cls.getMethods()) {
                if (method.getImplementation() != null) new CodeGraph(method.getImplementation());
            }
        }
    }

    public int size() { return instructions.size(); }
    public int registers() { return registers; }
    public Instruction at(int i) { return instructions.get(i); }
    public int address(int i) { return addresses.get(i); }

    public int index(int address) {
        Integer i = indices.get(address);
        if (i == null) throw new IllegalArgumentException("Invalid instruction address: " + address);
        return i;
    }

    public boolean isPayload(int i) { return at(i) instanceof PayloadInstruction; }
    public Set<Integer> leaders() { return Collections.unmodifiableSet(leaders); }
    public List<Integer> successors(int i) { return Collections.unmodifiableList(successors.get(i)); }
    public List<Integer> handlers(int i) { return Collections.unmodifiableList(handlers.get(i)); }
    public List<Handler> protection(int i) { return Collections.unmodifiableList(protection.get(i)); }
    public int payloadIndex(int i) { return index(address(i) + ((OffsetInstruction) at(i)).getCodeOffset()); }
    public SwitchPayload payload(int i) { return (SwitchPayload) at(payloadIndex(i)); }

    public int switchTarget(int i, int key) {
        for (SwitchElement element : payload(i).getSwitchElements()) {
            if (element.getKey() == key) return index(address(i) + element.getOffset());
        }
        if (i + 1 >= size()) throw new IllegalArgumentException("Missing switch default");
        return i + 1;
    }

    public int[] incomingCounts(boolean countEntry, boolean includeProtection) {
        int[] counts = new int[size()];
        if (countEntry && size() != 0) counts[0]++;
        for (int i = 0; i < size(); i++) {
            for (int next : successors.get(i)) counts[next]++;
            if (includeProtection) {
                for (Handler handler : protection.get(i)) counts[handler.target()]++;
            } else {
                for (int next : handlers.get(i)) counts[next]++;
            }
        }
        return counts;
    }

    public int skipGotos(int start) {
        Set<Integer> seen = new HashSet<>();
        int current = start;
        while (current < size() && isGoto(at(current).getOpcode()) && seen.add(current)) {
            current = successors.get(current).get(0);
        }
        return current;
    }

    public static boolean isGoto(Opcode op) {
        return op == Opcode.GOTO || op == Opcode.GOTO_16 || op == Opcode.GOTO_32;
    }

    public static boolean isSwitch(Opcode op) {
        return op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH;
    }

    public static boolean isIf(Opcode op) {
        return switch (op) {
            case IF_EQ, IF_NE, IF_LT, IF_GE, IF_GT, IF_LE,
                 IF_EQZ, IF_NEZ, IF_LTZ, IF_GEZ, IF_GTZ, IF_LEZ -> true;
            default -> false;
        };
    }

    public static Opcode invertIf(Opcode op) {
        return switch (op) {
            case IF_EQ -> Opcode.IF_NE;
            case IF_NE -> Opcode.IF_EQ;
            case IF_LT -> Opcode.IF_GE;
            case IF_GE -> Opcode.IF_LT;
            case IF_GT -> Opcode.IF_LE;
            case IF_LE -> Opcode.IF_GT;
            case IF_EQZ -> Opcode.IF_NEZ;
            case IF_NEZ -> Opcode.IF_EQZ;
            case IF_LTZ -> Opcode.IF_GEZ;
            case IF_GEZ -> Opcode.IF_LTZ;
            case IF_GTZ -> Opcode.IF_LEZ;
            case IF_LEZ -> Opcode.IF_GTZ;
            default -> throw new IllegalArgumentException("Not a conditional branch: " + op);
        };
    }

    public static boolean isNarrowConst(Opcode op) {
        return op == Opcode.CONST_4 || op == Opcode.CONST_16 || op == Opcode.CONST || op == Opcode.CONST_HIGH16;
    }

    public static boolean isWideConst(Opcode op) {
        return op == Opcode.CONST_WIDE_16 || op == Opcode.CONST_WIDE_32
                || op == Opcode.CONST_WIDE || op == Opcode.CONST_WIDE_HIGH16;
    }

    public static boolean isIntMove(Opcode op) {
        return op == Opcode.MOVE || op == Opcode.MOVE_FROM16 || op == Opcode.MOVE_16;
    }

    public static boolean isObjectMove(Opcode op) {
        return op == Opcode.MOVE_OBJECT || op == Opcode.MOVE_OBJECT_FROM16 || op == Opcode.MOVE_OBJECT_16;
    }

    public static boolean isWideMove(Opcode op) {
        return op == Opcode.MOVE_WIDE || op == Opcode.MOVE_WIDE_FROM16 || op == Opcode.MOVE_WIDE_16;
    }

    public static boolean isMove(Opcode op) {
        return isIntMove(op) || isObjectMove(op) || isWideMove(op);
    }

    public static boolean isMoveResult(Opcode op) {
        return op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_OBJECT || op == Opcode.MOVE_RESULT_WIDE;
    }

    public static boolean isStaticInvoke(Opcode op) {
        return op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE;
    }

    public static boolean isReturn(Opcode op) {
        return op == Opcode.RETURN_VOID || op == Opcode.RETURN
                || op == Opcode.RETURN_WIDE || op == Opcode.RETURN_OBJECT;
    }
}
