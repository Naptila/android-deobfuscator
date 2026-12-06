package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.List;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.Label;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.PayloadInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.immutable.ImmutableMethodImplementation;
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;

/** Edits use labels created before mutation and descending snapshot indices. */
public final class Edits {
    public record Edit(int index, boolean insertBefore, List<BuilderInstruction> instructions) {
        public Edit {
            instructions = List.copyOf(instructions);
            if (instructions.isEmpty()) throw new IllegalArgumentException("Empty edit");
        }
    }

    private Edits() {}

    /** Independent builder instruction for cloning a non-branching instruction. */
    public static BuilderInstruction copy(Instruction instruction) {
        if (instruction instanceof OffsetInstruction || instruction instanceof PayloadInstruction) {
            throw new IllegalArgumentException("Relative targets require explicit label remapping");
        }
        return new MutableMethodImplementation(new ImmutableMethodImplementation(0, List.of(instruction), List.of(), List.of()))
                .getInstructions().get(0);
    }

    public static BuilderInstruction copy(Instruction instruction, int registers) {
        return copy(instruction);
    }

    public static BuilderInstruction constant(int register, Object value) {
        if (register < 0 || register > 255) throw new IllegalArgumentException("Constant destination exceeds 8 bits");
        if (value instanceof Integer n) return new BuilderInstruction31i(Opcode.CONST, register, n);
        if (value instanceof String s) return new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, register, new ImmutableStringReference(s));
        throw new IllegalArgumentException("Unknown constant");
    }

    public static BuilderInstruction jump(MutableMethodImplementation code, int target) {
        return new BuilderInstruction30t(Opcode.GOTO_32, code.newLabelForIndex(target));
    }

    public static BuilderInstruction conditionalBranch(Opcode op, Instruction original, Label target) {
        return original instanceof TwoRegisterInstruction r
                ? new BuilderInstruction22t(op, r.getRegisterA(), r.getRegisterB(), target)
                : new BuilderInstruction21t(op, ((OneRegisterInstruction) original).getRegisterA(), target);
    }

    public static void apply(MutableMethodImplementation code, List<Edit> edits) {
        if (edits.isEmpty()) return;
        List<Edit> sorted = new ArrayList<>(edits);
        sorted.sort(Comparator.comparingInt(Edit::index).reversed().thenComparing(Edit::insertBefore));
        for (Edit edit : sorted) {
            if (edit.insertBefore()) {
                // Existing labels stay attached to the old instruction: only fallthrough executes this edge block.
                for (int k = 0; k < edit.instructions().size(); k++) {
                    code.addInstruction(edit.index() + k, edit.instructions().get(k));
                }
            } else {
                code.replaceInstruction(edit.index(), edit.instructions().get(0));
                for (int k = 1; k < edit.instructions().size(); k++) {
                    code.addInstruction(edit.index() + k, edit.instructions().get(k));
                }
            }
        }
        BranchRelaxation.run(code);
    }

    /** Apply replacements/insertions and remove original instructions by identity after any branch relaxation. */
    public static void applyAndRemove(MethodContext context, List<Edit> edits, BitSet remove) {
        List<BuilderInstruction> removed = new ArrayList<>(remove.cardinality());
        for (int index = remove.nextSetBit(0); index >= 0; index = remove.nextSetBit(index + 1)) {
            removed.add(context.code().getInstructions().get(index));
        }
        apply(context.code(), edits);
        if (removed.isEmpty()) return;
        BitSet relocated = new BitSet();
        for (BuilderInstruction instruction : removed) {
            relocated.set(instruction.getLocation().getIndex());
        }
        ExceptionEdits.remove(context, relocated);
    }
}
