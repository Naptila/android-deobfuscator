package me.naptila.deobfuscator.dex;

import java.util.List;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.BuilderOffsetInstruction;
import org.jf.dexlib2.builder.Label;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;

final class BranchRelaxation {
    private BranchRelaxation() {}

    static void run(MutableMethodImplementation code) {
        boolean changed;
        do {
            changed = false;
            List<BuilderInstruction> instructions = code.getInstructions();
            for (int i = instructions.size() - 1; i >= 0; i--) {
                BuilderInstruction instruction = instructions.get(i);
                if (!CodeGraph.isIf(instruction.getOpcode())) continue;
                BuilderOffsetInstruction branch = (BuilderOffsetInstruction) instruction;
                int offset = branch.getTarget().getCodeAddress() - instruction.getLocation().getCodeAddress();
                if (offset < -32768 || offset > 32767 || offset == 0) {
                    Label target = branch.getTarget();
                    Label fallthrough = code.newLabelForIndex(i + 1);
                    BuilderInstruction inverted = Edits.conditionalBranch(
                            CodeGraph.invertIf(instruction.getOpcode()), instruction, fallthrough);
                    code.replaceInstruction(i, inverted);
                    code.addInstruction(i + 1, new BuilderInstruction30t(Opcode.GOTO_32, target));
                    changed = true;
                }
            }
        } while (changed);
    }
}
