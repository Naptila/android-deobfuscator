package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;

/** Split a shared default discriminator before a second switch, preserving live input values. */
public final class SwitchDefaultEdges {
    private SwitchDefaultEdges() {}

    public static int run(MethodContext context) {
        if (!context.code().getTryBlocks().isEmpty()) return 0;
        CodeGraph graph = context.graph();
        Set<Integer> defaults = new HashSet<>();
        for (int i = 0; i < graph.size(); i++) {
            if (!CodeGraph.isSwitch(graph.at(i).getOpcode())) continue;
            int target = graph.skipGotos(i + 1);
            if (target + 1 >= graph.size() || graph.isPayload(target + 1)) continue;
            if (!CodeGraph.isNarrowConst(graph.at(target).getOpcode())) continue;
            int join = graph.skipGotos(target + 1);
            if (CodeGraph.isSwitch(graph.at(join).getOpcode())
                    && ((OneRegisterInstruction) graph.at(join)).getRegisterA()
                    == ((OneRegisterInstruction) graph.at(target)).getRegisterA()) {
                defaults.add(target);
            }
        }
        List<Edits.Edit> edits = new ArrayList<>();
        for (int i = 0; i + 1 < graph.size(); i++) {
            Instruction instruction = graph.at(i);
            if (!CodeGraph.isIf(instruction.getOpcode())) continue;
            int target = graph.skipGotos(graph.index(graph.address(i) + ((OffsetInstruction) instruction).getCodeOffset()));
            // A relay can hide the shared default. If both arms already reach it,
            // copying the assignment only creates another identical default edge.
            if (!defaults.contains(target) || target == graph.skipGotos(i + 1)) continue;
            // Preserve the old condition and both successor states: only the taken
            // edge executes a copy of the default const, then rejoins after it.
            var fallthrough = context.code().newLabelForIndex(i + 1);
            BuilderInstruction branch = Edits.conditionalBranch(
                    CodeGraph.invertIf(instruction.getOpcode()), instruction, fallthrough);
            edits.add(new Edits.Edit(i, false, List.of(branch,
                    Edits.copy(graph.at(target)), Edits.jump(context.code(), target + 1))));
        }
        Edits.apply(context.code(), edits);
        return edits.size();
    }
}
