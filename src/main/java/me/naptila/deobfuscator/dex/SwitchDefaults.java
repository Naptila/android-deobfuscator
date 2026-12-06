package me.naptila.deobfuscator.dex;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;

/** Hoist a shared default integer assignment when every incoming path preserves it. */
public final class SwitchDefaults {
    private SwitchDefaults() {}

    public static int run(MethodContext context) {
        if (!context.code().getTryBlocks().isEmpty()) return 0;
        CodeGraph graph = context.graph();
        RegisterLiveness live = new RegisterLiveness(graph);
        List<List<Integer>> predecessors = new ArrayList<>(graph.size());
        for (int i = 0; i < graph.size(); i++) predecessors.add(new ArrayList<>());
        for (int i = 0; i < graph.size(); i++) {
            for (int next : graph.successors(i)) predecessors.get(next).add(i);
        }
        for (int i = 0; i < graph.size(); i++) {
            if (!CodeGraph.isSwitch(graph.at(i).getOpcode())) continue;
            int target = graph.skipGotos(i + 1);
            if (target >= graph.size() || !CodeGraph.isNarrowConst(graph.at(target).getOpcode())) continue;
            int register = ((OneRegisterInstruction) graph.at(target)).getRegisterA();
            if (live.liveBefore(i, register) || !preserved(graph, predecessors, i, target, register)) continue;
            int value = ((NarrowLiteralInstruction) graph.at(target)).getNarrowLiteral();
            var code = context.code();
            var branch = new BuilderInstruction31t(graph.at(i).getOpcode(),
                    ((OneRegisterInstruction) graph.at(i)).getRegisterA(),
                    code.newLabelForIndex(graph.payloadIndex(i)));
            Edits.apply(code, List.of(
                    new Edits.Edit(target, false, List.of(new BuilderInstruction10x(Opcode.NOP))),
                    new Edits.Edit(i, false, List.of(Edits.constant(register, value), branch))));
            return 1;
        }
        return 0;
    }

    private static boolean preserved(CodeGraph graph, List<List<Integer>> predecessors, int header, int target, int register) {
        Set<Integer> seen = new HashSet<>();
        ArrayDeque<Integer> work = new ArrayDeque<>(predecessors.get(target));
        boolean reachesHeader = false;
        while (!work.isEmpty()) {
            int i = work.removeFirst();
            if (i == header) {
                reachesHeader = true;
                continue;
            }
            if (!seen.add(i)) continue;
            // Also establishes that the switch dominates the shared default assignment.
            if (i == 0 || predecessors.get(i).isEmpty() || RegisterLiveness.writes(graph.at(i)).get(register)) return false;
            work.addAll(predecessors.get(i));
        }
        return reachesHeader;
    }
}
