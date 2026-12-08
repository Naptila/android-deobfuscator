package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.Label;
import org.jf.dexlib2.builder.SwitchLabelElement;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;
import org.jf.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import org.jf.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.SwitchElement;

/** Bypass goto-only blocks. Cycles are deliberately left alone. */
public final class BranchThreading {
    private BranchThreading() {}

    public static int run(MethodContext context) {
        return run(context, true);
    }

    /** Thread goto/if/switch targets through goto/nop chains and delete goto-to-next without duplicating tails. */
    public static int threadJumps(MethodContext context) {
        return run(context, false);
    }

    private static int run(MethodContext context, boolean duplicateTails) {
        CodeGraph graph = context.graph();
        var code = context.code();
        List<Edits.Edit> edits = new ArrayList<>();
        int[] incoming = duplicateTails ? graph.incomingCounts(true, true) : null;
        for (int i = 0; i < graph.size(); i++) {
            Instruction instruction = graph.at(i);
            Opcode op = instruction.getOpcode();
            if (CodeGraph.isGoto(op) || CodeGraph.isIf(op)) {
                int old = graph.index(graph.address(i) + ((OffsetInstruction) instruction).getCodeOffset());
                // Preserve jumps into a switch's fallthrough default trampoline during non-duplicating
                // threading so decompiler switch-region recovery keeps its shared default join.
                if (!duplicateTails && old > 0 && CodeGraph.isSwitch(graph.at(old - 1).getOpcode())
                        && CodeGraph.isGoto(graph.at(old).getOpcode())) {
                    continue;
                }
                int target = target(graph, old);
                // Dispatch recovery can leave a condition alone at the end of
                // the method. Bring a uniquely entered forward test back to its
                // goto, retaining both destinations and all register values.
                // The old test then becomes unreachable; shared tests and
                // exception entries are deliberately left in place.
                if (duplicateTails && CodeGraph.isGoto(op) && old == target && target > i + 1
                        && CodeGraph.isIf(graph.at(target).getOpcode()) && incoming[target] == 1
                        && graph.protection(i).equals(graph.protection(target))) {
                    Instruction condition = graph.at(target);
                    Label taken = code.newLabelForIndex(graph.successors(target).get(0));
                    BuilderInstruction branch = Edits.conditionalBranch(condition.getOpcode(), condition, taken);
                    edits.add(new Edits.Edit(i, false, List.of(branch, Edits.jump(code, target + 1))));
                    continue;
                }
                // A shared return needs no register adaptation and no exception relocation.
                if (duplicateTails && CodeGraph.isGoto(op) && CodeGraph.isReturn(graph.at(target).getOpcode())
                        && graph.protection(i).isEmpty() && graph.protection(target).isEmpty()) {
                    edits.add(new Edits.Edit(i, false, List.of(Edits.copy(graph.at(target)))));
                    continue;
                }
                if (old == target) continue;
                Label label = code.newLabelForIndex(target);
                BuilderInstruction replacement = CodeGraph.isGoto(op)
                        ? new BuilderInstruction30t(Opcode.GOTO_32, label)
                        : Edits.conditionalBranch(op, instruction, label);
                edits.add(new Edits.Edit(i, false, List.of(replacement)));
            } else if (CodeGraph.isSwitch(op)) {
                List<SwitchLabelElement> entries = new ArrayList<>();
                boolean changed = false;
                for (SwitchElement element : graph.payload(i).getSwitchElements()) {
                    int old = graph.index(graph.address(i) + element.getOffset());
                    int target = target(graph, old);
                    changed |= old != target;
                    entries.add(new SwitchLabelElement(element.getKey(), code.newLabelForIndex(target)));
                }
                if (changed) {
                    BuilderInstruction payload = op == Opcode.SPARSE_SWITCH
                            ? new BuilderSparseSwitchPayload(entries)
                            : new BuilderPackedSwitchPayload(entries.get(0).key, entries.stream().map(e -> e.target).toList());
                    edits.add(new Edits.Edit(graph.payloadIndex(i), false, List.of(payload)));
                }
            }
        }
        Edits.apply(code, edits);
        // Specialization leaves goto-to-next edges which keep artificial blocks
        // alive in decompilers. Deleting one does not change either successor state.
        graph = context.graph();
        BitSet redundant = new BitSet();
        for (int i = 0; i < graph.size(); i++) {
            if (CodeGraph.isGoto(graph.at(i).getOpcode()) && graph.successors(i).get(0) == i + 1 && target(graph, i) != i) {
                redundant.set(i);
            }
        }
        ExceptionEdits.remove(context, redundant);
        return edits.size() + redundant.cardinality();
    }

    private static int target(CodeGraph graph, int start) {
        Set<Integer> seen = new HashSet<>();
        int current = start;
        while (CodeGraph.isGoto(graph.at(current).getOpcode())
                || graph.at(current).getOpcode() == Opcode.NOP && current + 1 < graph.size() && !graph.isPayload(current + 1)) {
            if (!seen.add(current)) return start;
            current = graph.successors(current).get(0);
        }
        return current;
    }
}
