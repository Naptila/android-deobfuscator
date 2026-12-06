package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.List;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.formats.Instruction35c;

/** Keep a straight-line string temporary separate from registers live in exception handlers. */
public final class HandlerLiteralRegisters {
    private HandlerLiteralRegisters() {}

    public static int run(MethodContext context) {
        if (context.code().getTryBlocks().isEmpty()) return 0;
        CodeGraph graph = context.graph();
        RegisterLiveness live = new RegisterLiveness(graph);
        BitSet handlerLive = live.handlerLive(context, graph);
        for (int start = 0; start < graph.size(); start++) {
            Opcode op = graph.at(start).getOpcode();
            if (op != Opcode.CONST_STRING && op != Opcode.CONST_STRING_JUMBO) continue;
            int old = ((OneRegisterInstruction) graph.at(start)).getRegisterA();
            if (!handlerLive.get(old) || !graph.protection(start).isEmpty()) continue;
            List<Integer> uses = new ArrayList<>();
            int end = -1;
            for (int i = start + 1; i < Math.min(graph.size(), start + 64); i++) {
                if (graph.leaders().contains(i) || !graph.protection(i).isEmpty()
                        || RegisterLiveness.writes(graph.at(i)).get(old)) {
                    break;
                }
                if (RegisterLiveness.reads(graph.at(i)).get(old)) {
                    // Other formats need their own register remapping and encoding proof.
                    if (!(graph.at(i) instanceof Instruction35c) || !graph.at(i).getOpcode().name.startsWith("invoke-")) break;
                    uses.add(i);
                }
                if (!live.liveAfter(i, old)) {
                    if (!uses.isEmpty()) end = i;
                    break;
                }
                if (!graph.successors(i).equals(List.of(i + 1))) break;
            }
            if (end < 0) continue;
            int scratch = -1;
            for (int r = 0; r < Math.min(16, graph.registers()); r++) {
                if (r == old || handlerLive.get(r)) continue;
                boolean available = true;
                for (int i = start; i <= end; i++) {
                    if (live.liveBefore(i, r) || live.liveAfter(i, r) || RegisterLiveness.writes(graph.at(i)).get(r)) {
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
            var code = context.code();
            code.replaceInstruction(start, new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, scratch,
                    ((ReferenceInstruction) graph.at(start)).getReference()));
            for (int index : uses) {
                Instruction35c call = (Instruction35c) graph.at(index);
                int[] args = Arrays.copyOf(ConstantEvaluator.arguments(call), 5);
                for (int k = 0; k < call.getRegisterCount(); k++) {
                    if (args[k] == old) args[k] = scratch;
                }
                code.replaceInstruction(index, new BuilderInstruction35c(call.getOpcode(), call.getRegisterCount(),
                        args[0], args[1], args[2], args[3], args[4], call.getReference()));
            }
            return 1;
        }
        return 0;
    }
}
