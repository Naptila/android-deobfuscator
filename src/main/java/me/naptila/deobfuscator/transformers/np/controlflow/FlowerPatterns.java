package me.naptila.deobfuscator.transformers.np.controlflow;

import java.util.HashSet;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.analysis.NpHelpers;
import me.naptila.deobfuscator.transformers.np.analysis.NpModel;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Shared recognition of hash/switch dispatcher shapes for control-flow recovery and cleanup eligibility. */
public final class FlowerPatterns {
    private FlowerPatterns() {}

    public static Set<Integer> find(CodeGraph graph, NpModel model) {
        Set<Integer> result = new HashSet<>();
        for (int i = 0; i < graph.size(); i++) {
            if (!CodeGraph.isSwitch(graph.at(i).getOpcode())) continue;
            int register = NpHelpers.reg(graph.at(i));

            for (int n = i - 1; n >= Math.max(1, i - 16) && !graph.leaders().contains(n + 1); n--) {
                Instruction instruction = graph.at(n);
                if (instruction.getOpcode() == Opcode.MOVE_RESULT && NpHelpers.reg(instruction) == register) {
                    Instruction invoke = graph.at(n - 1);
                    if (CodeGraph.isStaticInvoke(invoke.getOpcode())
                            && invoke instanceof ReferenceInstruction r
                            && r.getReference() instanceof MethodReference method
                            && model.helpers().hashes().contains(Signatures.of(method))) {
                        result.add(i);
                    }
                    break;
                }
                Opcode op = instruction.getOpcode();
                if (op != Opcode.NOP && (!op.name.startsWith("const") || op == Opcode.CONST_CLASS) && !CodeGraph.isMove(op)
                        || RegisterLiveness.writes(instruction).get(register)) {
                    break;
                }
            }

            if (i + 1 < graph.size() && CodeGraph.isGoto(graph.at(i + 1).getOpcode())) {
                int start = graph.successors(i + 1).get(0);
                if (start >= 0 && start < i && i - start <= 3) {
                    int xor = 0;
                    boolean valid = true;
                    for (int n = start; n < i; n++) {
                        Opcode op = graph.at(n).getOpcode();
                        if (ComparisonDispatchers.isXor(op)) {
                            xor++;
                            valid &= NpHelpers.reg(graph.at(n)) == register;
                        } else {
                            valid &= CodeGraph.isNarrowConst(op) || op == Opcode.CONST_STRING
                                    || op == Opcode.CONST_STRING_JUMBO || op == Opcode.NOP;
                        }
                    }
                    if (valid && xor == 1) result.add(i);
                }
            }
        }
        return result;
    }
}
