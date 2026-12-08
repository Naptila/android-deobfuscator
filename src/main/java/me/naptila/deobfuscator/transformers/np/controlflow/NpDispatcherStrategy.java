package me.naptila.deobfuscator.transformers.np.controlflow;

import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DispatcherRecovery;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.analysis.NpModel;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

/** NP-specific strategy plugging NpModel fields, hash helpers, and guards into shared dex.DispatcherRecovery. */
final class NpDispatcherStrategy implements DispatcherRecovery.Strategy {
    private final NpModel model;

    NpDispatcherStrategy(NpModel model) {
        this.model = model;
    }

    @Override
    public ConstantAnalysis analyze(CodeGraph graph) {
        return model.analyze(graph);
    }

    @Override
    public void step(Instruction instruction, Constants state) {
        model.step(instruction, state);
    }

    @Override
    public boolean allowExtraPrefix(Instruction insn) {
        Opcode op = insn.getOpcode();
        if (op == Opcode.SGET && insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f) {
            return model.fields().containsKey(Signatures.of(f));
        }
        if (CodeGraph.isStaticInvoke(op) && insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
            String sig = Signatures.of(m);
            return model.helpers().hashes().contains(sig) || model.helpers().guards().containsKey(sig);
        }
        return false;
    }

    static boolean isNpHashCall(NpModel model, Instruction insn) {
        return CodeGraph.isStaticInvoke(insn.getOpcode())
                && insn instanceof ReferenceInstruction r
                && r.getReference() instanceof MethodReference method
                && model.helpers().hashes().contains(Signatures.of(method));
    }
}
