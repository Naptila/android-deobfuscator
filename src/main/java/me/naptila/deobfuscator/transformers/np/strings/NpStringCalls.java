package me.naptila.deobfuscator.transformers.np.strings;

import java.util.HashSet;
import java.util.List;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.analysis.NpModel;
import me.naptila.deobfuscator.transformers.np.support.ProxyAccess;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Shared proof for decoding and eliminating an NP string call without executing target code. */
public final class NpStringCalls {
    private NpStringCalls() {}

    /** Empty initializers and private short tables have no business effects. */
    public static boolean initializationSafe(DexContext dex, String owner, String caller) {
        return ProxyAccess.hasHarmlessInitializer(dex, owner, caller);
    }

    public record Slice(List<Short> data, int start, int count, int key) {
        public String decode() {
            char[] text = new char[count];
            for (int j = 0; j < count; j++) text[j] = (char) (data.get(start + j) ^ key);
            return new String(text);
        }
    }

    public static boolean isDecoder(NpModel model, Instruction instruction) {
        return CodeGraph.isStaticInvoke(instruction.getOpcode())
                && instruction instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference method
                && model.helpers().decoders().contains(Signatures.of(method));
    }

    public static boolean isConstantGetter(NpModel model, Instruction instruction) {
        return CodeGraph.isStaticInvoke(instruction.getOpcode())
                && instruction instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference method
                && model.stringGetters().containsKey(Signatures.of(method));
    }

    public static boolean isProxy(NpModel model, Instruction instruction) {
        return CodeGraph.isStaticInvoke(instruction.getOpcode())
                && instruction instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference method
                && model.stringProxies().containsKey(Signatures.of(method));
    }

    public static String value(NpModel model, Instruction instruction, Constants state) {
        if (state == null || !isDecoder(model, instruction) && !isConstantGetter(model, instruction) && !isProxy(model, instruction)) {
            return null;
        }
        return value(model, instruction, state, new HashSet<>(), new int[]{4096});
    }

    private static String value(NpModel model, Instruction instruction, Constants state, Set<String> active, int[] budget) {
        if (state == null) return null;
        Slice slice = resolve(model, instruction, state);
        if (slice != null) return slice.decode();
        if (isConstantGetter(model, instruction)) {
            return model.stringGetters().get(Signatures.of((MethodReference) ((ReferenceInstruction) instruction).getReference()));
        }
        if (!isProxy(model, instruction)) return null;
        String signature = Signatures.of((MethodReference) ((ReferenceInstruction) instruction).getReference());
        if (active.size() >= 8 || !active.add(signature)) return null;
        try {
            var method = model.stringProxies().get(signature);
            var code = method.getImplementation();
            int[] args = ConstantEvaluator.arguments(instruction);
            if (args.length != method.getParameterTypes().size()) return null;
            Constants local = new Constants();
            for (int n = 0; n < args.length; n++) {
                local.put(code.getRegisterCount() - args.length + n, state.get(args[n]));
            }
            for (Instruction step : code.getInstructions()) {
                if (--budget[0] < 0) return null;
                if (step.getOpcode() == Opcode.RETURN_OBJECT) {
                    return local.get(((OneRegisterInstruction) step).getRegisterA()) instanceof String s ? s : null;
                }
                String nested = value(model, step, local, active, budget);
                model.step(step, local);
                if (nested != null) local.result(nested);
            }
            return null;
        } finally {
            active.remove(signature);
        }
    }

    public static Slice resolve(NpModel model, Instruction instruction, Constants state) {
        if (state == null || !isDecoder(model, instruction)) return null;
        int[] args = ConstantEvaluator.arguments(instruction);
        if (args.length != 4 || !(state.get(args[0]) instanceof Constants.FieldValue field)
                || !(state.get(args[1]) instanceof Integer start)
                || !(state.get(args[2]) instanceof Integer count)
                || !(state.get(args[3]) instanceof Integer key)) {
            return null;
        }
        List<Short> data = model.arrays().get(field.signature());
        if (data == null || start < 0 || count < 0 || (long) start + count > data.size()) return null;
        return new Slice(data, start, count, key);
    }

    public static boolean removable(NpModel model, Instruction instruction, Constants state) {
        return isDecoder(model, instruction)
                && model.helpers().removableDecoders().contains(
                        Signatures.of((MethodReference) ((ReferenceInstruction) instruction).getReference()))
                && resolve(model, instruction, state) != null;
    }
}
