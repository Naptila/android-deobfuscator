package me.naptila.deobfuscator.transformers.strings;

import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DeadArrayAllocations;
import me.naptila.deobfuscator.dex.DeadAssignments;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.PureDexInterpreter;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transform.TransformerProvider;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.formats.ArrayPayload;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.TypeReference;

/**
 * Generic pure static string decryptor evaluator. Evaluates eligible DEX-defined static
 * String-returning helpers in a bounded pure micro-interpreter and replaces call sites whose
 * execution uses a decoding primitive and has no external side effects.
 */
public final class PureStringDecryptTransformer implements DexPass {
    private static final int MAX_LOCAL_ARRAY_LEN = 65_536;

    private final boolean removeDecryptedCalls;
    private PureDexInterpreter interpreter;
    private Map<String, Method> candidates = Map.of();

    private static final class TrackedArray {
        final String type;
        final Object value;
        boolean escaped;

        TrackedArray(String type, Object value, boolean escaped) {
            this.type = type;
            this.value = value;
            this.escaped = escaped;
        }
    }

    public PureStringDecryptTransformer(boolean removeDecryptedCalls) {
        this.removeDecryptedCalls = removeDecryptedCalls;
    }

    @Override
    public String id() {
        return "strings.eval";
    }

    @Override
    public void prepare(DexContext dex) {
        interpreter = new PureDexInterpreter(dex);
        Map<String, Method> found = new HashMap<>();
        for (Method method : dex.methods().values()) {
            if (isEligibleDecryptor(method)) {
                found.put(Signatures.of(method), method);
            }
        }
        candidates = found;
    }

    @Override
    public PassResult run(MethodContext context) {
        if (candidates.isEmpty()) return PassResult.unchanged();
        CodeGraph graph = context.graph();
        boolean hasCandidate = false;
        for (int i = 0; i < graph.size(); i++) {
            Instruction insn = graph.at(i);
            if (CodeGraph.isStaticInvoke(insn.getOpcode())
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof MethodReference m
                    && candidates.containsKey(Signatures.of(m))) {
                hasCandidate = true;
                break;
            }
        }
        if (!hasCandidate) return PassResult.unchanged();

        ConstantAnalysis constants = ConstantAnalysis.withExceptionLocals(graph);
        RegisterLiveness live = new RegisterLiveness(graph);
        Map<Integer, TrackedArray> arrays = new HashMap<>();
        List<Edits.Edit> edits = new ArrayList<>();
        BitSet remove = new BitSet();
        int decrypted = 0;

        for (int i = 0; i < graph.size(); i++) {
            if (graph.leaders().contains(i)) arrays.clear();
            Instruction insn = graph.at(i);
            Opcode op = insn.getOpcode();
            Constants state = constants.before(i);

            if (CodeGraph.isStaticInvoke(op)
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof MethodReference m) {
                Method target = candidates.get(Signatures.of(m));
                if (target != null && state != null) {
                    boolean hasResult = i + 1 < graph.size()
                            && graph.at(i + 1).getOpcode() == Opcode.MOVE_RESULT_OBJECT
                            && !graph.leaders().contains(i + 1);
                    if (hasResult || (removeDecryptedCalls && graph.protection(i).isEmpty())) {
                        int[] argRegs = ConstantEvaluator.arguments(insn);
                        List<? extends CharSequence> paramTypes = target.getParameterTypes();
                        Object[] argValues = resolveArguments(paramTypes, argRegs, state, arrays);
                        if (argValues != null) {
                            Optional<PureDexInterpreter.EvalResult> eval = interpreter.evalString(target, argValues);
                            if (eval.isPresent() && eval.get().decodingPrimitive()) {
                                PureDexInterpreter.EvalResult res = eval.get();
                                if (hasResult) {
                                    int destReg = ((OneRegisterInstruction) graph.at(i + 1)).getRegisterA();
                                    edits.add(new Edits.Edit(i + 1, false, List.of(Edits.constant(destReg, res.value()))));
                                    decrypted++;
                                }
                                if (removeDecryptedCalls && canRemoveCall(i, paramTypes, argRegs, arrays, res, live)) {
                                    remove.set(i);
                                }
                            }
                        }
                    }
                }
            }

            updateTrackedArrays(graph, i, insn, state, arrays, remove.get(i));
        }

        if (edits.isEmpty() && remove.isEmpty()) return PassResult.unchanged();
        Edits.applyAndRemove(context, edits, remove);
        int cleanup = remove.cardinality();
        if (cleanup > 0) {
            cleanup += DeadArrayAllocations.remove(context);
            cleanup += DeadAssignments.remove(context);
        }
        List<String> notes = List.of("pure string decryptor calls restored: " + decrypted
                + (remove.isEmpty() ? "" : " (removed " + remove.cardinality() + ")"));
        return new PassResult(edits.size() + cleanup, notes);
    }

    private static Object[] resolveArguments(List<? extends CharSequence> paramTypes, int[] argRegs,
                                             Constants state, Map<Integer, TrackedArray> arrays) {
        Object[] values = new Object[paramTypes.size()];
        int regPos = 0;
        for (int p = 0; p < paramTypes.size(); p++) {
            String pt = paramTypes.get(p).toString();
            if (regPos >= argRegs.length) return null;
            int reg = argRegs[regPos];
            regPos += (pt.equals("J") || pt.equals("D")) ? 2 : 1;
            if (pt.startsWith("[")) {
                TrackedArray ta = arrays.get(reg);
                if (ta == null || !ta.type.equals(pt)) return null;
                values[p] = ta.value;
            } else if (pt.equals("Ljava/lang/String;")) {
                Object v = state.get(reg);
                if (!(v instanceof String)) return null;
                values[p] = v;
            } else if (pt.equals("I") || pt.equals("S") || pt.equals("B") || pt.equals("C") || pt.equals("Z")) {
                Object v = state.get(reg);
                if (!(v instanceof Integer)) return null;
                values[p] = v;
            } else if (pt.equals("J")) {
                Object v = state.get(reg);
                if (!(v instanceof Long)) return null;
                values[p] = v;
            } else {
                return null;
            }
        }
        return values;
    }

    private static boolean canRemoveCall(int invokeIndex, List<? extends CharSequence> paramTypes, int[] argRegs,
                                         Map<Integer, TrackedArray> arrays, PureDexInterpreter.EvalResult res,
                                         RegisterLiveness live) {
        if (res.mutatedArgs().isEmpty()) return true;
        int regPos = 0;
        for (int p = 0; p < paramTypes.size(); p++) {
            String pt = paramTypes.get(p).toString();
            int reg = argRegs[regPos];
            regPos += (pt.equals("J") || pt.equals("D")) ? 2 : 1;
            if (!res.mutatedArgs().get(p)) continue;
            TrackedArray ta = arrays.get(reg);
            if (ta == null || ta.escaped) return false;
            for (var entry : arrays.entrySet()) {
                if (entry.getValue() == ta && live.liveAfter(invokeIndex, entry.getKey())) return false;
            }
        }
        return true;
    }

    private static void invalidateAllAliases(Map<Integer, TrackedArray> arrays, TrackedArray target) {
        if (target == null) return;
        target.escaped = true;
        arrays.entrySet().removeIf(e -> e.getValue() == target);
    }

    private void updateTrackedArrays(CodeGraph graph, int index, Instruction insn, Constants state,
                                     Map<Integer, TrackedArray> arrays, boolean callRemoved) {
        Opcode op = insn.getOpcode();
        if (callRemoved) return;
        switch (op) {
            case NEW_ARRAY -> {
                var t = (TwoRegisterInstruction) insn;
                arrays.remove(t.getRegisterA());
                if (state == null) return;
                if (!(state.get(t.getRegisterB()) instanceof Integer len) || len < 0 || len > MAX_LOCAL_ARRAY_LEN) return;
                String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                Object allocated = allocateLocalArray(type, len);
                if (allocated != null) arrays.put(t.getRegisterA(), new TrackedArray(type, allocated, false));
            }
            case FILL_ARRAY_DATA -> {
                int r = ((OneRegisterInstruction) insn).getRegisterA();
                TrackedArray ta = arrays.get(r);
                if (ta == null || ta.escaped) {
                    invalidateAllAliases(arrays, ta);
                    return;
                }
                int payloadIdx = graph.index(graph.address(index) + ((OffsetInstruction) insn).getCodeOffset());
                if (!(graph.at(payloadIdx) instanceof ArrayPayload payload) || !fillLocalArray(ta.value, payload)) {
                    invalidateAllAliases(arrays, ta);
                }
            }
            case APUT_BYTE, APUT_CHAR, APUT_SHORT, APUT, APUT_BOOLEAN -> {
                var t = (ThreeRegisterInstruction) insn;
                TrackedArray ta = arrays.get(t.getRegisterB());
                if (ta == null || ta.escaped || state == null
                        || !(state.get(t.getRegisterC()) instanceof Integer idx)
                        || !(state.get(t.getRegisterA()) instanceof Integer val)
                        || !putLocalArray(op, ta.value, idx, val)) {
                    invalidateAllAliases(arrays, ta);
                }
            }
            case APUT_OBJECT -> {
                var t = (ThreeRegisterInstruction) insn;
                TrackedArray ta = arrays.get(t.getRegisterB());
                if (ta != null) {
                    if (!ta.escaped && ta.value instanceof String[] strArr && state != null
                            && state.get(t.getRegisterC()) instanceof Integer idx
                            && idx >= 0 && idx < strArr.length
                            && state.get(t.getRegisterA()) instanceof String val) {
                        strArr[idx] = val;
                    } else {
                        invalidateAllAliases(arrays, ta);
                    }
                }
            }
            case MOVE_OBJECT, MOVE_OBJECT_FROM16, MOVE_OBJECT_16 -> {
                var t = (TwoRegisterInstruction) insn;
                TrackedArray src = arrays.get(t.getRegisterB());
                if (src != null) {
                    arrays.put(t.getRegisterA(), src);
                } else {
                    arrays.remove(t.getRegisterA());
                }
            }
            case SGET_OBJECT -> {
                int r = ((OneRegisterInstruction) insn).getRegisterA();
                arrays.remove(r);
                FieldReference ref = (FieldReference) ((ReferenceInstruction) insn).getReference();
                if (ref.getType().startsWith("[")) {
                    interpreter.staticFieldValue(ref).ifPresent(val ->
                            arrays.put(r, new TrackedArray(ref.getType(), val, true)));
                }
            }
            default -> {
                // Any non-read use of a tracked array (invoke, sput, iput, aput-object, etc.) may alias or mutate it.
                BitSet reads = RegisterLiveness.reads(insn);
                if (!op.name.startsWith("aget") && op != Opcode.ARRAY_LENGTH) {
                    for (int r = reads.nextSetBit(0); r >= 0; r = reads.nextSetBit(r + 1)) {
                        TrackedArray ta = arrays.get(r);
                        if (ta != null) {
                            if (op.name.startsWith("invoke")) {
                                invalidateAllAliases(arrays, ta);
                            } else {
                                ta.escaped = true;
                            }
                        }
                    }
                }
                BitSet writes = RegisterLiveness.writes(insn);
                for (int r = writes.nextSetBit(0); r >= 0; r = writes.nextSetBit(r + 1)) {
                    arrays.remove(r);
                }
            }
        }
    }

    private static boolean isEligibleDecryptor(Method method) {
        if (method.getImplementation() == null) return false;
        if (!AccessFlags.STATIC.isSet(method.getAccessFlags())) return false;
        if (!method.getReturnType().equals("Ljava/lang/String;")) return false;
        var params = method.getParameterTypes();
        if (params.isEmpty() || params.size() > 4) return false;
        for (CharSequence p : params) {
            String pt = p.toString();
            boolean supported = switch (pt) {
                case "Ljava/lang/String;", "[Ljava/lang/String;", "[B", "[C", "[S", "[I", "[Z", "I", "J", "S", "B", "C", "Z" -> true;
                default -> false;
            };
            if (!supported) return false;
        }
        return true;
    }

    private static Object allocateLocalArray(String type, int len) {
        return switch (type) {
            case "[B" -> new byte[len];
            case "[C" -> new char[len];
            case "[S" -> new short[len];
            case "[I" -> new int[len];
            case "[Z" -> new boolean[len];
            case "[Ljava/lang/String;" -> new String[len];
            default -> null;
        };
    }

    private static boolean fillLocalArray(Object arr, ArrayPayload payload) {
        List<Number> elements = payload.getArrayElements();
        if (arr instanceof byte[] b && elements.size() <= b.length) {
            for (int i = 0; i < elements.size(); i++) b[i] = elements.get(i).byteValue();
            return true;
        }
        if (arr instanceof char[] c && elements.size() <= c.length) {
            for (int i = 0; i < elements.size(); i++) c[i] = (char) elements.get(i).intValue();
            return true;
        }
        if (arr instanceof short[] s && elements.size() <= s.length) {
            for (int i = 0; i < elements.size(); i++) s[i] = elements.get(i).shortValue();
            return true;
        }
        if (arr instanceof int[] ints && elements.size() <= ints.length) {
            for (int i = 0; i < elements.size(); i++) ints[i] = elements.get(i).intValue();
            return true;
        }
        return false;
    }

    private static boolean putLocalArray(Opcode op, Object arr, int idx, int val) {
        if (idx < 0) return false;
        if (op == Opcode.APUT_BYTE && arr instanceof byte[] b && idx < b.length) { b[idx] = (byte) val; return true; }
        if (op == Opcode.APUT_CHAR && arr instanceof char[] c && idx < c.length) { c[idx] = (char) val; return true; }
        if (op == Opcode.APUT_SHORT && arr instanceof short[] s && idx < s.length) { s[idx] = (short) val; return true; }
        if (op == Opcode.APUT && arr instanceof int[] ints && idx < ints.length) { ints[idx] = val; return true; }
        if (op == Opcode.APUT_BOOLEAN && arr instanceof boolean[] bools && idx < bools.length) { bools[idx] = val != 0; return true; }
        return false;
    }

    public static final class Provider implements TransformerProvider {
        @Override public String id() { return "strings.eval"; }
        @Override public String description() {
            return "Evaluate pure static string decryptors via a bounded Dalvik micro-interpreter";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly("removeDecryptedCalls");
            return new PureStringDecryptTransformer(options.bool("removeDecryptedCalls", true));
        }
    }
}
