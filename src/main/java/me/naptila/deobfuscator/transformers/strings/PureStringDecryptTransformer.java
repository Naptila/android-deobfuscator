package me.naptila.deobfuscator.transformers.strings;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DeadArrayAllocations;
import me.naptila.deobfuscator.dex.DeadAssignments;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexFinalizer;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.DynamicMethodAccess;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.FieldReferences;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.MethodFingerprint;
import me.naptila.deobfuscator.dex.MethodReferences;
import me.naptila.deobfuscator.dex.PureDexInterpreter;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.dex.TransformationEvidence;
import me.naptila.deobfuscator.transform.TransformerProvider;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Field;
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
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;

/**
 * Generic pure static string decryptor evaluator. Evaluates eligible DEX-defined static
 * String-returning helpers in a bounded pure micro-interpreter and replaces call sites whose
 * execution uses a decoding primitive and has no external side effects.
 */
public final class PureStringDecryptTransformer implements DexPass, DexFinalizer {
    private static final int MAX_LOCAL_ARRAY_LEN = 65_536;

    private final boolean removeDecryptedCalls;
    private final boolean assumeClosedWorld;
    private DexContext dex;
    private PureDexInterpreter interpreter;
    private Map<String, Method> candidates = Map.of();
    private final Set<String> registeredTargets = new HashSet<>();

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
        this(removeDecryptedCalls, false);
    }

    public PureStringDecryptTransformer(boolean removeDecryptedCalls, boolean assumeClosedWorld) {
        this.removeDecryptedCalls = removeDecryptedCalls;
        this.assumeClosedWorld = assumeClosedWorld;
    }

    @Override
    public String id() {
        return "strings.eval";
    }

    @Override
    public DexFinalizer.Phase phase() {
        return DexFinalizer.Phase.COLLECT_TABLES;
    }

    @Override
    public void prepare(DexContext dex) {
        this.dex = dex;
        this.registeredTargets.clear();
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
        int invocation = context.nextInvocation(id());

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
                    // Only remove no-result calls that were already resultless in the original bytecode
                    // (e.g., R8 dead-result calls), never calls whose move-result-object was just rewritten
                    // by an earlier pass (such as np.strings) awaiting its own cleanup.
                    boolean originalDeadResult = !hasResult && removeDecryptedCalls
                            && graph.protection(i).isEmpty()
                            && originalHasNoResultCall(context.originalGraph(), m);
                    if (hasResult || originalDeadResult) {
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
                                    recordRemovalEvidence(context, target, invocation, i, graph.address(i));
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

    private static boolean originalHasNoResultCall(CodeGraph original, MethodReference target) {
        String sig = Signatures.of(target);
        for (int i = 0; i < original.size(); i++) {
            Instruction insn = original.at(i);
            if (CodeGraph.isStaticInvoke(insn.getOpcode())
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof MethodReference m
                    && Signatures.of(m).equals(sig)) {
                boolean hasMoveResult = i + 1 < original.size()
                        && original.at(i + 1).getOpcode() == Opcode.MOVE_RESULT_OBJECT
                        && !original.leaders().contains(i + 1);
                if (!hasMoveResult) return true;
            }
        }
        return false;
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

    private void recordRemovalEvidence(MethodContext context, Method target, int invocation, int index, int address) {
        if (dex == null) return;
        String sig = Signatures.of(target);
        if (!registeredTargets.contains(sig)) {
            boolean conflict = dex.evidence().snapshot().candidates().stream()
                    .anyMatch(c -> c.method().equals(sig) && !c.producer().equals(id()));
            if (conflict) return;
            dex.evidence().register(dex, target, id(), "pure-string-decryptor", List.of());
            registeredTargets.add(sig);
        }
        context.recordReplacement(id(), sig, invocation, index, address);
    }

    @Override
    public Result finish(DexContext original, DexFile rewritten) {
        if (!removeDecryptedCalls) return new Result(rewritten, PassResult.unchanged());
        Set<String> evaluated = new TreeSet<>();
        for (var rep : original.evidence().snapshot().replacements()) {
            if (id().equals(rep.producer())) evaluated.add(rep.target());
        }
        if (evaluated.isEmpty()) return new Result(rewritten, PassResult.unchanged());

        DexContext output = new DexContext(rewritten);
        MethodReferences references = new MethodReferences(output);
        Map<String, Set<String>> edges = new HashMap<>();
        for (String sig : evaluated) edges.put(sig, new TreeSet<>());

        Map<String, List<String>> bySubsig = new HashMap<>();
        Set<String> roots = new TreeSet<>();
        Map<String, List<String>> reasons = new HashMap<>();
        for (String sig : evaluated) {
            reasons.put(sig, new ArrayList<>());
            Method m = output.methods().get(sig);
            if (m == null || !AccessFlags.STATIC.isSet(m.getAccessFlags())) {
                roots.add(sig);
                reasons.get(sig).add("MISSING_OR_NON_STATIC");
                continue;
            }
            bySubsig.computeIfAbsent(subsig(m), k -> new ArrayList<>()).add(sig);
            if (!AccessFlags.PRIVATE.isSet(m.getAccessFlags()) && !assumeClosedWorld) {
                roots.add(sig);
                reasons.get(sig).add("NON_PRIVATE_WITHOUT_CLOSED_WORLD");
            }
        }

        for (var use : references.uses()) {
            for (String sig : bySubsig.getOrDefault(subsig(use.method()), List.of())) {
                Method candidate = output.methods().get(sig);
                if (candidate == null || !MethodReferences.mayResolveTo(output, use.method(), candidate)) continue;
                if (use.directCall() && evaluated.contains(use.source())) {
                    edges.get(use.source()).add(sig);
                } else {
                    roots.add(sig);
                    reasons.get(sig).add("REFERENCED_BY_RETAINED_METHOD");
                }
            }
        }

        // Greatest-fixpoint refinement: dead decryptors cannot execute dynamic lookups; re-propagate if any becomes live.
        Set<String> live = new TreeSet<>(roots);
        while (true) {
            ArrayDeque<String> work = new ArrayDeque<>(live);
            while (!work.isEmpty()) {
                for (String target : edges.getOrDefault(work.removeFirst(), Set.of())) {
                    if (live.add(target)) {
                        reasons.get(target).add("REACHABLE_FROM_RETAINED_DECRYPTOR");
                        work.add(target);
                    }
                }
            }
            Set<String> dead = new TreeSet<>(evaluated);
            dead.removeAll(live);
            boolean added = false;
            for (String sig : dead) {
                Method m = output.methods().get(sig);
                if (m != null && DynamicMethodAccess.mayDynamicallyTarget(output, references, m, dead)) {
                    reasons.get(sig).add("DYNAMIC_METHOD_ACCESS_NOT_EXCLUDED");
                    live.add(sig);
                    added = true;
                }
            }
            if (!added) break;
        }

        Set<String> removedMethods = new TreeSet<>();
        for (String sig : evaluated) {
            Method m = output.methods().get(sig);
            if (m == null) continue;
            if (!live.contains(sig)) {
                removedMethods.add(sig);
                reasons.get(sig).add("UNREFERENCED_PURE_DECRYPTOR");
                original.evidence().decide(new TransformationEvidence.Decision(
                        sig, "deleted", MethodFingerprint.of(output, m), reasons.get(sig), List.of()));
            } else {
                original.evidence().decide(new TransformationEvidence.Decision(
                        sig, "retained", MethodFingerprint.of(output, m), reasons.get(sig), List.of()));
            }
        }
        if (removedMethods.isEmpty()) return new Result(rewritten, PassResult.unchanged());

        // Only consider static final array tables that were actually read by at least one removed decryptor.
        Set<String> tablesReadByRemoved = new HashSet<>();
        Set<String> touchedOwners = new HashSet<>();
        for (String sig : removedMethods) {
            touchedOwners.add(Signatures.owner(sig));
            Method m = output.methods().get(sig);
            if (m == null || m.getImplementation() == null) continue;
            for (Instruction insn : m.getImplementation().getInstructions()) {
                if (insn.getOpcode() == Opcode.SGET_OBJECT
                        && insn instanceof ReferenceInstruction ref
                        && ref.getReference() instanceof FieldReference fr) {
                    tablesReadByRemoved.add(Signatures.of(fr));
                }
            }
        }

        Map<String, Set<String>> ownerCandidates = new HashMap<>();
        Map<String, Method> ownerClinits = new HashMap<>();
        Set<String> ignoredBodies = new HashSet<>(removedMethods);
        for (String owner : touchedOwners) {
            ClassDef cls = output.classes().get(owner);
            if (cls == null) continue;
            Set<String> cands = new HashSet<>();
            for (Field f : cls.getStaticFields()) {
                int flags = f.getAccessFlags();
                String fsig = Signatures.of(f);
                if (tablesReadByRemoved.contains(fsig)
                        && isSupportedArrayType(f.getType())
                        && AccessFlags.STATIC.isSet(flags) && AccessFlags.FINAL.isSet(flags)
                        && (AccessFlags.PRIVATE.isSet(flags) || assumeClosedWorld)
                        && f.getAnnotations().isEmpty()) {
                    cands.add(fsig);
                }
            }
            if (cands.isEmpty()) continue;
            ownerCandidates.put(owner, cands);
            Method clinit = output.methods().get(owner + "-><clinit>()V");
            if (clinit != null) {
                ownerClinits.put(owner, clinit);
                if (clinit.getAnnotations().isEmpty() && clinitOnlyInitializesFields(clinit, cands)) {
                    ignoredBodies.add(Signatures.of(clinit));
                }
            }
        }

        List<FieldReference> fieldUses = ownerCandidates.isEmpty()
                ? List.of()
                : FieldReferences.collect(output, ignoredBodies);

        Set<String> removedFields = new TreeSet<>();
        Set<String> removedClinits = new TreeSet<>();
        for (var entry : ownerCandidates.entrySet()) {
            String owner = entry.getKey();
            Set<String> ownerDeadFields = new HashSet<>();
            for (String fsig : entry.getValue()) {
                Field f = output.fields().get(fsig);
                if (f != null
                        && fieldUses.stream().noneMatch(u -> FieldReferences.mayResolveTo(output, u, f))
                        && !DynamicMethodAccess.mayDynamicallyTargetField(output, references, f, removedMethods)) {
                    ownerDeadFields.add(fsig);
                }
            }
            if (ownerDeadFields.isEmpty()) continue;
            Method clinit = ownerClinits.get(owner);
            if (clinit == null) {
                removedFields.addAll(ownerDeadFields);
            } else if (clinit.getAnnotations().isEmpty() && clinitOnlyInitializesFields(clinit, ownerDeadFields)) {
                removedFields.addAll(ownerDeadFields);
                removedClinits.add(Signatures.of(clinit));
            }
        }

        List<ClassDef> classes = new ArrayList<>();
        for (ClassDef cls : rewritten.getClasses()) {
            List<Field> staticFields = new ArrayList<>();
            for (Field f : cls.getStaticFields()) {
                if (!removedFields.contains(Signatures.of(f))) staticFields.add(f);
            }
            List<Method> direct = new ArrayList<>();
            for (Method m : cls.getDirectMethods()) {
                String sig = Signatures.of(m);
                if (!removedMethods.contains(sig) && !removedClinits.contains(sig)) direct.add(m);
            }
            List<Method> virtual = new ArrayList<>();
            for (Method m : cls.getVirtualMethods()) {
                if (!removedMethods.contains(Signatures.of(m))) virtual.add(m);
            }
            classes.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                    cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(),
                    staticFields, cls.getInstanceFields(), direct, virtual));
        }
        ImmutableDexFile result = new ImmutableDexFile(rewritten.getOpcodes(), classes);
        int edits = removedMethods.size() + removedFields.size() + removedClinits.size();
        List<String> notes = new ArrayList<>();
        notes.add("unreferenced pure string decryptors removed: " + removedMethods.size());
        if (!removedFields.isEmpty()) notes.add("unreferenced decryptor static array tables removed: " + removedFields.size());
        return new Result(result, new PassResult(edits, notes));
    }

    private static boolean isSupportedArrayType(String type) {
        return type.equals("[Ljava/lang/String;")
                || type.equals("[B") || type.equals("[C")
                || type.equals("[S") || type.equals("[I") || type.equals("[Z");
    }

    private static boolean clinitOnlyInitializesFields(Method clinit, Set<String> deadFields) {
        if (clinit.getImplementation() == null || !clinit.getImplementation().getTryBlocks().isEmpty()) return false;
        for (Instruction insn : clinit.getImplementation().getInstructions()) {
            Opcode op = insn.getOpcode();
            if (op == Opcode.RETURN_VOID || op == Opcode.NOP || op == Opcode.FILL_ARRAY_DATA
                    || op == Opcode.ARRAY_PAYLOAD || op == Opcode.APUT_OBJECT || op == Opcode.APUT_BYTE
                    || op == Opcode.APUT_CHAR || op == Opcode.APUT_SHORT || op == Opcode.APUT || op == Opcode.APUT_BOOLEAN
                    || (op.name.startsWith("const") && op != Opcode.CONST_CLASS) || CodeGraph.isMove(op)) {
                continue;
            }
            if (op == Opcode.NEW_ARRAY
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof TypeReference tr
                    && isSupportedArrayType(tr.getType())) {
                continue;
            }
            if ((op == Opcode.SPUT_OBJECT || op == Opcode.SGET_OBJECT)
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof FieldReference fr
                    && deadFields.contains(Signatures.of(fr))) {
                continue;
            }
            return false;
        }
        return true;
    }

    private static String subsig(MethodReference m) {
        return m.getName() + Signatures.proto(m);
    }

    public static final class Provider implements TransformerProvider {
        @Override public String id() { return "strings.eval"; }
        @Override public String description() {
            return "Evaluate pure static string decryptors via a bounded Dalvik micro-interpreter";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly("removeDecryptedCalls", "assumeClosedWorld");
            return new PureStringDecryptTransformer(
                    options.bool("removeDecryptedCalls", true),
                    options.bool("assumeClosedWorld", false));
        }
    }
}
