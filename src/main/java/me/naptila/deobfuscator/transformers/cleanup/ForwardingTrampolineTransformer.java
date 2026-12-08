package me.naptila.deobfuscator.transformers.cleanup;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexFinalizer;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.DynamicMethodAccess;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.MethodFingerprint;
import me.naptila.deobfuscator.dex.MethodReferences;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.dex.TransformationEvidence;
import me.naptila.deobfuscator.transform.TransformerProvider;
import me.naptila.deobfuscator.transformers.np.support.ProxyAccess;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;

/**
 * Generic forwarding-trampoline inliner and dead-trampoline pruner.
 * Inlines pure static 1-call forwarding wrappers (e.g., Obfuscapk CallIndirection) when class
 * initialization and target visibility are preserved, then removes unreferenced inlined trampolines.
 */
public final class ForwardingTrampolineTransformer implements DexPass, DexFinalizer {
    private static final int MAX_CANDIDATE_INSNS = 48;

    private record Trampoline(Method method, Opcode invokeOp, MethodReference target) {}

    private final boolean assumeClosedWorld;
    private DexContext dex;
    private Map<String, Trampoline> trampolines = Map.of();

    public ForwardingTrampolineTransformer(boolean assumeClosedWorld) {
        this.assumeClosedWorld = assumeClosedWorld;
    }

    @Override
    public String id() {
        return "dex.inline-trampolines";
    }

    @Override
    public Phase phase() {
        return Phase.REMOVE_DEFINITIONS;
    }

    @Override
    public void prepare(DexContext dex) {
        this.dex = dex;
        Set<String> existingEvidence = new HashSet<>();
        for (var c : dex.evidence().snapshot().candidates()) existingEvidence.add(c.method());

        Map<String, Trampoline> found = new HashMap<>();
        ControlFlowSimplifyTransformer cfgSimplify = new ControlFlowSimplifyTransformer();
        for (Method method : dex.methods().values()) {
            if (!isCandidateHeader(method)) continue;
            String sig = Signatures.of(method);
            if (existingEvidence.contains(sig)) continue;
            int insnCount = 0;
            for (Instruction ignored : method.getImplementation().getInstructions()) {
                if (++insnCount > MAX_CANDIDATE_INSNS) break;
            }
            if (insnCount > MAX_CANDIDATE_INSNS) continue;
            Trampoline t = extractTrampoline(method, method);
            if (t == null && insnCount > 3) {
                MethodContext scratch = new MethodContext(method);
                for (int r = 0; r < 4; r++) {
                    if (cfgSimplify.run(scratch).edits() == 0) break;
                }
                t = extractTrampoline(method, scratch.finish());
            }
            if (t != null) {
                found.put(sig, t);
            }
        }
        // Transitively resolve multi-hop static trampoline chains (A -> B -> Target) whenever A can
        // legally inline B, so cross-class callers see the final accessible target on the first pass.
        for (int round = 0; round < 8; round++) {
            boolean changed = false;
            for (var entry : new ArrayList<>(found.entrySet())) {
                Trampoline t = entry.getValue();
                if (t.invokeOp() != Opcode.INVOKE_STATIC && t.invokeOp() != Opcode.INVOKE_STATIC_RANGE) continue;
                String nextSig = Signatures.of(t.target());
                Trampoline next = found.get(nextSig);
                if (next == null || nextSig.equals(entry.getKey())) continue;
                if (Signatures.of(next.target()).equals(entry.getKey())) continue;
                if (!canInline(t.method().getDefiningClass(), next)) continue;
                found.put(entry.getKey(), new Trampoline(t.method(), next.invokeOp(), next.target()));
                changed = true;
            }
            if (!changed) break;
        }
        for (var entry : found.entrySet()) {
            Trampoline t = entry.getValue();
            dex.evidence().register(dex, t.method(), id(), "dex.forwarding-trampoline.v1",
                    List.of("target=" + Signatures.of(t.target()), "invokeOp=" + t.invokeOp().name));
        }
        this.trampolines = found;
    }

    @Override
    public PassResult run(MethodContext context) {
        if (trampolines.isEmpty()) return PassResult.unchanged();
        CodeGraph graph = context.graph();
        String callerSig = Signatures.of(context.original());
        String callerClass = context.original().getDefiningClass();
        int invocation = context.nextInvocation(id());
        List<Edits.Edit> edits = new ArrayList<>();

        for (int i = 0; i < graph.size(); i++) {
            Instruction insn = graph.at(i);
            Opcode op = insn.getOpcode();
            if (!CodeGraph.isStaticInvoke(op)) continue;
            if (!(insn instanceof ReferenceInstruction ref) || !(ref.getReference() instanceof MethodReference called)) {
                continue;
            }
            String calledSig = Signatures.of(called);
            Trampoline t = trampolines.get(calledSig);
            if (t == null || calledSig.equals(callerSig)) continue;
            if (!canInline(callerClass, t)) continue;
            BuilderInstruction replacement = rewriteInvoke(op, insn, t);
            if (replacement == null) continue;
            edits.add(new Edits.Edit(i, false, List.of(replacement)));
            context.recordReplacement(id(), calledSig, invocation, i, graph.address(i));
        }

        if (edits.isEmpty()) return PassResult.unchanged();
        Edits.apply(context.code(), edits);
        return new PassResult(edits.size(), List.of("forwarding trampolines inlined: " + edits.size()));
    }

    @Override
    public Result finish(DexContext original, DexFile rewritten) {
        if (trampolines.isEmpty()) return new Result(rewritten, PassResult.unchanged());
        TransformationEvidence.Snapshot snap = original.evidence().snapshot();
        Set<String> inlined = new TreeSet<>();
        for (var rep : snap.replacements()) {
            if (rep.producer().equals(id())) inlined.add(rep.target());
        }
        if (inlined.isEmpty()) return new Result(rewritten, PassResult.unchanged());

        DexContext output = new DexContext(rewritten);
        MethodReferences references = new MethodReferences(output);

        Map<String, Set<String>> edges = new HashMap<>();
        for (String sig : inlined) edges.put(sig, new TreeSet<>());

        Set<String> roots = new TreeSet<>();
        Map<String, List<String>> reasons = new HashMap<>();
        for (String sig : inlined) {
            reasons.put(sig, new ArrayList<>());
            Method m = output.methods().get(sig);
            if (m == null) {
                roots.add(sig);
                continue;
            }
            boolean isPrivate = AccessFlags.PRIVATE.isSet(m.getAccessFlags());
            if (!isPrivate && !assumeClosedWorld) {
                reasons.get(sig).add("NON_PRIVATE_WITHOUT_CLOSED_WORLD");
                roots.add(sig);
            }
        }

        Map<String, List<String>> bySubsig = new HashMap<>();
        for (String sig : inlined) {
            Method m = output.methods().get(sig);
            if (m != null) bySubsig.computeIfAbsent(subsig(m), k -> new ArrayList<>()).add(sig);
        }
        for (var use : references.uses()) {
            for (String sig : bySubsig.getOrDefault(subsig(use.method()), List.of())) {
                Method candidate = output.methods().get(sig);
                if (candidate == null || !MethodReferences.mayResolveTo(output, use.method(), candidate)) continue;
                if (use.directCall() && inlined.contains(use.source())) {
                    edges.get(use.source()).add(sig);
                } else {
                    roots.add(sig);
                    reasons.get(sig).add("REFERENCED_BY_RETAINED_METHOD");
                }
            }
        }

        // Greatest-fixpoint refinement: dead trampolines cannot execute reflective calls, so check
        // dynamic access only from surviving methods; if any candidate becomes live, re-propagate.
        Set<String> live = new TreeSet<>(roots);
        while (true) {
            ArrayDeque<String> work = new ArrayDeque<>(live);
            while (!work.isEmpty()) {
                for (String target : edges.getOrDefault(work.removeFirst(), Set.of())) {
                    if (live.add(target)) {
                        reasons.get(target).add("REACHABLE_FROM_RETAINED_TRAMPOLINE");
                        work.add(target);
                    }
                }
            }
            Set<String> dead = new TreeSet<>(inlined);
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

        Set<String> removed = new TreeSet<>();
        for (String sig : inlined) {
            Method m = output.methods().get(sig);
            if (m == null) continue;
            if (!live.contains(sig)) {
                removed.add(sig);
                reasons.get(sig).add("UNREFERENCED_INLINED_TRAMPOLINE");
                original.evidence().decide(new TransformationEvidence.Decision(
                        sig, "deleted", MethodFingerprint.of(output, m), reasons.get(sig), List.of()));
            } else {
                original.evidence().decide(new TransformationEvidence.Decision(
                        sig, "retained", MethodFingerprint.of(output, m), reasons.get(sig), List.of()));
            }
        }
        if (removed.isEmpty()) return new Result(rewritten, PassResult.unchanged());

        List<ClassDef> classes = new ArrayList<>();
        for (ClassDef cls : rewritten.getClasses()) {
            List<Method> direct = new ArrayList<>();
            List<Method> virtual = new ArrayList<>();
            for (Method m : cls.getDirectMethods()) {
                if (!removed.contains(Signatures.of(m))) direct.add(m);
            }
            for (Method m : cls.getVirtualMethods()) {
                if (!removed.contains(Signatures.of(m))) virtual.add(m);
            }
            classes.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                    cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(),
                    cls.getStaticFields(), cls.getInstanceFields(), direct, virtual));
        }
        ImmutableDexFile result = new ImmutableDexFile(rewritten.getOpcodes(), classes);

        // Postcondition: zero dangling references to removed trampolines.
        MethodReferences finalRefs = new MethodReferences(new DexContext(result));
        for (var use : finalRefs.uses()) {
            for (String sig : bySubsig.getOrDefault(subsig(use.method()), List.of())) {
                if (removed.contains(sig) && MethodReferences.mayResolveTo(output, use.method(), output.methods().get(sig))) {
                    throw new IllegalStateException("Dangling trampoline reference: " + sig);
                }
            }
        }
        return new Result(result, new PassResult(removed.size(),
                List.of("inlined forwarding trampolines removed: " + removed.size())));
    }

    private boolean canInline(String callerClass, Trampoline t) {
        String trampOwner = t.method().getDefiningClass();
        if (!trampOwner.equals(callerClass) && !ProxyAccess.initializationSafe(dex, trampOwner, callerClass)) {
            return false;
        }
        Opcode op = t.invokeOp();
        MethodReference target = t.target();
        String targetOwner = target.getDefiningClass();
        if (op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_DIRECT_RANGE) {
            return callerClass.equals(targetOwner);
        }
        if (callerClass.equals(trampOwner)) {
            // Same defining class as trampoline: identical package/class/superclass visibility.
            return true;
        }
        Method defined = dex.methods().get(Signatures.of(target));
        if (defined == null) return false;
        int flags = defined.getAccessFlags();
        if (AccessFlags.PRIVATE.isSet(flags)) return callerClass.equals(targetOwner);
        if (AccessFlags.PUBLIC.isSet(flags)) {
            ClassDef cls = dex.classes().get(targetOwner);
            return cls != null && (AccessFlags.PUBLIC.isSet(cls.getAccessFlags())
                    || samePackage(callerClass, targetOwner));
        }
        return !AccessFlags.PROTECTED.isSet(flags) && samePackage(callerClass, targetOwner);
    }

    private static BuilderInstruction rewriteInvoke(Opcode callSiteOp, Instruction callSite, Trampoline t) {
        if (callSiteOp == Opcode.INVOKE_STATIC && callSite instanceof FiveRegisterInstruction f) {
            Opcode targetOp = toFiveReg(t.invokeOp());
            if (targetOp == null) return null;
            return new BuilderInstruction35c(targetOp, f.getRegisterCount(),
                    f.getRegisterC(), f.getRegisterD(), f.getRegisterE(), f.getRegisterF(), f.getRegisterG(), t.target());
        }
        if (callSiteOp == Opcode.INVOKE_STATIC_RANGE && callSite instanceof RegisterRangeInstruction r) {
            Opcode targetOp = toRange(t.invokeOp());
            if (targetOp == null) return null;
            return new BuilderInstruction3rc(targetOp, r.getStartRegister(), r.getRegisterCount(), t.target());
        }
        return null;
    }

    private static Opcode toFiveReg(Opcode op) {
        return switch (op) {
            case INVOKE_STATIC, INVOKE_STATIC_RANGE -> Opcode.INVOKE_STATIC;
            case INVOKE_VIRTUAL, INVOKE_VIRTUAL_RANGE -> Opcode.INVOKE_VIRTUAL;
            case INVOKE_DIRECT, INVOKE_DIRECT_RANGE -> Opcode.INVOKE_DIRECT;
            case INVOKE_INTERFACE, INVOKE_INTERFACE_RANGE -> Opcode.INVOKE_INTERFACE;
            default -> null;
        };
    }

    private static Opcode toRange(Opcode op) {
        return switch (op) {
            case INVOKE_STATIC, INVOKE_STATIC_RANGE -> Opcode.INVOKE_STATIC_RANGE;
            case INVOKE_VIRTUAL, INVOKE_VIRTUAL_RANGE -> Opcode.INVOKE_VIRTUAL_RANGE;
            case INVOKE_DIRECT, INVOKE_DIRECT_RANGE -> Opcode.INVOKE_DIRECT_RANGE;
            case INVOKE_INTERFACE, INVOKE_INTERFACE_RANGE -> Opcode.INVOKE_INTERFACE_RANGE;
            default -> null;
        };
    }

    private static boolean isCandidateHeader(Method method) {
        if (method.getImplementation() == null) return false;
        int flags = method.getAccessFlags();
        if (!AccessFlags.STATIC.isSet(flags) || AccessFlags.NATIVE.isSet(flags) || AccessFlags.ABSTRACT.isSet(flags)) {
            return false;
        }
        String name = method.getName();
        return !name.equals("<clinit>") && !name.equals("<init>");
    }

    private static Trampoline extractTrampoline(Method original, Method body) {
        var impl = body.getImplementation();
        if (impl == null || !impl.getTryBlocks().isEmpty()) return null;
        List<Instruction> insns = new ArrayList<>();
        impl.getInstructions().forEach(insns::add);
        String retType = original.getReturnType();
        if (retType.equals("V")) {
            if (insns.size() != 2 || insns.get(1).getOpcode() != Opcode.RETURN_VOID) return null;
        } else {
            if (insns.size() != 3) return null;
            Opcode mr = insns.get(1).getOpcode();
            Opcode ret = insns.get(2).getOpcode();
            boolean ok = switch (retType) {
                case "J", "D" -> mr == Opcode.MOVE_RESULT_WIDE && ret == Opcode.RETURN_WIDE;
                default -> (retType.startsWith("L") || retType.startsWith("["))
                        ? mr == Opcode.MOVE_RESULT_OBJECT && ret == Opcode.RETURN_OBJECT
                        : mr == Opcode.MOVE_RESULT && ret == Opcode.RETURN;
            };
            if (!ok) return null;
            if (((OneRegisterInstruction) insns.get(1)).getRegisterA()
                    != ((OneRegisterInstruction) insns.get(2)).getRegisterA()) return null;
        }

        Instruction invoke = insns.get(0);
        Opcode op = invoke.getOpcode();
        if (toFiveReg(op) == null) return null;
        if (!(invoke instanceof ReferenceInstruction ref) || !(ref.getReference() instanceof MethodReference target)) {
            return null;
        }
        if (target.getName().equals("<init>") || target.getName().equals("<clinit>")) return null;
        if (Signatures.of(target).equals(Signatures.of(original))) return null;
        if (!target.getReturnType().equals(retType)) return null;

        boolean targetStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE;
        var origParams = original.getParameterTypes();
        var targetParams = target.getParameterTypes();
        if (targetStatic) {
            if (origParams.size() != targetParams.size()) return null;
            for (int k = 0; k < origParams.size(); k++) {
                if (!origParams.get(k).toString().equals(targetParams.get(k).toString())) return null;
            }
        } else {
            if (origParams.size() != targetParams.size() + 1) return null;
            if (!origParams.get(0).toString().equals(target.getDefiningClass())) return null;
            for (int k = 0; k < targetParams.size(); k++) {
                if (!origParams.get(k + 1).toString().equals(targetParams.get(k).toString())) return null;
            }
        }

        int inSlots = 0;
        for (CharSequence p : origParams) {
            String s = p.toString();
            inSlots += (s.equals("J") || s.equals("D")) ? 2 : 1;
        }
        int inStart = impl.getRegisterCount() - inSlots;
        int[] argRegs = ConstantEvaluator.arguments(invoke);
        if (argRegs.length != inSlots) return null;
        for (int k = 0; k < inSlots; k++) {
            if (argRegs[k] != inStart + k) return null;
        }
        return new Trampoline(original, op, target);
    }

    private static boolean samePackage(String a, String b) {
        int ia = a.lastIndexOf('/');
        int ib = b.lastIndexOf('/');
        return ia == ib && (ia < 0 || a.regionMatches(0, b, 0, ia));
    }

    private static String subsig(MethodReference m) {
        return m.getName() + Signatures.proto(m);
    }

    public static final class Provider implements TransformerProvider {
        @Override public String id() { return "dex.inline-trampolines"; }
        @Override public String description() {
            return "Inline pure static forwarding trampolines and prune unreferenced inlined definitions";
        }
        @Override public DexPass create(TransformerOptions options) {
            options.requireOnly("assumeClosedWorld");
            return new ForwardingTrampolineTransformer(options.bool("assumeClosedWorld"));
        }
    }
}
