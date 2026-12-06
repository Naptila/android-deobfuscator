package me.naptila.deobfuscator.dex;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.core.Pipeline;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;

public final class DexEngine {
    public record MethodReport(String method, int edits, boolean converged, boolean rolledBack,
                               List<Pipeline.Step> steps, String error) {
        public MethodReport { steps = List.copyOf(steps); }
    }

    public record DexStep(String pass, PassResult result) {}

    public record Result(DexFile dex, List<MethodReport> methods, List<DexStep> dexSteps,
                         TransformationEvidence.Snapshot evidence) {
        public Result {
            methods = List.copyOf(methods);
            dexSteps = List.copyOf(dexSteps);
        }
        public long changedMethods() { return methods.stream().filter(m -> m.edits() > 0).count(); }
        public long failedMethods() { return methods.stream().filter(MethodReport::rolledBack).count(); }
        public long dexEdits() { return dexSteps.stream().mapToLong(s -> s.result().edits()).sum(); }
    }

    private final Pipeline<MethodContext> pipeline;
    private final List<DexPass> passes;

    public DexEngine(List<? extends DexPass> passes, int maxRounds) {
        this.passes = List.copyOf(passes);
        this.pipeline = new Pipeline<>(passes, maxRounds);
    }

    public Result transform(DexFile dex) {
        DexContext context = new DexContext(dex);
        for (DexPass pass : passes) {
            try {
                pass.prepare(context);
            } catch (RuntimeException error) {
                throw new IllegalStateException("Preparation failed in " + pass.id() + ": " + error.getMessage(), error);
            }
        }
        List<ClassDef> classes = new ArrayList<>();
        List<MethodReport> reports = new ArrayList<>();
        for (ClassDef cls : context.classes().values()) {
            List<Method> direct = transformMethods(context, cls.getDirectMethods(), reports);
            List<Method> virtual = transformMethods(context, cls.getVirtualMethods(), reports);
            classes.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(),
                    cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(),
                    cls.getStaticFields(), cls.getInstanceFields(), direct, virtual));
        }
        DexFile output = new ImmutableDexFile(dex.getOpcodes(), classes);
        List<DexStep> finalSteps = new ArrayList<>();
        List<DexPass> finalizers = passes.stream()
                .filter(p -> p instanceof DexFinalizer)
                .sorted(Comparator.comparing(p -> ((DexFinalizer) p).phase()))
                .toList();
        for (DexPass pass : finalizers) {
            DexFinalizer finalizer = (DexFinalizer) pass;
            if (finalizer.requiresCompleteMethods() && reports.stream().anyMatch(r -> r.rolledBack() || !r.converged())) {
                finalSteps.add(new DexStep(pass.id(), PassResult.skipped("DEX finalization retained: incomplete method transactions")));
                continue;
            }
            try {
                var result = finalizer.finish(context, output);
                DexFile candidate = ImmutableDexFile.of(result.dex());
                CodeGraph.validateAll(candidate);
                output = candidate;
                finalSteps.add(new DexStep(pass.id(), result.result()));
            } catch (RuntimeException error) {
                throw new IllegalStateException("Finalization failed in " + pass.id() + ": " + error.getMessage(), error);
            }
        }
        return new Result(output, reports, finalSteps, context.evidence().snapshot());
    }

    private List<Method> transformMethods(DexContext dex, Iterable<? extends Method> methods, List<MethodReport> reports) {
        List<Method> output = new ArrayList<>();
        for (Method method : methods) {
            if (method.getImplementation() == null) {
                output.add(method);
                continue;
            }
            try {
                MethodContext context = new MethodContext(dex, method);
                Pipeline.Result result = pipeline.run(context);
                Method rewritten = context.finish();
                new CodeGraph(rewritten.getImplementation());
                if (result.converged()) dex.evidence().commit(dex, rewritten, context.replacements());
                else dex.evidence().incomplete(context.name());
                output.add(rewritten);
                reports.add(new MethodReport(context.name(), result.edits(), result.converged(), false, result.steps(), null));
            } catch (RuntimeException error) {
                String signature = Signatures.of(method);
                dex.evidence().incomplete(signature);
                output.add(method);
                reports.add(new MethodReport(signature, 0, false, true, List.of(),
                        error.getClass().getSimpleName() + ": " + error.getMessage()));
            }
        }
        return output;
    }
}
