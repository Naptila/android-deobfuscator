package me.naptila.deobfuscator.transformers.np.reflection;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.LibraryTypes;
import me.naptila.deobfuscator.dex.MemberResolver;
import me.naptila.deobfuscator.dex.MethodReferences;
import me.naptila.deobfuscator.dex.Signatures;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.AnnotationVisibility;
import org.jf.dexlib2.iface.Annotation;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Closed-world roots: all application methods and all initializers; only NP-reachable static helpers may be dormant. */
final class ReflectionReachability {
    private static final Set<String> SIGNATURE_ANNOTATIONS = Set.of(
            "Ldalvik/annotation/Throws;",
            "Ldalvik/annotation/Signature;");

    private ReflectionReachability() {}

    static Set<String> dormant(DexContext original, DexContext output, ReflectionModel model) {
        Map<String, List<MethodReferences.Use>> originalEdges = edges(new MethodReferences(original));
        MemberResolver resolver = new MemberResolver(original, new LibraryTypes(List.of()));
        Set<String> runtime = new HashSet<>();
        ArrayDeque<String> work = new ArrayDeque<>(model.dispatchers.keySet());
        while (!work.isEmpty()) {
            String next = work.removeFirst();
            var method = original.methods().get(next);
            if (method == null || !AccessFlags.STATIC.isSet(method.getAccessFlags()) || !runtime.add(next)) continue;
            for (MethodReferences.Use use : originalEdges.getOrDefault(next, List.of())) {
                String target = Signatures.of(use.method());
                work.add(target);
                // NP dispatchers can name inherited static helpers through a subclass; keep the declaring method too.
                var resolved = resolver.resolve(use.method());
                if (resolved != null && original.classes().containsKey(resolved.owner())) {
                    work.add(resolved.owner() + target.substring(target.indexOf("->")));
                }
            }
        }

        // NP helper containers also carry unused alternative wrappers. Under the explicit closed-world
        // contract these static siblings have no external entry points; constructors, annotations, native
        // methods, and restored target classes remain roots.
        Set<String> owners = new HashSet<>();
        Set<String> targetOwners = new HashSet<>();
        for (String sig : runtime) owners.add(original.methods().get(sig).getDefiningClass());
        for (var entries : model.dispatchers.values()) {
            for (var entry : entries.values()) {
                var member = entry.target().member();
                if (member instanceof MethodReference m) targetOwners.add(m.getDefiningClass());
                if (member instanceof FieldReference f) targetOwners.add(f.getDefiningClass());
            }
        }
        for (String owner : owners) {
            var cls = original.classes().get(owner);
            if (cls == null
                    || targetOwners.contains(owner)
                    || !"Ljava/lang/Object;".equals(cls.getSuperclass())
                    || !cls.getInterfaces().isEmpty()
                    || entryAnnotations(cls.getAnnotations())
                    || cls.getInstanceFields().iterator().hasNext()) {
                continue;
            }
            for (var method : cls.getMethods()) {
                if (AccessFlags.STATIC.isSet(method.getAccessFlags())
                        && !entryAnnotations(method.getAnnotations())
                        && !method.getName().equals("main")) {
                    runtime.add(Signatures.of(method));
                }
            }
        }

        MethodReferences references = new MethodReferences(output);
        Map<String, List<MethodReferences.Use>> edges = edges(references);
        Set<String> active = new HashSet<>();
        for (var method : output.methods().values()) {
            String sig = Signatures.of(method);
            if (!runtime.contains(sig)
                    || method.getName().equals("<clinit>")
                    || method.getName().equals("main")
                    || AccessFlags.NATIVE.isSet(method.getAccessFlags())
                    || entryAnnotations(method.getAnnotations())
                    || method.getParameters().stream().anyMatch(param -> entryAnnotations(param.getAnnotations()))) {
                work.add(sig);
            }
        }
        // Metadata and method handles can expose a helper without an ordinary invoke instruction.
        for (MethodReferences.Use use : references.uses()) {
            if (!use.directCall() || !output.methods().containsKey(use.source())) {
                work.add(Signatures.of(use.method()));
            }
        }
        while (!work.isEmpty()) {
            String next = work.removeFirst();
            if (!active.add(next)) continue;
            for (MethodReferences.Use use : edges.getOrDefault(next, List.of())) {
                String target = Signatures.of(use.method());
                work.add(target);
                if (!output.methods().containsKey(target)) {
                    for (String candidate : runtime) {
                        var method = output.methods().get(candidate);
                        if (method != null && MethodReferences.mayResolveTo(output, use.method(), method)) {
                            work.add(candidate);
                        }
                    }
                }
            }
        }
        runtime.removeAll(active);
        return Set.copyOf(runtime);
    }

    private static boolean entryAnnotations(Iterable<? extends Annotation> annotations) {
        for (Annotation annotation : annotations) {
            boolean signatureMetadata = annotation.getVisibility() == AnnotationVisibility.SYSTEM
                    && SIGNATURE_ANNOTATIONS.contains(annotation.getType());
            if (!signatureMetadata) return true;
        }
        return false;
    }

    private static Map<String, List<MethodReferences.Use>> edges(MethodReferences references) {
        Map<String, List<MethodReferences.Use>> result = new HashMap<>();
        for (MethodReferences.Use use : references.uses()) {
            result.computeIfAbsent(use.source(), unused -> new ArrayList<>()).add(use);
        }
        return result;
    }
}
