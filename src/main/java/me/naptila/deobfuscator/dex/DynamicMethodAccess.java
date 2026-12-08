package me.naptila.deobfuscator.dex;

import java.util.*;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Unresolved dynamic method access blocks definition removal, including in closed-world mode. */
public final class DynamicMethodAccess {
    private DynamicMethodAccess() {}
    public static List<String> hazards(DexContext dex, MethodReferences references) {
        Set<String> hazards = new TreeSet<>();
        for (var m : dex.methods().values()) if (AccessFlags.NATIVE.isSet(m.getAccessFlags())) hazards.add("native:" + Signatures.of(m));
        for (var use : references.uses()) if (dynamic(use.method())) hazards.add(use.source() + " -> " + Signatures.of(use.method()));
        return List.copyOf(hazards);
    }

    public static boolean mayDynamicallyTarget(DexContext dex, MethodReferences references, Method candidate) {
        return mayDynamicallyTarget(dex, references, candidate, Set.of());
    }

    /**
     * Finer-grained check for a specific candidate method: returns false only when no native code,
     * dynamic classloader, bulk method enumeration, or unresolved/matching reflective lookup exists
     * outside {@code ignoredSources}.
     */
    public static boolean mayDynamicallyTarget(DexContext dex, MethodReferences references,
                                               Method candidate, Set<String> ignoredSources) {
        if (references.strings().contains(candidate.getName())) return true;
        for (var m : dex.methods().values()) {
            if (!ignoredSources.contains(Signatures.of(m)) && AccessFlags.NATIVE.isSet(m.getAccessFlags())) return true;
        }
        Set<String> checkedSources = new HashSet<>();
        for (var use : references.uses()) {
            if (ignoredSources.contains(use.source())) continue;
            MethodReference m = use.method();
            if (!dynamic(m)) continue;
            String owner = m.getDefiningClass();
            String name = m.getName();
            // Bulk enumeration, native loaders, MethodHandles, ClassLoaders, or unknown APIs cannot be excluded.
            if (owner.startsWith("Ljava/lang/invoke/MethodHandle")
                    || owner.startsWith("Ldalvik/system/")
                    || owner.equals("Ljava/lang/ClassLoader;")
                    || owner.equals("Ljava/lang/System;")
                    || owner.equals("Ljava/lang/Runtime;")) {
                return true;
            }
            if (owner.equals("Ljava/lang/Class;")) {
                if (name.equals("getDeclaredMethods") || name.equals("getMethods") || name.equals("getEnclosingMethod")) {
                    return true;
                }
                if (name.equals("getDeclaredMethod") || name.equals("getMethod")) {
                    if (!checkedSources.add(use.source())) continue;
                    Method caller = dex.methods().get(use.source());
                    if (caller == null || caller.getImplementation() == null) return true;
                    if (!allNamedLookupsDisjoint(caller, candidate.getName())) return true;
                }
                // Class.forName / getDeclaredConstructor / getConstructor do not look up static methods by name.
            }
            // Method.invoke / Constructor.newInstance only execute handles obtained from lookup calls above.
        }
        return false;
    }

    /**
     * Conservative reflective field lookup check: returns false only when no native code,
     * dynamic classloader, bulk field enumeration, or unresolved/matching reflective field lookup
     * exists outside {@code ignoredSources}.
     */
    public static boolean mayDynamicallyTargetField(DexContext dex, MethodReferences references,
                                                    Field candidate, Set<String> ignoredSources) {
        for (var m : dex.methods().values()) {
            if (!ignoredSources.contains(Signatures.of(m)) && AccessFlags.NATIVE.isSet(m.getAccessFlags())) return true;
        }
        Set<String> checkedSources = new HashSet<>();
        for (var use : references.uses()) {
            if (ignoredSources.contains(use.source())) continue;
            MethodReference m = use.method();
            String owner = m.getDefiningClass();
            String name = m.getName();
            if (owner.startsWith("Ljava/lang/invoke/MethodHandle")
                    || owner.startsWith("Ldalvik/system/")
                    || (owner.equals("Ljava/lang/ClassLoader;") && (name.contains("Class") || name.equals("<init>")))
                    || ((owner.equals("Ljava/lang/System;") || owner.equals("Ljava/lang/Runtime;")) && name.startsWith("load"))) {
                return true;
            }
            if (owner.equals("Ljava/lang/Class;")) {
                if (name.equals("getDeclaredFields") || name.equals("getFields")) return true;
                if (name.equals("getDeclaredField") || name.equals("getField")) {
                    if (!checkedSources.add(use.source())) continue;
                    Method caller = dex.methods().get(use.source());
                    if (caller == null || caller.getImplementation() == null) return true;
                    if (!allNamedLookupsDisjoint(caller, candidate.getName(), "getDeclaredField", "getField")) return true;
                }
            }
        }
        return false;
    }

    private static boolean allNamedLookupsDisjoint(Method caller, String candidateName) {
        return allNamedLookupsDisjoint(caller, candidateName, "getDeclaredMethod", "getMethod");
    }

    private static boolean allNamedLookupsDisjoint(Method caller, String candidateName, String declaredName, String publicName) {
        CodeGraph graph = new CodeGraph(caller.getImplementation());
        ConstantAnalysis constants = ConstantAnalysis.withExceptionLocals(graph);
        for (int i = 0; i < graph.size(); i++) {
            Instruction insn = graph.at(i);
            if (!(insn instanceof ReferenceInstruction ref) || !(ref.getReference() instanceof MethodReference m)) continue;
            if (!m.getDefiningClass().equals("Ljava/lang/Class;")) continue;
            if (!m.getName().equals(declaredName) && !m.getName().equals(publicName)) continue;
            int[] args = ConstantEvaluator.arguments(insn);
            Constants state = constants.before(i);
            if (args.length < 2 || state == null) return false;
            Object nameArg = state.get(args[1]);
            if (!(nameArg instanceof String lookedUp) || lookedUp.equals(candidateName)) return false;
        }
        return true;
    }

    private static boolean dynamic(MethodReference m) {
        String owner = m.getDefiningClass(), name = m.getName();
        return (owner.equals("Ljava/lang/Class;") && (name.startsWith("getDeclaredMethod") || name.startsWith("getMethod")
                || name.startsWith("getDeclaredConstructor") || name.startsWith("getConstructor") || name.equals("getEnclosingMethod") || name.equals("forName")))
                || owner.equals("Ljava/lang/reflect/Method;") || owner.equals("Ljava/lang/reflect/Constructor;")
                || owner.startsWith("Ljava/lang/invoke/MethodHandle")
                || owner.startsWith("Ldalvik/system/")
                || (owner.equals("Ljava/lang/ClassLoader;") && (name.contains("Class") || name.equals("<init>")))
                || ((owner.equals("Ljava/lang/System;") || owner.equals("Ljava/lang/Runtime;")) && name.startsWith("load"));
    }
}
