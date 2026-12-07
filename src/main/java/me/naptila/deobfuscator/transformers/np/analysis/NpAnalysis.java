package me.naptila.deobfuscator.transformers.np.analysis;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.methodhiding.NpArrayGetters;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.value.IntEncodedValue;

public final class NpAnalysis {
    final NpModel model;
    private final int rejectedFields;
    private NpModel closedWorldModel;
    private final Map<AssumedKey, NpModel> assumedModels = new HashMap<>();

    private record Fields(Map<String, Integer> values, int rejected) {}
    private record AssumedKey(boolean closedWorld, Set<String> tables) {}

    private NpAnalysis(DexContext dex) {
        NpHelpers helpers = new NpHelpers(dex);
        Fields verified = verifyFields(dex, helpers);
        for (int round = 0; round < 3 && NpHelperNormalization.expand(dex, new NpModel(helpers, verified.values(), Map.of())); round++) {
            verified = verifyFields(dex, helpers);
        }
        this.rejectedFields = verified.rejected();
        NpModel bootstrap = new NpModel(helpers, verified.values(), Map.of());
        this.model = withStringGetters(dex, new NpModel(helpers, verified.values(),
                NpArrays.discover(dex, bootstrap, Map.of(), Set.of())));
    }

    public NpModel model() { return model; }
    public int stableIntegerFields() { return model.fields.size(); }
    public int rejectedIntegerFields() { return rejectedFields; }
    public int shortArrays() { return model.arrays.size(); }
    public int hashHelpers() { return model.helpers.hashes.size(); }
    public int stringHelpers() { return model.helpers.decoders.size(); }

    public static NpAnalysis of(DexContext context) {
        return context.analysis(NpAnalysis.class, NpAnalysis::new);
    }

    public static NpModel model(DexContext context, boolean closedWorld) {
        NpAnalysis analysis = of(context);
        return closedWorld ? analysis.closedWorld(context) : analysis.model;
    }

    private synchronized NpModel closedWorld(DexContext dex) {
        if (closedWorldModel == null) {
            Map<String, String> getters = NpArrayGetters.discover(dex, model);
            Map<String, List<Short>> arrays = NpArrays.discover(dex, model, getters, Set.of());
            closedWorldModel = withStringGetters(dex, new NpModel(model.helpers, model.fields, arrays, getters));
        }
        return closedWorldModel;
    }

    public static NpModel withAssumedTables(DexContext dex, NpModel base, Set<String> assumed) {
        if (assumed.isEmpty()) return base;
        NpAnalysis analysis = of(dex);
        if (base == analysis.model || base == analysis.closedWorldModel) {
            return analysis.cachedAssumed(dex, base, base == analysis.closedWorldModel, Set.copyOf(assumed));
        }
        return buildAssumed(dex, base, assumed);
    }

    private synchronized NpModel cachedAssumed(DexContext dex, NpModel base, boolean closedWorld, Set<String> assumed) {
        return assumedModels.computeIfAbsent(new AssumedKey(closedWorld, assumed), unused -> buildAssumed(dex, base, assumed));
    }

    private static NpModel buildAssumed(DexContext dex, NpModel base, Set<String> assumed) {
        Map<String, String> getters = new HashMap<>(base.arrayGetters);
        getters.putAll(NpArrayGetters.discover(dex, base, assumed));
        Map<String, List<Short>> arrays = new HashMap<>(base.arrays);
        arrays.putAll(NpArrays.discover(dex, base, getters, assumed));
        return withStringGetters(dex, new NpModel(base.helpers, base.fields, arrays, getters, base.stringGetters));
    }

    private static NpModel withStringGetters(DexContext dex, NpModel base) {
        var proxies = NpArrayGetters.stringProxies(dex, base);
        var trial = new NpModel(base.helpers, base.fields, base.arrays, base.arrayGetters, base.stringGetters, proxies);
        return new NpModel(base.helpers, base.fields, base.arrays, base.arrayGetters,
                NpArrayGetters.constantStrings(trial), proxies);
    }

    private static Fields verifyFields(DexContext dex, NpHelpers helpers) {
        Set<String> guardFields = new HashSet<>();
        helpers.guards.values().forEach(g -> guardFields.add(g.field()));
        Set<String> helperOwners = new HashSet<>(helpers.owners);
        // Normalization can prove additional helper methods after the initial owner
        // index was built. Their numeric fields still need the same write checks.
        for (String decoder : helpers.decoders) {
            String owner = Signatures.owner(decoder);
            String prefix = owner + "->";
            if (helpers.hashes.stream().anyMatch(s -> s.startsWith(prefix))
                    && helpers.guards.keySet().stream().anyMatch(s -> s.startsWith(prefix))) {
                helperOwners.add(owner);
            }
        }
        Map<String, Integer> candidates = new HashMap<>();
        for (Field field : dex.fields().values()) {
            String sig = Signatures.of(field);
            if ((helperOwners.contains(field.getDefiningClass()) || guardFields.contains(sig))
                    && field.getType().equals("I")
                    && AccessFlags.STATIC.isSet(field.getAccessFlags())
                    && !AccessFlags.VOLATILE.isSet(field.getAccessFlags())
                    && (field.getInitialValue() == null || field.getInitialValue() instanceof IntEncodedValue)) {
                // Omitted static int values are DEX's default zero. They still need
                // the same reachable-write validation as explicitly encoded values.
                int initial = field.getInitialValue() instanceof IntEncodedValue value ? value.getValue() : 0;
                candidates.put(sig, initial);
            }
        }

        int initial = candidates.size();
        boolean changed;
        do {
            Set<String> rejected = new HashSet<>();
            NpModel trial = new NpModel(helpers, candidates, Map.of());
            for (Method method : dex.methods().values()) {
                if (method.getImplementation() == null) continue;
                List<String> writtenTargets = new ArrayList<>();
                for (Instruction insn : method.getImplementation().getInstructions()) {
                    String written = writtenField(insn);
                    if (written != null && candidates.containsKey(written)) {
                        writtenTargets.add(written);
                    }
                }
                if (writtenTargets.isEmpty()) continue;
                try {
                    CodeGraph graph = new CodeGraph(method.getImplementation());
                    ConstantAnalysis facts = trial.analyze(graph);
                    for (int i = 0; i < graph.size(); i++) {
                        String field = writtenField(graph.at(i));
                        if (field != null && candidates.containsKey(field)) {
                            Constants before = facts.before(i);
                            if (before != null && !Objects.equals(before.get(NpHelpers.reg(graph.at(i))), candidates.get(field))) {
                                rejected.add(field);
                            }
                        }
                    }
                } catch (RuntimeException error) {
                    rejected.addAll(writtenTargets);
                }
            }
            changed = !rejected.isEmpty();
            rejected.forEach(candidates::remove);
        } while (changed);

        return new Fields(Map.copyOf(candidates), initial - candidates.size());
    }

    static String writtenField(Instruction insn) {
        return insn.getOpcode().name.startsWith("sput")
                && insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f
                ? Signatures.of(f) : null;
    }
}
