package me.naptila.deobfuscator.transformers.np.reflection;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.LibraryTypes;
import me.naptila.deobfuscator.dex.MemberResolver;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.analysis.NpHelpers;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.SwitchElement;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.Reference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.reference.TypeReference;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;

/** Offline NP cache-dispatch schema reader. Never executes or loads target classes. */
final class ReflectionModel {
    static final String OBJECT = "Ljava/lang/Object;";
    static final String STRING = "Ljava/lang/String;";

    record Target(Reference member, String text, boolean interned) {}
    record Entry(Method dispatcher, int id, Target target, MethodReference get, MethodReference put, MethodReference tail) {}

    final Map<String, Map<Integer, Entry>> dispatchers;
    final Set<String> cacheMethods = new HashSet<>();

    private final DexContext dex;
    private final MemberResolver resolver;

    private static final class PendingString {
        String value;
    }

    ReflectionModel(DexContext dex) {
        this.dex = dex;
        this.resolver = new MemberResolver(dex, new LibraryTypes(List.of()));
        Map<String, Map<Integer, Entry>> candidates = new HashMap<>();
        for (Method method : dex.methods().values()) {
            Map<Integer, Entry> entries = read(method);
            if (!entries.isEmpty()) candidates.put(Signatures.of(method), entries);
        }

        // Cache mutation outside the validated dispatch/get/put methods invalidates that owner.
        Set<String> invalid = new HashSet<>();
        Set<String> allowed = new HashSet<>(candidates.keySet());
        allowed.addAll(cacheMethods);
        Map<String, String> cacheFields = new HashMap<>();
        for (Map<Integer, Entry> entries : candidates.values()) {
            for (Entry entry : entries.values()) {
                FieldReference field = cacheField(entry.get());
                cacheFields.put(Signatures.of(field), field.getDefiningClass());
                if (!pureCacheInitializer(field.getDefiningClass())) invalid.add(field.getDefiningClass());
            }
        }
        for (Method method : dex.methods().values()) {
            if (method.getImplementation() == null) continue;
            String caller = Signatures.of(method);
            boolean checkCalls = !allowed.contains(caller);
            for (Instruction insn : method.getImplementation().getInstructions()) {
                if (!(insn instanceof ReferenceInstruction ref)) continue;
                if (ref.getReference() instanceof FieldReference field
                        && cacheFields.containsKey(Signatures.of(field))
                        && !cacheMethods.contains(caller)
                        && !(method.getName().equals("<clinit>") && method.getDefiningClass().equals(field.getDefiningClass()))) {
                    invalid.add(field.getDefiningClass());
                } else if (checkCalls && ref.getReference() instanceof MethodReference callee
                        && cacheMethods.contains(Signatures.of(callee))) {
                    invalid.add(callee.getDefiningClass());
                }
            }
        }
        candidates.entrySet().removeIf(entry ->
                invalid.contains(entry.getValue().values().iterator().next().dispatcher().getDefiningClass()));
        dispatchers = Map.copyOf(candidates);
    }

    private Map<Integer, Entry> read(Method method) {
        if (method.getImplementation() == null
                || !AccessFlags.STATIC.isSet(method.getAccessFlags())
                || !AccessFlags.PUBLIC.isSet(method.getAccessFlags())
                || !method.getReturnType().equals(OBJECT)
                || !method.getImplementation().getTryBlocks().isEmpty()) {
            return Map.of();
        }
        List<? extends CharSequence> params = method.getParameterTypes();
        if (!params.equals(List.of("I"))
                && !params.equals(List.of("I", OBJECT))
                && !params.equals(List.of("I", OBJECT, "[Ljava/lang/Object;"))) {
            return Map.of();
        }
        try {
            CodeGraph graph = new CodeGraph(method.getImplementation());
            int base = graph.at(0).getOpcode() == Opcode.CONST_4
                    && ((NarrowLiteralInstruction) graph.at(0)).getNarrowLiteral() == 0 ? 1 : 0;
            int parameter = graph.registers() - params.size();
            if (base == 1 && NpHelpers.reg(graph.at(0)) >= parameter) return Map.of();
            if (graph.size() < base + 11
                    || graph.at(base).getOpcode() != Opcode.INVOKE_STATIC
                    || graph.at(base + 1).getOpcode() != Opcode.MOVE_RESULT_OBJECT
                    || graph.at(base + 2).getOpcode() != Opcode.IF_NEZ
                    || !(graph.at(base + 3) instanceof NarrowLiteralInstruction mask)
                    || graph.at(base + 4).getOpcode() != Opcode.XOR_INT_2ADDR
                    || !CodeGraph.isSwitch(graph.at(base + 5).getOpcode())) {
                return Map.of();
            }
            MethodReference get = methodRef(graph.at(base));
            if (!Arrays.equals(ConstantEvaluator.arguments(graph.at(base)), new int[]{parameter}) || !cache(get, false)) {
                return Map.of();
            }
            int object = NpHelpers.reg(graph.at(base + 1));
            int key = NpHelpers.reg(graph.at(base + 3));
            if (NpHelpers.reg(graph.at(base + 2)) != object
                    || !Arrays.equals(NpHelpers.registers(graph.at(base + 4)), new int[]{key, parameter})
                    || NpHelpers.reg(graph.at(base + 5)) != key) {
                return Map.of();
            }
            MethodReference put = methodRef(graph.at(base + 6));
            MethodReference tail = methodRef(graph.at(base + 7));
            if (graph.at(base + 6).getOpcode() != Opcode.INVOKE_STATIC
                    || !cache(put, true)
                    || !get.getName().equals(put.getName())
                    || !get.getDefiningClass().equals(method.getDefiningClass())
                    || !put.getDefiningClass().equals(method.getDefiningClass())
                    || !Arrays.equals(ConstantEvaluator.arguments(graph.at(base + 6)), new int[]{parameter, object})
                    || !Signatures.of(cacheField(get)).equals(Signatures.of(cacheField(put)))
                    || graph.successors(base + 2).get(0) != base + 7
                    || graph.at(base + 7).getOpcode() != Opcode.INVOKE_STATIC
                    || graph.at(base + 8).getOpcode() != Opcode.MOVE_RESULT_OBJECT
                    || graph.at(base + 9).getOpcode() != Opcode.RETURN_OBJECT
                    || NpHelpers.reg(graph.at(base + 8)) != NpHelpers.reg(graph.at(base + 9))) {
                return Map.of();
            }
            int[] expectedTail = new int[params.size()];
            expectedTail[0] = object;
            for (int n = 1; n < params.size(); n++) expectedTail[n] = parameter + n;
            if (!Arrays.equals(ConstantEvaluator.arguments(graph.at(base + 7)), expectedTail)
                    || !tail.getReturnType().equals(OBJECT)
                    || resolver.resolve(tail) == null) {
                return Map.of();
            }

            BitSet covered = new BitSet();
            covered.set(0, base + 10);
            Map<Integer, Entry> entries = new LinkedHashMap<>();
            for (SwitchElement element : graph.payload(base + 5).getSwitchElements()) {
                int entryPc = graph.index(graph.address(base + 5) + element.getOffset());
                Target target = interpret(graph, entryPc, base + 6, object, covered, base);
                int id = element.getKey() ^ mask.getNarrowLiteral();
                if (target == null || entries.put(id, new Entry(method, id, target, get, put, tail)) != null) {
                    return Map.of();
                }
                if (params.size() == 3 && !(target.member() instanceof MethodReference)) return Map.of();
                if (params.size() < 3 && target.member() instanceof MethodReference) return Map.of();
            }
            for (int i = 0; i < graph.size(); i++) {
                if (!covered.get(i) && !graph.isPayload(i) && graph.at(i).getOpcode() != Opcode.NOP) return Map.of();
            }
            cacheMethods.add(Signatures.of(get));
            cacheMethods.add(Signatures.of(put));
            return Map.copyOf(entries);
        } catch (IllegalArgumentException | ClassCastException | IndexOutOfBoundsException | NullPointerException ignored) {
            return Map.of();
        }
    }

    private FieldReference cacheField(MethodReference ref) {
        Method method = dex.methods().get(Signatures.of(ref));
        return (FieldReference) ((ReferenceInstruction) method.getImplementation().getInstructions().iterator().next()).getReference();
    }

    private boolean pureCacheInitializer(String owner) {
        Method init = dex.methods().get(owner + "-><clinit>()V");
        if (init == null || init.getImplementation() == null || !init.getImplementation().getTryBlocks().isEmpty()) {
            return false;
        }
        CodeGraph graph = new CodeGraph(init.getImplementation());
        if (graph.size() < 4 || graph.size() % 3 != 1 || graph.at(graph.size() - 1).getOpcode() != Opcode.RETURN_VOID) {
            return false;
        }
        Set<String> initialized = new HashSet<>();
        for (int i = 0; i < graph.size() - 1; i += 3) {
            if (graph.at(i).getOpcode() != Opcode.NEW_INSTANCE
                    || !((TypeReference) ((ReferenceInstruction) graph.at(i)).getReference()).getType().equals("Ljava/util/HashMap;")
                    || graph.at(i + 1).getOpcode() != Opcode.INVOKE_DIRECT
                    || !Signatures.of(methodRef(graph.at(i + 1))).equals("Ljava/util/HashMap;-><init>()V")
                    || !Arrays.equals(ConstantEvaluator.arguments(graph.at(i + 1)), new int[]{NpHelpers.reg(graph.at(i))})
                    || graph.at(i + 2).getOpcode() != Opcode.SPUT_OBJECT
                    || NpHelpers.reg(graph.at(i + 2)) != NpHelpers.reg(graph.at(i))) {
                return false;
            }
            FieldReference field = (FieldReference) ((ReferenceInstruction) graph.at(i + 2)).getReference();
            if (!field.getDefiningClass().equals(owner)
                    || !field.getType().equals("Ljava/util/Map;")
                    || !initialized.add(Signatures.of(field))) {
                return false;
            }
        }
        for (Field field : dex.classes().get(owner).getFields()) {
            if (field.getType().equals("Ljava/util/Map;") && !initialized.contains(Signatures.of(field))) return false;
        }
        return true;
    }

    private boolean cache(MethodReference ref, boolean write) {
        Method method = dex.methods().get(Signatures.of(ref));
        if (method == null || method.getImplementation() == null) return false;
        if (!AccessFlags.PUBLIC.isSet(method.getAccessFlags())
                || !AccessFlags.STATIC.isSet(method.getAccessFlags())
                || !method.getImplementation().getTryBlocks().isEmpty()) {
            return false;
        }
        CodeGraph graph = new CodeGraph(method.getImplementation());
        if (graph.size() != (write ? 5 : 6) || graph.at(0).getOpcode() != Opcode.SGET_OBJECT) return false;
        FieldReference fieldRef = (FieldReference) ((ReferenceInstruction) graph.at(0)).getReference();
        Field field = dex.fields().get(Signatures.of(fieldRef));
        if (field == null || !field.getType().equals("Ljava/util/Map;")
                || !AccessFlags.PRIVATE.isSet(field.getAccessFlags())
                || !AccessFlags.STATIC.isSet(field.getAccessFlags())) {
            return false;
        }
        int first = graph.registers() - (write ? 2 : 1);
        int map = NpHelpers.reg(graph.at(0));
        if (!Signatures.of(methodRef(graph.at(1))).equals("Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;")
                || !Arrays.equals(ConstantEvaluator.arguments(graph.at(1)), new int[]{first})
                || graph.at(2).getOpcode() != Opcode.MOVE_RESULT_OBJECT) {
            return false;
        }
        int boxed = NpHelpers.reg(graph.at(2));
        String expectedMapCall = write
                ? "Ljava/util/Map;->put(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"
                : "Ljava/util/Map;->get(Ljava/lang/Object;)Ljava/lang/Object;";
        if (!Signatures.of(methodRef(graph.at(3))).equals(expectedMapCall)) return false;
        int[] expectedArgs = write ? new int[]{map, boxed, first + 1} : new int[]{map, boxed};
        if (!Arrays.equals(ConstantEvaluator.arguments(graph.at(3)), expectedArgs)) return false;
        return write
                ? graph.at(4).getOpcode() == Opcode.RETURN_VOID
                : graph.at(4).getOpcode() == Opcode.MOVE_RESULT_OBJECT
                        && graph.at(5).getOpcode() == Opcode.RETURN_OBJECT
                        && NpHelpers.reg(graph.at(4)) == NpHelpers.reg(graph.at(5));
    }

    private Target interpret(CodeGraph graph, int pc, int stop, int object, BitSet covered, int base) {
        Object[] values = new Object[graph.registers()];
        Object pending = null;
        if (base == 1) values[NpHelpers.reg(graph.at(0))] = 0;
        Set<Integer> seen = new HashSet<>();
        while (pc != stop && seen.add(pc)) {
            if (seen.size() > 20000) return null;
            covered.set(pc);
            Instruction insn = graph.at(pc);
            Opcode op = insn.getOpcode();
            int a = insn instanceof OneRegisterInstruction one ? one.getRegisterA() : -1;
            if (CodeGraph.isGoto(op)) {
                pc = graph.successors(pc).get(0);
                continue;
            }
            switch (op) {
                case NOP -> {}
                case CONST, CONST_4, CONST_16, CONST_HIGH16 ->
                        values[a] = ((NarrowLiteralInstruction) insn).getNarrowLiteral();
                case CONST_STRING, CONST_STRING_JUMBO ->
                        values[a] = ((StringReference) ((ReferenceInstruction) insn).getReference()).getString();
                case MOVE_OBJECT, MOVE_OBJECT_FROM16, MOVE_OBJECT_16 ->
                        values[a] = values[((TwoRegisterInstruction) insn).getRegisterB()];
                case MOVE_RESULT_OBJECT -> {
                    values[a] = pending;
                    pending = null;
                }
                case INT_TO_BYTE ->
                        values[a] = (int) (byte) (int) (Integer) values[((TwoRegisterInstruction) insn).getRegisterB()];
                case NEW_ARRAY -> {
                    String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                    int length = (Integer) values[((TwoRegisterInstruction) insn).getRegisterB()];
                    if (length < 0 || length > 100000 || (!type.equals("[B") && !type.equals("[Ljava/lang/String;"))) {
                        return null;
                    }
                    values[a] = type.equals("[B") ? new byte[length] : new Object[length];
                }
                case APUT_BYTE, APUT_OBJECT -> {
                    var regs = (ThreeRegisterInstruction) insn;
                    int index = (Integer) values[regs.getRegisterC()];
                    if (op == Opcode.APUT_BYTE) {
                        ((byte[]) values[regs.getRegisterB()])[index] = ((Integer) values[a]).byteValue();
                    } else {
                        ((Object[]) values[regs.getRegisterB()])[index] = values[a];
                    }
                }
                case NEW_INSTANCE -> {
                    if (!((TypeReference) ((ReferenceInstruction) insn).getReference()).getType().equals(STRING)) {
                        return null;
                    }
                    values[a] = new PendingString();
                }
                case INVOKE_DIRECT, INVOKE_DIRECT_RANGE, INVOKE_STATIC, INVOKE_STATIC_RANGE -> {
                    MethodReference call = methodRef(insn);
                    int[] args = ConstantEvaluator.arguments(insn);
                    if (Signatures.of(call).equals("Ljava/lang/String;-><init>([B)V")
                            && (op == Opcode.INVOKE_DIRECT || op == Opcode.INVOKE_DIRECT_RANGE)) {
                        ((PendingString) values[args[0]]).value = new String((byte[]) values[args[1]], StandardCharsets.UTF_8);
                    } else if (resolver.resolve(call) != null
                            && call.getReturnType().equals(OBJECT)
                            && call.getParameterTypes().equals(List.of(STRING, STRING, STRING))) {
                        pending = new Target(
                                new ImmutableFieldReference(type(text(values[args[0]])), text(values[args[1]]), type(text(values[args[2]]))),
                                null,
                                false);
                    } else if (resolver.resolve(call) != null
                            && call.getReturnType().equals(OBJECT)
                            && call.getParameterTypes().equals(List.of(STRING, STRING, STRING, "[Ljava/lang/String;"))) {
                        Stream<Object> rawParams = Objects.equals(values[args[3]], 0)
                                ? Stream.empty()
                                : Arrays.stream((Object[]) values[args[3]]);
                        List<String> parameters = rawParams.map(ReflectionModel::text).map(ReflectionModel::type).toList();
                        pending = new Target(
                                new ImmutableMethodReference(type(text(values[args[0]])), text(values[args[1]]), parameters, type(text(values[args[2]]))),
                                null,
                                false);
                    } else {
                        return null;
                    }
                }
                default -> {
                    return null;
                }
            }
            if (graph.successors(pc).size() != 1) return null;
            pc = graph.successors(pc).get(0);
        }
        if (pc != stop) return null;
        Object value = values[object];
        if (value instanceof Target target) return target;
        if (value instanceof String literal) return new Target(null, literal, true);
        if (value instanceof PendingString built && built.value != null) return new Target(null, built.value, false);
        return null;
    }

    static MethodReference methodRef(Instruction instruction) {
        return (MethodReference) ((ReferenceInstruction) instruction).getReference();
    }

    private static String text(Object value) {
        return value instanceof PendingString pending ? pending.value : (String) value;
    }

    static String type(String name) {
        return switch (name) {
            case "void" -> "V";
            case "boolean" -> "Z";
            case "byte" -> "B";
            case "char" -> "C";
            case "short" -> "S";
            case "int" -> "I";
            case "long" -> "J";
            case "float" -> "F";
            case "double" -> "D";
            default -> name.startsWith("[") ? name.replace('.', '/') : "L" + name.replace('.', '/') + ";";
        };
    }
}
