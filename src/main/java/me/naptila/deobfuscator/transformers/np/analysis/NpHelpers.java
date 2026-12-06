package me.naptila.deobfuscator.transformers.np.analysis;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transformers.np.support.ProxyAccess;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.VariableRegisterInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

/** Recognized helper semantics and separate deletion proofs. Bootstrap analysis alone may extend these facts. */
public final class NpHelpers {
    public record Guard(String field, int key) {}

    final Set<String> hashes = new HashSet<>();
    final Set<String> decoders = new HashSet<>();
    final Set<String> owners = new HashSet<>();
    final Set<String> removableDecoders = new HashSet<>();
    final Set<String> removableHashes = new HashSet<>();
    final Set<String> removableGuards = new HashSet<>();
    final Map<String, Guard> guards = new HashMap<>();

    private final Set<String> hashesView = Collections.unmodifiableSet(hashes);
    private final Set<String> decodersView = Collections.unmodifiableSet(decoders);
    private final Set<String> ownersView = Collections.unmodifiableSet(owners);
    private final Set<String> removableDecodersView = Collections.unmodifiableSet(removableDecoders);
    private final Set<String> removableHashesView = Collections.unmodifiableSet(removableHashes);
    private final Set<String> removableGuardsView = Collections.unmodifiableSet(removableGuards);
    private final Map<String, Guard> guardsView = Collections.unmodifiableMap(guards);

    public Set<String> hashes() { return hashesView; }
    public Set<String> decoders() { return decodersView; }
    public Set<String> owners() { return ownersView; }
    public Set<String> removableDecoders() { return removableDecodersView; }
    public Set<String> removableHashes() { return removableHashesView; }
    public Set<String> removableGuards() { return removableGuardsView; }
    public Map<String, Guard> guards() { return guardsView; }

    NpHelpers(DexContext dex) {
        for (ClassDef cls : dex.classes().values()) {
            if (!"Ljava/lang/Object;".equals(cls.getSuperclass()) || !cls.getInterfaces().isEmpty()) continue;
            boolean hasInitializer = false;
            for (Method m : cls.getMethods()) {
                if (m.getName().equals("<clinit>")) {
                    hasInitializer = true;
                    break;
                }
            }
            if (hasInitializer) continue;

            for (Method m : cls.getMethods()) {
                if (!isPlainStaticHelper(m)) continue;
                List<Instruction> code = new ArrayList<>();
                m.getImplementation().getInstructions().forEach(code::add);
                String sig = Signatures.of(m);
                if (seedHash(m, code)) {
                    hashes.add(sig);
                } else if (seedDecoder(cls, m, code)) {
                    decoders.add(sig);
                    if (AccessFlags.PUBLIC.isSet(cls.getAccessFlags()) && AccessFlags.PUBLIC.isSet(m.getAccessFlags())) {
                        removableDecoders.add(sig);
                    }
                } else {
                    Guard g = seedGuard(m, code);
                    if (g != null) guards.put(sig, g);
                }
            }
        }

        for (String hash : hashes) {
            String owner = Signatures.owner(hash);
            String prefix = owner + "->";
            if (decoders.stream().anyMatch(s -> s.startsWith(prefix))
                    && guards.keySet().stream().anyMatch(s -> s.startsWith(prefix))) {
                owners.add(owner);
            }
        }

        hashes.removeIf(s -> !owners.contains(Signatures.owner(s)));
        decoders.removeIf(s -> !owners.contains(Signatures.owner(s)));
        removableDecoders.retainAll(decoders);
        guards.keySet().removeIf(s -> !owners.contains(Signatures.owner(s)));
        removableHashes.addAll(hashes);
        removableGuards.addAll(guards.keySet());

        for (ClassDef cls : dex.classes().values()) {
            for (Method m : cls.getMethods()) {
                if (!isPlainStaticHelper(m)) continue;
                String sig = Signatures.of(m);
                if (hash(m)) {
                    hashes.add(sig);
                    if (ProxyAccess.hasHarmlessInitializer(dex, cls.getType(), "")) {
                        removableHashes.add(sig);
                    }
                }
                Guard guard = guard(m);
                if (guard != null) {
                    Field field = dex.fields().get(guard.field());
                    if (field != null && ProxyAccess.member(dex, field, cls.getType(), false)) {
                        guards.put(sig, guard);
                        if (ProxyAccess.hasHarmlessInitializer(dex, cls.getType(), "")
                                && ProxyAccess.hasHarmlessInitializer(dex, field.getDefiningClass(), "")) {
                            removableGuards.add(sig);
                        }
                    }
                }
            }
        }
    }

    private static boolean isPlainStaticHelper(Method m) {
        int flags = m.getAccessFlags();
        return m.getImplementation() != null
                && AccessFlags.STATIC.isSet(flags)
                && !AccessFlags.SYNCHRONIZED.isSet(flags)
                && !AccessFlags.DECLARED_SYNCHRONIZED.isSet(flags)
                && m.getImplementation().getTryBlocks().isEmpty();
    }

    private static boolean seedHash(Method m, List<Instruction> code) {
        return descriptor(m).equals("(Ljava/lang/Object;)I")
                && m.getImplementation().getRegisterCount() == 2
                && code.size() == 3
                && code.get(0).getOpcode() == Opcode.INVOKE_VIRTUAL
                && Arrays.equals(registers(code.get(0)), new int[]{1})
                && Signatures.of((MethodReference) ((ReferenceInstruction) code.get(0)).getReference())
                .equals("Ljava/lang/Object;->hashCode()I")
                && code.get(1).getOpcode() == Opcode.MOVE_RESULT && reg(code.get(1)) == 0
                && code.get(2).getOpcode() == Opcode.RETURN && reg(code.get(2)) == 0;
    }

    private static boolean seedDecoder(ClassDef cls, Method m, List<Instruction> code) {
        return descriptor(m).equals("([SIII)Ljava/lang/String;")
                && m.getImplementation().getRegisterCount() == 7
                && code.size() == 13
                && NpDecoderShape.matches(m);
    }

    private static Guard seedGuard(Method m, List<Instruction> code) {
        if (!descriptor(m).equals("()I")
                || m.getImplementation().getRegisterCount() != 2
                || code.size() != 4
                || code.get(0).getOpcode() != Opcode.CONST || reg(code.get(0)) != 0
                || code.get(1).getOpcode() != Opcode.SGET || reg(code.get(1)) != 1
                || code.get(2).getOpcode() != Opcode.XOR_INT_2ADDR || !Arrays.equals(registers(code.get(2)), new int[]{0, 1})
                || code.get(3).getOpcode() != Opcode.RETURN || reg(code.get(3)) != 0) {
            return null;
        }
        return new Guard(
                Signatures.of((FieldReference) ((ReferenceInstruction) code.get(1)).getReference()),
                ((NarrowLiteralInstruction) code.get(0)).getNarrowLiteral());
    }

    public static String descriptor(Method m) {
        return Signatures.proto(m);
    }

    public static int reg(Instruction insn) {
        return ((OneRegisterInstruction) insn).getRegisterA();
    }

    public static int[] registers(Instruction insn) {
        if (insn instanceof VariableRegisterInstruction) return ConstantEvaluator.arguments(insn);
        if (insn instanceof ThreeRegisterInstruction t) return new int[]{t.getRegisterA(), t.getRegisterB(), t.getRegisterC()};
        if (insn instanceof TwoRegisterInstruction t) return new int[]{t.getRegisterA(), t.getRegisterB()};
        return insn instanceof OneRegisterInstruction t ? new int[]{t.getRegisterA()} : new int[0];
    }

    static List<Instruction> straight(Method method) {
        CodeGraph graph = new CodeGraph(method.getImplementation());
        if (graph.size() > 128) return List.of();
        List<Instruction> result = new ArrayList<>();
        Set<Integer> visited = new HashSet<>();
        int pc = 0;
        while (pc < graph.size() && visited.add(pc)) {
            Instruction insn = graph.at(pc);
            Opcode op = insn.getOpcode();
            if (CodeGraph.isGoto(op)) {
                pc = graph.successors(pc).get(0);
            } else if (op == Opcode.NOP) {
                pc++;
            } else {
                if (CodeGraph.isIf(op) || CodeGraph.isSwitch(op) || graph.isPayload(pc)) return List.of();
                result.add(insn);
                if (CodeGraph.isReturn(op)) return result;
                if (!op.canContinue()) return List.of();
                pc++;
            }
        }
        return List.of();
    }

    static boolean hash(Method method) {
        if (!descriptor(method).equals("(Ljava/lang/Object;)I")) return false;
        List<Instruction> code = straight(method);
        BitSet parameter = new BitSet();
        BitSet result = new BitSet();
        parameter.set(method.getImplementation().getRegisterCount() - 1);
        boolean invoked = false;
        boolean pending = false;

        for (Instruction insn : code) {
            Opcode op = insn.getOpcode();
            if (CodeGraph.isObjectMove(op)) {
                TwoRegisterInstruction move = (TwoRegisterInstruction) insn;
                if (!parameter.get(move.getRegisterB())) return false;
                parameter.set(move.getRegisterA());
                result.clear(move.getRegisterA());
                pending = false;
            } else if (CodeGraph.isIntMove(op)) {
                TwoRegisterInstruction move = (TwoRegisterInstruction) insn;
                if (!result.get(move.getRegisterB())) return false;
                result.set(move.getRegisterA());
                parameter.clear(move.getRegisterA());
                pending = false;
            } else if ((op == Opcode.INVOKE_VIRTUAL || op == Opcode.INVOKE_VIRTUAL_RANGE)
                    && insn instanceof ReferenceInstruction r
                    && r.getReference() instanceof MethodReference m
                    && Signatures.of(m).equals("Ljava/lang/Object;->hashCode()I")
                    && !invoked) {
                int[] args = ConstantEvaluator.arguments(insn);
                if (args.length != 1 || !parameter.get(args[0])) return false;
                pending = true;
                invoked = true;
            } else if (op == Opcode.MOVE_RESULT && pending) {
                result.set(reg(insn));
                parameter.clear(reg(insn));
                pending = false;
            } else if (op == Opcode.RETURN) {
                return invoked && result.get(reg(insn));
            } else {
                return false;
            }
        }
        return false;
    }

    static Guard guard(Method method) {
        if (!descriptor(method).equals("()I")) return null;
        IntegerExpressions expressions = new IntegerExpressions((register, bits) -> null);
        FieldReference field = null;
        for (Instruction insn : straight(method)) {
            if (insn.getOpcode() == Opcode.SGET && insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f) {
                if (field != null || !f.getType().equals("I")) return null;
                field = f;
                expressions.symbolicInt(reg(insn), -1);
            } else if (insn.getOpcode() == Opcode.RETURN) {
                if (field == null) return null;
                IntegerExpressions.Expr value = expressions.readInt(reg(insn));
                if (value != null
                        && IntegerExpressions.simplify(value) instanceof IntegerExpressions.Binary b
                        && b.op().equals("xor")
                        && b.left() instanceof IntegerExpressions.Var v
                        && v.register() == -1 && v.bits() == 32
                        && b.right() instanceof IntegerExpressions.Literal literal) {
                    return new Guard(Signatures.of(field), (int) literal.value());
                }
                return null;
            } else if (expressions.step(insn) == null) {
                return null;
            }
        }
        return null;
    }
}
