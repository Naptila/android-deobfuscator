package me.naptila.deobfuscator.transformers.np.reflection;

import java.util.ArrayDeque;
import java.util.BitSet;
import java.util.List;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.dex.Signatures;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

/** May-alias traversal: every use of one string result must consume its value without retaining its identity. */
final class StringContentUses {
    private static final Set<String> LOG_METHODS = Set.of("v", "d", "i", "w", "e");
    // All return primitives. Identity-returning operations (substring, trim, toString, intern) stay out.
    private static final Set<String> STRING_CONTENT_METHODS = Set.of(
            "length()I", "isEmpty()Z", "charAt(I)C", "hashCode()I", "equals(Ljava/lang/Object;)Z",
            "equalsIgnoreCase(Ljava/lang/String;)Z", "compareTo(Ljava/lang/String;)I", "compareToIgnoreCase(Ljava/lang/String;)I",
            "startsWith(Ljava/lang/String;)Z", "startsWith(Ljava/lang/String;I)Z", "endsWith(Ljava/lang/String;)Z",
            "indexOf(I)I", "indexOf(II)I", "indexOf(Ljava/lang/String;)I", "indexOf(Ljava/lang/String;I)I",
            "lastIndexOf(I)I", "lastIndexOf(II)I", "lastIndexOf(Ljava/lang/String;)I", "lastIndexOf(Ljava/lang/String;I)I");

    private StringContentUses() {}

    static boolean onlyContent(CodeGraph g, ReflectionTypes types, int result) {
        return onlyContent(g, types, result, Set.of());
    }

    static boolean onlyContent(CodeGraph g, ReflectionTypes types, int result, Set<String> contentFields) {
        BitSet initial = new BitSet();
        initial.set(((OneRegisterInstruction) g.at(result)).getRegisterA());
        BitSet[] before = new BitSet[g.size()];
        ArrayDeque<Integer> work = new ArrayDeque<>();
        BitSet queued = new BitSet();
        for (int next : g.successors(result)) enqueue(next, initial, before, work, queued);
        int budget = Math.max(10000, g.size() * 256);

        while (!work.isEmpty()) {
            if (--budget == 0) return false;
            int at = work.removeFirst();
            queued.clear(at);
            BitSet state = before[at], out = (BitSet) state.clone();
            Instruction insn = g.at(at);
            Opcode op = insn.getOpcode();
            BitSet reads = RegisterLiveness.reads(insn);
            reads.and(state);
            out.andNot(RegisterLiveness.writes(insn));

            if (CodeGraph.isObjectMove(op) && insn instanceof TwoRegisterInstruction move) {
                if (state.get(move.getRegisterB())) out.set(move.getRegisterA());
            } else if (op == Opcode.CHECK_CAST) {
                int reg = ((OneRegisterInstruction) insn).getRegisterA();
                if (state.get(reg)) out.set(reg);
            } else if (!reads.isEmpty() && !isContentOnlySink(insn, state, types, at, contentFields)) {
                return false;
            }
            // Exceptional successors see the old register values, not a successful destination write.
            for (int next : g.handlers(at)) enqueue(next, state, before, work, queued);
            for (int next : g.successors(at)) enqueue(next, out, before, work, queued);
        }
        return true;
    }

    private static boolean isContentOnlySink(Instruction insn, BitSet state, ReflectionTypes types,
                                             int at, Set<String> contentFields) {
        Opcode op = insn.getOpcode();
        if (op == Opcode.IF_EQZ || op == Opcode.IF_NEZ) return true;
        if ((op == Opcode.IPUT_OBJECT || op == Opcode.SPUT_OBJECT)
                && insn instanceof ReferenceInstruction r
                && r.getReference() instanceof FieldReference field
                && contentFields.contains(Signatures.of(field))
                && state.get(((OneRegisterInstruction) insn).getRegisterA())
                && (op == Opcode.SPUT_OBJECT || !state.get(((TwoRegisterInstruction) insn).getRegisterB()))) {
            return true;
        }
        return insn instanceof ReferenceInstruction r
                && r.getReference() instanceof MethodReference method
                && op.name.startsWith("invoke-")
                && consumesContent(insn, method, state, types, at);
    }

    private static void enqueue(int at, BitSet state, BitSet[] before, ArrayDeque<Integer> work, BitSet queued) {
        if (state.isEmpty()) return;
        boolean changed;
        if (before[at] == null) {
            before[at] = (BitSet) state.clone();
            changed = true;
        } else {
            BitSet old = (BitSet) before[at].clone();
            before[at].or(state);
            changed = !old.equals(before[at]);
        }
        if (changed && !queued.get(at)) {
            queued.set(at);
            work.add(at);
        }
    }

    private static boolean consumesContent(Instruction insn, MethodReference m, BitSet aliases, ReflectionTypes types, int at) {
        int[] args = ConstantEvaluator.arguments(insn);
        String owner = m.getDefiningClass(), name = m.getName();
        List<String> params = m.getParameterTypes().stream().map(Object::toString).toList();
        String ret = m.getReturnType();
        Opcode op = insn.getOpcode();
        boolean isStatic = CodeGraph.isStaticInvoke(op);

        if (owner.equals("Landroid/util/Log;") && isStatic && ret.equals("I") && LOG_METHODS.contains(name)
                && (params.equals(List.of(ReflectionModel.STRING, ReflectionModel.STRING))
                        || params.equals(List.of(ReflectionModel.STRING, ReflectionModel.STRING, "Ljava/lang/Throwable;")))) {
            return args.length == params.size() && (args.length < 3 || !aliases.get(args[2]));
        }
        if (isStatic || (op != Opcode.INVOKE_VIRTUAL && op != Opcode.INVOKE_VIRTUAL_RANGE
                && op != Opcode.INVOKE_DIRECT && op != Opcode.INVOKE_DIRECT_RANGE)) {
            return false;
        }
        if ((owner.equals("Ljava/lang/StringBuilder;") || owner.equals("Ljava/lang/StringBuffer;"))
                && args.length == 2 && !aliases.get(args[0])
                && (name.equals("append") && ret.equals(owner)
                        && (params.equals(List.of(ReflectionModel.STRING)) || params.equals(List.of(ReflectionModel.OBJECT)))
                || name.equals("<init>") && ret.equals("V") && params.equals(List.of(ReflectionModel.STRING)))) {
            return true;
        }
        if (!owner.equals(ReflectionModel.STRING) || args.length == 0) return false;
        var receiver = types.get(at, args[0]);
        if (receiver == null || !receiver.type().equals(ReflectionModel.STRING)) return false;
        return STRING_CONTENT_METHODS.contains(name + Signatures.proto(m));
    }
}
