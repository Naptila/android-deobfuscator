package me.naptila.deobfuscator.transformers.np.analysis;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantBranches;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Signatures;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.formats.ArrayPayload;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.TypeReference;

/** Indexes table users and rejects observed writes or escapes unless explicitly covered by a per-field assumption. */
public final class NpArrays {
    private NpArrays() {}

    public static Map<String, List<Short>> discover(DexContext dex, NpHelpers helpers) {
        return discover(dex, helpers, Map.of());
    }

    public static Map<String, List<Short>> discover(DexContext dex, NpHelpers helpers, Map<String, String> getters) {
        return discover(dex, helpers, getters, Set.of());
    }

    public static Map<String, List<Short>> discover(DexContext dex, NpHelpers helpers,
                                                    Map<String, String> getters, Set<String> assumed) {
        return discover(dex, new NpModel(helpers, Map.of(), Map.of()), getters, assumed);
    }

    public static Map<String, List<Short>> discover(DexContext dex, NpModel model,
                                                    Map<String, String> getters, Set<String> assumed) {
        NpHelpers helpers = model.helpers();
        Map<String, List<Short>> result = new HashMap<>();
        Map<String, List<Method>> users = tableUsers(dex, getters);

        for (Method method : dex.methods().values()) {
            if (!method.getName().equals("<clinit>")
                    || method.getImplementation() == null
                    || !AccessFlags.STATIC.isSet(method.getAccessFlags())
                    || !method.getImplementation().getTryBlocks().isEmpty()) {
                continue;
            }
            CodeGraph graph = new CodeGraph(method.getImplementation());
            Initializer initializer = Initializer.find(graph, model);
            if (initializer == null) continue;
            String sig = initializer.field();
            Field field = dex.fields().get(sig);
            if (field == null
                    || !field.getType().equals("[S")
                    || !field.getDefiningClass().equals(method.getDefiningClass())
                    || !AccessFlags.PRIVATE.isSet(field.getAccessFlags())
                    || !AccessFlags.STATIC.isSet(field.getAccessFlags())
                    || !AccessFlags.FINAL.isSet(field.getAccessFlags())) {
                continue;
            }
            BitSet initialAlias = new BitSet();
            initialAlias.set(initializer.arrayRegister());
            if (!safeUses(method, sig, helpers, getters, initializer.store() + 1, initialAlias, assumed.contains(sig), initializer.store())) {
                continue;
            }
            boolean safe = true;
            for (Method user : users.getOrDefault(sig, List.of())) {
                if (user.getImplementation() == null || Signatures.of(user).equals(Signatures.of(method))) continue;
                for (Instruction insn : user.getImplementation().getInstructions()) {
                    if (sig.equals(NpAnalysis.writtenField(insn))) safe = false;
                }
                if (!safe) break;
                if (!sig.equals(getters.get(Signatures.of(user)))
                        && !safeUses(user, sig, helpers, getters, 0, new BitSet(), assumed.contains(sig), -1)) {
                    // Flower/dispatcher switches can create spurious static edges carrying the table
                    // register into unrelated cases; re-check after semantics-preserving scratch CF recovery.
                    Method normalized = model.relevant(new CodeGraph(user.getImplementation()))
                            ? NpHelperNormalization.normalizeControlFlow(dex, model, user)
                            : null;
                    if (normalized == null
                            || !safeUses(normalized, sig, helpers, getters, 0, new BitSet(), assumed.contains(sig), -1)) {
                        safe = false;
                        break;
                    }
                }
            }
            if (safe) result.put(sig, initializer.contents());
        }
        return Map.copyOf(result);
    }

    private static Map<String, List<Method>> tableUsers(DexContext dex, Map<String, String> getters) {
        Map<String, List<Method>> users = new HashMap<>();
        for (Method method : dex.methods().values()) {
            if (method.getImplementation() == null) continue;
            Set<String> touched = new HashSet<>();
            for (Instruction instruction : method.getImplementation().getInstructions()) {
                String written = NpAnalysis.writtenField(instruction);
                if (written != null) touched.add(written);
                if (instruction.getOpcode() == Opcode.SGET_OBJECT) touched.add(fieldSignature(instruction));
                if (!getters.isEmpty()
                        && CodeGraph.isStaticInvoke(instruction.getOpcode())
                        && instruction instanceof ReferenceInstruction r
                        && r.getReference() instanceof MethodReference m) {
                    String field = getters.get(Signatures.of(m));
                    if (field != null) touched.add(field);
                }
            }
            for (String field : touched) {
                users.computeIfAbsent(field, key -> new ArrayList<>()).add(method);
            }
        }
        return users;
    }

    private static boolean safeUses(Method method, String field, NpHelpers helpers, Map<String, String> getters,
                                    int start, BitSet initial, boolean assumeImmutable, int allowedStore) {
        boolean reads = !initial.isEmpty();
        for (Instruction insn : method.getImplementation().getInstructions()) {
            if (insn.getOpcode() == Opcode.SGET_OBJECT && fieldSignature(insn).equals(field) || getter(insn, field, getters)) {
                reads = true;
                break;
            }
        }
        if (!reads) return true;

        CodeGraph graph = new CodeGraph(method.getImplementation());
        BitSet[] before = new BitSet[graph.size()];
        ArrayDeque<Integer> work = new ArrayDeque<>();
        before[start] = (BitSet) initial.clone();
        work.add(start);
        int budget = Math.max(10000, graph.size() * 256);

        while (!work.isEmpty()) {
            if (--budget == 0) return false;
            int index = work.removeFirst();
            Instruction insn = graph.at(index);
            Opcode op = insn.getOpcode();
            if (index != allowedStore && field.equals(NpAnalysis.writtenField(insn))) return false;

            BitSet in = before[index];
            BitSet out = (BitSet) in.clone();
            boolean move = CodeGraph.isObjectMove(op);
            boolean cast = op == Opcode.CHECK_CAST;
            boolean decoder = CodeGraph.isStaticInvoke(op)
                    && insn instanceof ReferenceInstruction r
                    && r.getReference() instanceof MethodReference m
                    && helpers.decoders.contains(Signatures.of(m));
            int[] regs = NpHelpers.registers(insn);
            if (decoder) {
                int[] args = ConstantEvaluator.arguments(insn);
                if (args.length != 4) return false;
                for (int a = 1; a < args.length; a++) {
                    if (in.get(args[a])) return false;
                }
            } else if (!move && !cast) {
                for (int r = 0; r < regs.length; r++) {
                    if ((r != 0 || !op.setsRegister() || op.name.endsWith("/2addr"))
                            && in.get(regs[r])
                            && (!assumeImmutable || op.name.startsWith("aput") || op == Opcode.FILL_ARRAY_DATA)) {
                        return false;
                    }
                }
            }

            if (op.setsRegister()) {
                out.clear(regs[0]);
                if (op.setsWideRegister()) out.clear(regs[0] + 1);
            }
            if (move && in.get(((TwoRegisterInstruction) insn).getRegisterB())) {
                out.set(NpHelpers.reg(insn));
            }
            // A successful cast keeps the same array. Track it so a subsequent write
            // cannot disappear from the immutability proof, even with a field assumption.
            if (cast && in.get(NpHelpers.reg(insn))) {
                out.set(NpHelpers.reg(insn));
            }
            if (op == Opcode.SGET_OBJECT && fieldSignature(insn).equals(field)) {
                out.set(NpHelpers.reg(insn));
            }
            if (index == allowedStore) {
                out.set(NpHelpers.reg(insn));
            }
            if (op == Opcode.MOVE_RESULT_OBJECT && index > 0 && getter(graph.at(index - 1), field, getters)) {
                out.set(NpHelpers.reg(insn));
            }

            for (int next : graph.successors(index)) merge(before, next, out, work);
            BitSet exceptional = (BitSet) in.clone();
            exceptional.or(out);
            for (int handler : graph.handlers(index)) merge(before, handler, exceptional, work);
        }
        return true;
    }

    public static boolean getter(Instruction instruction, String field, Map<String, String> getters) {
        return CodeGraph.isStaticInvoke(instruction.getOpcode())
                && instruction instanceof ReferenceInstruction r
                && r.getReference() instanceof MethodReference m
                && field.equals(getters.get(Signatures.of(m)));
    }

    private static void merge(BitSet[] states, int i, BitSet value, ArrayDeque<Integer> work) {
        if (states[i] == null) {
            states[i] = (BitSet) value.clone();
            work.add(i);
        } else {
            BitSet merged = (BitSet) states[i].clone();
            merged.or(value);
            if (!merged.equals(states[i])) {
                states[i] = merged;
                work.add(i);
            }
        }
    }

    private static String fieldSignature(Instruction insn) {
        return insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f ? Signatures.of(f) : "";
    }

    public record Initializer(String field, List<Short> contents, int arrayRegister, int store, BitSet prefix, boolean pure) {
        public static Initializer find(CodeGraph graph) {
            return find(graph, null);
        }

        public static Initializer find(CodeGraph graph, NpModel model) {
            Initializer direct = findDirectPrefix(graph);
            if (direct != null || model == null) return direct;
            return findThroughControlFlow(graph, model);
        }

        private static Initializer findThroughControlFlow(CodeGraph graph, NpModel model) {
            Constants state = new Constants();
            int pc = 0;
            for (int step = 0; step < 256 && pc >= 0 && pc < graph.size(); step++) {
                Instruction insn = graph.at(pc);
                Opcode op = insn.getOpcode();
                if (op == Opcode.NOP) {
                    pc++;
                    continue;
                }
                if (CodeGraph.isGoto(op)) {
                    pc = graph.successors(pc).get(0);
                    continue;
                }
                if (CodeGraph.isIf(op) || CodeGraph.isSwitch(op)) {
                    List<Integer> next = ConstantBranches.successors(graph, pc, state);
                    if (next.size() != 1) return null;
                    pc = next.get(0);
                    continue;
                }
                if (op == Opcode.NEW_ARRAY
                        && insn instanceof TwoRegisterInstruction array
                        && insn instanceof ReferenceInstruction ref
                        && ref.getReference() instanceof TypeReference type
                        && type.getType().equals("[S")) {
                    Object lenObj = state.get(array.getRegisterB());
                    if (!(lenObj instanceof Integer length) || length <= 0) return null;
                    return matchArrayStore(graph, pc, array.getRegisterA(), length, state, model);
                }
                if (isPureEntryStep(insn, model)) {
                    model.step(insn, state);
                    pc++;
                    continue;
                }
                return null;
            }
            return null;
        }

        private static boolean isPureEntryStep(Instruction insn, NpModel model) {
            Opcode op = insn.getOpcode();
            if (CodeGraph.isNarrowConst(op)
                    || op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO
                    || CodeGraph.isIntMove(op) || CodeGraph.isObjectMove(op)
                    || op == Opcode.MOVE_RESULT || op == Opcode.MOVE_RESULT_OBJECT
                    || op == Opcode.ADD_INT || op == Opcode.ADD_INT_2ADDR || op == Opcode.ADD_INT_LIT8 || op == Opcode.ADD_INT_LIT16
                    || op == Opcode.SUB_INT || op == Opcode.SUB_INT_2ADDR || op == Opcode.RSUB_INT || op == Opcode.RSUB_INT_LIT8
                    || op == Opcode.MUL_INT || op == Opcode.MUL_INT_2ADDR || op == Opcode.MUL_INT_LIT8 || op == Opcode.MUL_INT_LIT16
                    || op == Opcode.AND_INT || op == Opcode.AND_INT_2ADDR || op == Opcode.AND_INT_LIT8 || op == Opcode.AND_INT_LIT16
                    || op == Opcode.OR_INT || op == Opcode.OR_INT_2ADDR || op == Opcode.OR_INT_LIT8 || op == Opcode.OR_INT_LIT16
                    || op == Opcode.XOR_INT || op == Opcode.XOR_INT_2ADDR || op == Opcode.XOR_INT_LIT8 || op == Opcode.XOR_INT_LIT16
                    || op == Opcode.SHL_INT || op == Opcode.SHL_INT_2ADDR || op == Opcode.SHL_INT_LIT8
                    || op == Opcode.SHR_INT || op == Opcode.SHR_INT_2ADDR || op == Opcode.SHR_INT_LIT8
                    || op == Opcode.USHR_INT || op == Opcode.USHR_INT_2ADDR || op == Opcode.USHR_INT_LIT8
                    || op == Opcode.NEG_INT || op == Opcode.NOT_INT) {
                return true;
            }
            if (op == Opcode.SGET && insn instanceof ReferenceInstruction r && r.getReference() instanceof FieldReference f) {
                return model.fields().containsKey(Signatures.of(f));
            }
            if (CodeGraph.isStaticInvoke(op) && insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
                String sig = Signatures.of(m);
                return model.helpers().hashes().contains(sig) || model.helpers().guards().containsKey(sig);
            }
            return false;
        }

        private static Initializer matchArrayStore(CodeGraph graph, int allocPc, int arrayReg,
                                                   int length, Constants state, NpModel model) {
            int pc = nextExecutable(graph, allocPc + 1);
            if (pc < 0) return null;
            Instruction fill = graph.at(pc);
            List<Short> contents;
            if (fill.getOpcode() == Opcode.FILL_ARRAY_DATA && NpHelpers.reg(fill) == arrayReg) {
                int payload = graph.payloadIndex(pc);
                if (payload < 0 || !(graph.at(payload) instanceof ArrayPayload data)
                        || data.getElementWidth() != 2
                        || length != data.getArrayElements().size()) {
                    return null;
                }
                contents = data.getArrayElements().stream().map(Number::shortValue).toList();
                pc = nextExecutable(graph, pc + 1);
            } else if (length == 1) {
                // Allow bounded constant evaluation before singleton aput-short.
                Constants local = state.copy();
                local.put(arrayReg, null);
                int putPc = -1;
                for (int i = 0; i < 16 && pc >= 0 && pc < graph.size(); i++) {
                    Instruction cur = graph.at(pc);
                    if (cur.getOpcode() == Opcode.APUT_SHORT) {
                        putPc = pc;
                        break;
                    }
                    if (cur.getOpcode() == Opcode.NOP) { pc++; continue; }
                    if (CodeGraph.isGoto(cur.getOpcode())) { pc = graph.successors(pc).get(0); continue; }
                    if (!isPureEntryStep(cur, model)) return null;
                    model.step(cur, local);
                    if (cur.getOpcode().setsRegister() && NpHelpers.reg(cur) == arrayReg) return null;
                    pc++;
                }
                if (putPc < 0) return null;
                ThreeRegisterInstruction write = (ThreeRegisterInstruction) graph.at(putPc);
                if (write.getRegisterB() != arrayReg
                        || write.getRegisterA() == arrayReg
                        || write.getRegisterC() == arrayReg
                        || write.getRegisterA() == write.getRegisterC()) {
                    return null;
                }
                Object idxObj = local.get(write.getRegisterC());
                Object valObj = local.get(write.getRegisterA());
                if (!(idxObj instanceof Integer idx) || idx != 0 || !(valObj instanceof Integer val)) {
                    return null;
                }
                contents = List.of((short) val.intValue());
                pc = nextExecutable(graph, putPc + 1);
            } else {
                return null;
            }
            if (pc < 0 || graph.at(pc).getOpcode() != Opcode.SPUT_OBJECT || NpHelpers.reg(graph.at(pc)) != arrayReg) {
                return null;
            }
            String field = Signatures.of((FieldReference) ((ReferenceInstruction) graph.at(pc)).getReference());
            // pure=false because <clinit> still has obfuscated control flow; StringTables.remove re-checks after unflattening.
            return new Initializer(field, List.copyOf(contents), arrayReg, pc, new BitSet(), false);
        }

        private static int nextExecutable(CodeGraph graph, int pc) {
            for (int steps = 0; steps < 16 && pc >= 0 && pc < graph.size(); steps++) {
                Opcode op = graph.at(pc).getOpcode();
                if (op == Opcode.NOP) { pc++; continue; }
                if (CodeGraph.isGoto(op)) { pc = graph.successors(pc).get(0); continue; }
                return pc;
            }
            return -1;
        }

        private static Initializer findDirectPrefix(CodeGraph graph) {
            List<Integer> code = new ArrayList<>();
            for (int i = 0; i < graph.size(); i++) {
                if (!graph.isPayload(i) && graph.at(i).getOpcode() != Opcode.NOP) code.add(i);
            }
            if (code.size() < 5) return null;

            Instruction size = graph.at(code.get(0));
            Instruction allocation = graph.at(code.get(1));
            if (!CodeGraph.isNarrowConst(size.getOpcode()) || allocation.getOpcode() != Opcode.NEW_ARRAY) return null;

            TwoRegisterInstruction array = (TwoRegisterInstruction) allocation;
            if (!((TypeReference) ((ReferenceInstruction) allocation).getReference()).getType().equals("[S")
                    || array.getRegisterB() != NpHelpers.reg(size)) {
                return null;
            }
            int length = ((NarrowLiteralInstruction) size).getNarrowLiteral();
            BitSet prefix = new BitSet();
            Instruction fill = graph.at(code.get(2));
            int storePosition;
            List<Short> contents;
            if (fill.getOpcode() == Opcode.FILL_ARRAY_DATA && NpHelpers.reg(fill) == array.getRegisterA()) {
                int payload = graph.payloadIndex(code.get(2));
                if (!(graph.at(payload) instanceof ArrayPayload data)
                        || data.getElementWidth() != 2
                        || length != data.getArrayElements().size()) {
                    return null;
                }
                contents = data.getArrayElements().stream().map(Number::shortValue).toList();
                prefix.set(payload);
                storePosition = 3;
            } else {
                if (code.size() < 7) return null;
                Instruction index = fill;
                Instruction value = graph.at(code.get(3));
                Instruction put = graph.at(code.get(4));
                if (length != 1
                        || !CodeGraph.isNarrowConst(index.getOpcode())
                        || !CodeGraph.isNarrowConst(value.getOpcode())
                        || ((NarrowLiteralInstruction) index).getNarrowLiteral() != 0
                        || put.getOpcode() != Opcode.APUT_SHORT) {
                    return null;
                }
                ThreeRegisterInstruction write = (ThreeRegisterInstruction) put;
                if (write.getRegisterA() != NpHelpers.reg(value)
                        || write.getRegisterB() != array.getRegisterA()
                        || write.getRegisterC() != NpHelpers.reg(index)
                        || write.getRegisterA() == write.getRegisterB()
                        || write.getRegisterC() == write.getRegisterB()
                        || write.getRegisterA() == write.getRegisterC()) {
                    return null;
                }
                contents = List.of((short) ((NarrowLiteralInstruction) value).getNarrowLiteral());
                storePosition = 5;
            }

            int store = code.get(storePosition);
            if (graph.at(store).getOpcode() != Opcode.SPUT_OBJECT
                    || NpHelpers.reg(graph.at(store)) != array.getRegisterA()
                    || graph.at(code.get(code.size() - 1)).getOpcode() != Opcode.RETURN_VOID) {
                return null;
            }
            prefix.set(0, store + 1);
            for (int i = store + 1; i < graph.size(); i++) {
                for (int target : graph.successors(i)) {
                    if (target <= store) return null;
                }
            }
            String field = Signatures.of((FieldReference) ((ReferenceInstruction) graph.at(store)).getReference());
            return new Initializer(field, List.copyOf(contents), array.getRegisterA(), store, prefix, code.size() == storePosition + 2);
        }
    }
}
