package me.naptila.deobfuscator.transformers.np.reflection;

import java.util.ArrayDeque;
import java.util.BitSet;
import java.util.Objects;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.RegisterLiveness;
import me.naptila.deobfuscator.transformers.np.support.ProxyInstructions;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.TypeReference;

/** Must-reference types and exact wrapper factories, merged across normal and exception edges. */
final class ReflectionTypes {
    record Fact(String type, int boxing) {
        Fact(String type) {
            this(type, -1);
        }
    }

    private final Fact[][] before;

    ReflectionTypes(Method method, CodeGraph graph) {
        before = new Fact[graph.size()][];
        if (graph.size() == 0) return;

        int size = graph.registers() + 1;
        Fact[] entry = new Fact[size];
        int words = AccessFlags.STATIC.isSet(method.getAccessFlags()) ? 0 : 1;
        for (var type : method.getParameterTypes()) {
            words += ProxyInstructions.wide(type.toString()) ? 2 : 1;
        }
        int register = graph.registers() - words;
        if (!AccessFlags.STATIC.isSet(method.getAccessFlags())) {
            entry[register++] = new Fact(method.getDefiningClass());
        }
        for (var type : method.getParameterTypes()) {
            String desc = type.toString();
            entry[register] = new Fact(desc);
            register += ProxyInstructions.wide(desc) ? 2 : 1;
        }

        before[0] = entry;
        ArrayDeque<Integer> work = new ArrayDeque<>();
        work.add(0);
        BitSet queued = new BitSet();
        queued.set(0);
        int budget = Math.max(10000, graph.size() * 256);
        while (!work.isEmpty()) {
            if (--budget == 0) throw new IllegalStateException("Reflection types did not converge");
            int at = work.removeFirst();
            queued.clear(at);
            Fact[] state = before[at];
            Fact[] out = state.clone();
            Instruction insn = graph.at(at);
            Opcode op = insn.getOpcode();
            String name = op.name;
            Fact pending = out[graph.registers()];
            out[graph.registers()] = null;
            int a = insn instanceof OneRegisterInstruction r ? r.getRegisterA() : -1;
            if (op.setsRegister()) {
                out[a] = null;
                if (op.setsWideRegister()) out[a + 1] = null;
            }
            if (CodeGraph.isMoveResult(op)) {
                out[a] = pending;
            } else if (op == Opcode.MOVE_EXCEPTION) {
                out[a] = new Fact("Ljava/lang/Throwable;");
            } else if (CodeGraph.isMove(op)) {
                out[a] = state[((TwoRegisterInstruction) insn).getRegisterB()];
            } else if (op == Opcode.CONST_STRING || op == Opcode.CONST_STRING_JUMBO) {
                out[a] = new Fact(ReflectionModel.STRING);
            } else if (op == Opcode.CONST_CLASS) {
                out[a] = new Fact("Ljava/lang/Class;");
            } else if (CodeGraph.isNarrowConst(op)) {
                out[a] = new Fact(((NarrowLiteralInstruction) insn).getNarrowLiteral() == 0 ? "null" : "I");
            } else if (op == Opcode.CHECK_CAST || op == Opcode.NEW_INSTANCE || op == Opcode.NEW_ARRAY) {
                String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                out[a] = op == Opcode.CHECK_CAST && state[a] != null && state[a].type().equals(type)
                        ? state[a]
                        : new Fact(type);
            } else if (op == Opcode.AGET_OBJECT) {
                Fact array = state[((ThreeRegisterInstruction) insn).getRegisterB()];
                if (array != null && array.type().startsWith("[")) {
                    out[a] = new Fact(array.type().substring(1));
                }
            } else if ((name.startsWith("iget") || name.startsWith("sget"))
                    && insn instanceof ReferenceInstruction ref && ref.getReference() instanceof FieldReference field) {
                out[a] = new Fact(field.getType());
            } else if (name.startsWith("invoke")
                    && insn instanceof ReferenceInstruction ref && ref.getReference() instanceof MethodReference call) {
                String type = call.getReturnType();
                // A dispatcher result remains Object here: only an actual CHECK_CAST proves its type.
                if (!type.equals("V")) out[graph.registers()] = new Fact(type);
                if (CodeGraph.isStaticInvoke(op)
                        && call.getName().equals("valueOf")
                        && call.getParameterTypes().size() == 1) {
                    String primitive = call.getParameterTypes().get(0).toString();
                    if (!ReflectionCode.reference(primitive)
                            && ReflectionCode.box(primitive).equals(call.getDefiningClass())
                            && type.equals(call.getDefiningClass())) {
                        out[graph.registers()] = new Fact(type, at);
                    }
                }
            }
            for (int next : graph.successors(at)) enqueue(next, out, work, queued);
            if (!graph.handlers(at).isEmpty()) {
                Fact[] exception = state.clone();
                exception[graph.registers()] = null;
                BitSet writes = RegisterLiveness.writes(insn);
                for (int reg = writes.nextSetBit(0); reg >= 0; reg = writes.nextSetBit(reg + 1)) {
                    exception[reg] = null;
                }
                for (int next : graph.handlers(at)) enqueue(next, exception, work, queued);
            }
        }
    }

    Fact get(int at, int register) {
        return before[at] == null ? null : before[at][register];
    }

    private void enqueue(int at, Fact[] state, ArrayDeque<Integer> work, BitSet queued) {
        boolean changed = false;
        if (before[at] == null) {
            before[at] = state.clone();
            changed = true;
        } else {
            for (int r = 0; r < state.length; r++) {
                Fact a = before[at][r];
                Fact b = state[r];
                if (Objects.equals(a, b)) continue;
                Fact merged;
                if (a == null || b == null) {
                    merged = null;
                } else if (a.type().equals(b.type())) {
                    merged = new Fact(a.type());
                } else if (a.type().equals("null") && ReflectionCode.reference(b.type())) {
                    merged = new Fact(b.type());
                } else if (b.type().equals("null") && ReflectionCode.reference(a.type())) {
                    merged = new Fact(a.type());
                } else if (ReflectionCode.reference(a.type()) && ReflectionCode.reference(b.type())) {
                    merged = new Fact(ReflectionModel.OBJECT);
                } else {
                    merged = null;
                }
                if (!Objects.equals(a, merged)) {
                    before[at][r] = merged;
                    changed = true;
                }
            }
        }
        if (changed && !queued.get(at)) {
            queued.set(at);
            work.add(at);
        }
    }
}
