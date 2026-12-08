package me.naptila.deobfuscator.dex;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.lang.reflect.Array;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.Key;
import java.security.MessageDigest;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.KeySpec;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.BitSet;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.zip.GZIPInputStream;
import javax.crypto.Cipher;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OffsetInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.instruction.WideLiteralInstruction;
import org.jf.dexlib2.iface.instruction.formats.ArrayPayload;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.iface.reference.TypeReference;
import org.jf.dexlib2.iface.value.BooleanEncodedValue;
import org.jf.dexlib2.iface.value.ByteEncodedValue;
import org.jf.dexlib2.iface.value.CharEncodedValue;
import org.jf.dexlib2.iface.value.EncodedValue;
import org.jf.dexlib2.iface.value.IntEncodedValue;
import org.jf.dexlib2.iface.value.LongEncodedValue;
import org.jf.dexlib2.iface.value.NullEncodedValue;
import org.jf.dexlib2.iface.value.ShortEncodedValue;
import org.jf.dexlib2.iface.value.StringEncodedValue;

/**
 * Bounded, pure Dalvik micro-interpreter for evaluating deterministic static helpers (such as
 * string decryptors) without executing untrusted native/I/O/reflection operations.
 */
public final class PureDexInterpreter {
    private static final int MAX_STEPS = 50_000;
    private static final int MAX_DEPTH = 16;
    private static final int MAX_ARRAY_LEN = 65_536;

    public record EvalResult(String value, BitSet mutatedArgs, Set<String> touchedClasses, boolean decodingPrimitive) {}

    private static final class Abort extends RuntimeException {
        Abort() { super(null, null, false, false); }
    }

    private static final class DexObject {
        final String type;
        final Map<String, Object> fields = new HashMap<>();
        DexObject(String type) { this.type = type; }
    }

    private static final class Uninit {
        final String type;
        Uninit(String type) { this.type = type; }
    }

    /** Distinguishes boxed primitive objects (e.g. Integer.valueOf(0)) from raw Dalvik int 0 / null. */
    private record Boxed(Object value) {}

    private static final class Session {
        int remainingSteps = MAX_STEPS;
        int depth = 0;
        int clinitDepth = 0;
        boolean inNestedStringCall = false;
        final Object[] trackedArgArrays;
        final BitSet mutatedArgs = new BitSet();
        final Set<String> touchedClasses = new HashSet<>();
        boolean decodingPrimitive;
        boolean directDecodingPrimitive;
        int nestedStringDecryptorCalls;
        Object singleNestedDecryptorResult;

        Session(Object[] trackedArgArrays) {
            this.trackedArgArrays = trackedArgArrays;
        }

        void markDecodingPrimitive() {
            if (clinitDepth > 0) return;
            decodingPrimitive = true;
            if (!inNestedStringCall) {
                directDecodingPrimitive = true;
            }
        }

        void markMutated(Object array) {
            if (array == null || trackedArgArrays == null) return;
            for (int k = 0; k < trackedArgArrays.length; k++) {
                if (trackedArgArrays[k] == array) mutatedArgs.set(k);
            }
        }
    }

    private final DexContext dex;
    private final Map<String, CodeGraph> graphs = new HashMap<>();
    private final Map<String, Map<String, Object>> staticFields = new HashMap<>();
    private final Map<String, Optional<Object>> immutableArrays = new HashMap<>();
    private final Set<String> impureClasses = new HashSet<>();
    private final Set<String> initializing = new HashSet<>();

    public PureDexInterpreter(DexContext dex) {
        this.dex = dex;
    }

    public Optional<Object> staticFieldValue(FieldReference field) {
        String owner = field.getDefiningClass();
        if (dex.classes().get(owner) == null) {
            return Optional.ofNullable(platformStaticField(owner, field.getName()));
        }
        Session session = new Session(null);
        try {
            ensureClinit(owner, session);
            Map<String, Object> fields = staticFields.get(owner);
            if (fields != null && fields.containsKey(fieldKey(field))) {
                return Optional.ofNullable(fields.get(fieldKey(field)));
            }
        } catch (RuntimeException ignored) {
            // Fall through to immutable private static final primitive array extraction.
        }
        return immutableStaticArray(field);
    }

    private Optional<Object> immutableStaticArray(FieldReference field) {
        String key = Signatures.of(field);
        return immutableArrays.computeIfAbsent(key, ignored -> extractImmutableStaticArray(field))
                .map(PureDexInterpreter::cloneIfArray);
    }

    private Optional<Object> extractImmutableStaticArray(FieldReference field) {
        String type = field.getType();
        if (!isImmutableArrayType(type)) return Optional.empty();
        ClassDef cls = dex.classes().get(field.getDefiningClass());
        if (cls == null) return Optional.empty();
        Field def = null;
        for (Field f : cls.getStaticFields()) {
            if (f.getName().equals(field.getName()) && f.getType().equals(type)) {
                def = f;
                break;
            }
        }
        if (def == null) return Optional.empty();
        int flags = def.getAccessFlags();
        if (!AccessFlags.STATIC.isSet(flags) || !AccessFlags.FINAL.isSet(flags)) return Optional.empty();
        boolean isPrivate = AccessFlags.PRIVATE.isSet(flags);
        if (!isPrivate && !type.equals("[Ljava/lang/String;")) return Optional.empty();
        String targetSig = Signatures.of(field);
        Method clinit = null;
        int sputIndex = -1;
        // Require exactly one sput-object in <clinit> and zero writes anywhere else in scope.
        Iterable<? extends Method> writeScope = isPrivate ? cls.getMethods() : dex.methods().values();
        for (Method m : writeScope) {
            if (m.getImplementation() == null) continue;
            CodeGraph g = graph(m);
            boolean isClinit = m.getDefiningClass().equals(cls.getType()) && m.getName().equals("<clinit>");
            for (int i = 0; i < g.size(); i++) {
                Instruction insn = g.at(i);
                if (insn.getOpcode() == Opcode.SPUT_OBJECT
                        && insn instanceof ReferenceInstruction ref
                        && ref.getReference() instanceof FieldReference fr
                        && Signatures.of(fr).equals(targetSig)) {
                    if (!isClinit || sputIndex >= 0) return Optional.empty();
                    clinit = m;
                    sputIndex = i;
                }
            }
        }
        if (clinit == null || sputIndex < 0) return Optional.empty();
        CodeGraph cg = graph(clinit);
        int blockStart = 0;
        int blockEnd = cg.size();
        for (int leader : cg.leaders()) {
            if (leader <= sputIndex) blockStart = leader;
            else {
                blockEnd = leader;
                break;
            }
        }
        int arrReg = ((OneRegisterInstruction) cg.at(sputIndex)).getRegisterA();
        // Evaluate straight-line local constants + array init within the single basic block containing sput-object.
        // Supports both (new-array; fill/aput; sput-object) and (new-array; sput-object; [sget-object]; aput-object).
        Constants state = new Constants();
        int allocIndex = -1;
        int initEnd = sputIndex;
        Object arr = null;
        for (int i = blockStart; i < blockEnd; i++) {
            Instruction insn = cg.at(i);
            Opcode op = insn.getOpcode();
            if (i < sputIndex && op == Opcode.NEW_ARRAY && ((OneRegisterInstruction) insn).getRegisterA() == arrReg) {
                var two = (TwoRegisterInstruction) insn;
                String arrType = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                if (!arrType.equals(type)) return Optional.empty();
                Object lenObj = state.get(two.getRegisterB());
                if (!(lenObj instanceof Integer len) || len < 0 || len > MAX_ARRAY_LEN) return Optional.empty();
                try {
                    arr = allocateArray(type, len);
                } catch (RuntimeException e) {
                    return Optional.empty();
                }
                allocIndex = i;
                state.put(arrReg, null);
                continue;
            }
            if (i == sputIndex) {
                if (arr == null) return Optional.empty();
                continue;
            }
            if (i > sputIndex && op == Opcode.SGET_OBJECT
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof FieldReference fr
                    && Signatures.of(fr).equals(targetSig)) {
                arrReg = ((OneRegisterInstruction) insn).getRegisterA();
                state.put(arrReg, null);
                initEnd = i;
                continue;
            }
            if (allocIndex >= 0 && op == Opcode.FILL_ARRAY_DATA && ((OneRegisterInstruction) insn).getRegisterA() == arrReg) {
                int payloadIdx = cg.index(cg.address(i) + ((OffsetInstruction) insn).getCodeOffset());
                if (!(cg.at(payloadIdx) instanceof ArrayPayload payload)) return Optional.empty();
                try {
                    fillArray(arr, payload);
                } catch (RuntimeException e) {
                    return Optional.empty();
                }
                if (i > initEnd) initEnd = i;
                continue;
            }
            if (allocIndex >= 0 && isPrimitiveAput(op) && ((ThreeRegisterInstruction) insn).getRegisterB() == arrReg) {
                var three = (ThreeRegisterInstruction) insn;
                Object idxObj = state.get(three.getRegisterC());
                Object valObj = state.get(three.getRegisterA());
                if (!(idxObj instanceof Integer idx) || !(valObj instanceof Integer val)) return Optional.empty();
                try {
                    putArrayElem(op, arr, idx, val);
                } catch (RuntimeException e) {
                    return Optional.empty();
                }
                if (i > initEnd) initEnd = i;
                continue;
            }
            if (allocIndex >= 0 && op == Opcode.APUT_OBJECT && arr instanceof String[] strArr
                    && ((ThreeRegisterInstruction) insn).getRegisterB() == arrReg) {
                var three = (ThreeRegisterInstruction) insn;
                Object idxObj = state.get(three.getRegisterC());
                Object valObj = state.get(three.getRegisterA());
                if (!(idxObj instanceof Integer idx) || !(valObj instanceof String strVal)
                        || idx < 0 || idx >= strArr.length) {
                    return Optional.empty();
                }
                strArr[idx] = strVal;
                if (i > initEnd) initEnd = i;
                continue;
            }
            if (i > sputIndex) {
                if (op == Opcode.RETURN_VOID || CodeGraph.isGoto(op) || CodeGraph.isIf(op) || CodeGraph.isSwitch(op)) {
                    break;
                }
                if (RegisterLiveness.reads(insn).get(arrReg)) {
                    return Optional.empty();
                }
                if (RegisterLiveness.writes(insn).get(arrReg)) {
                    arrReg = -1;
                }
            } else if (allocIndex >= 0 && (RegisterLiveness.reads(insn).get(arrReg) || RegisterLiveness.writes(insn).get(arrReg))) {
                return Optional.empty();
            }
            ConstantEvaluator.step(insn, state);
        }
        if (arr == null) return Optional.empty();
        // Verify no method in scope mutates elements of this static array outside its <clinit> initialization.
        for (Method m : writeScope) {
            if (m.getImplementation() == null) continue;
            CodeGraph g = graph(m);
            if (!readsStaticField(g, targetSig)) continue;
            for (int i = 0; i < g.size(); i++) {
                if (m == clinit && i >= allocIndex && i <= initEnd) continue;
                if (matchesArrayAput(g.at(i).getOpcode(), type)) {
                    return Optional.empty();
                }
            }
        }
        return Optional.of(arr);
    }

    private static boolean matchesArrayAput(Opcode op, String arrayType) {
        return switch (arrayType) {
            case "[Ljava/lang/String;" -> op == Opcode.APUT_OBJECT;
            case "[B" -> op == Opcode.APUT_BYTE;
            case "[Z" -> op == Opcode.APUT_BOOLEAN;
            case "[C" -> op == Opcode.APUT_CHAR;
            case "[S" -> op == Opcode.APUT_SHORT;
            case "[I" -> op == Opcode.APUT;
            case "[J" -> op == Opcode.APUT_WIDE;
            default -> false;
        };
    }

    private static boolean isImmutableArrayType(String type) {
        return isPrimitiveArrayType(type) || type.equals("[Ljava/lang/String;");
    }

    private static boolean readsStaticField(CodeGraph g, String fieldSig) {
        for (int i = 0; i < g.size(); i++) {
            Instruction insn = g.at(i);
            if (insn.getOpcode() == Opcode.SGET_OBJECT
                    && insn instanceof ReferenceInstruction ref
                    && ref.getReference() instanceof FieldReference fr
                    && Signatures.of(fr).equals(fieldSig)) {
                return true;
            }
        }
        return false;
    }

    private static boolean isPrimitiveArrayType(String type) {
        return switch (type) {
            case "[B", "[C", "[S", "[I", "[J", "[Z" -> true;
            default -> false;
        };
    }

    private static boolean isPrimitiveAput(Opcode op) {
        return switch (op) {
            case APUT, APUT_WIDE, APUT_BOOLEAN, APUT_BYTE, APUT_CHAR, APUT_SHORT -> true;
            default -> false;
        };
    }

    public Optional<EvalResult> evalString(Method method, Object[] args) {
        if (method == null || method.getImplementation() == null) return Optional.empty();
        if (!AccessFlags.STATIC.isSet(method.getAccessFlags())) return Optional.empty();
        if (!method.getReturnType().equals("Ljava/lang/String;")) return Optional.empty();
        Object[] copied = new Object[args.length];
        for (int i = 0; i < args.length; i++) copied[i] = cloneIfArray(args[i]);
        Session session = new Session(copied);
        try {
            ensureClinit(method.getDefiningClass(), session);
            Object result = execute(method, copied, session, null);
            if (!(result instanceof String s)) return Optional.empty();
            boolean isDecryptor = session.directDecodingPrimitive
                    || (session.nestedStringDecryptorCalls == 1
                        && result == session.singleNestedDecryptorResult
                        && isStraightLineDelegator(method));
            return Optional.of(new EvalResult(s, session.mutatedArgs, session.touchedClasses, isDecryptor));
        } catch (RuntimeException e) {
            return Optional.empty();
        }
    }

    private CodeGraph graph(Method method) {
        return graphs.computeIfAbsent(Signatures.of(method), ignored -> new CodeGraph(method.getImplementation()));
    }

    private void ensureClinit(String owner, Session session) {
        ClassDef cls = dex.classes().get(owner);
        if (cls == null) return;
        session.touchedClasses.add(owner);
        if (staticFields.containsKey(owner)) return;
        if (impureClasses.contains(owner) || !initializing.add(owner)) throw new Abort();
        Map<String, Object> fields = new HashMap<>();
        for (Field f : cls.getStaticFields()) {
            fields.put(fieldKey(f), initialValue(f));
        }
        staticFields.put(owner, fields);
        try {
            Method clinit = findDirectMethod(cls, "<clinit>", "()V");
            if (clinit != null && clinit.getImplementation() != null) {
                session.clinitDepth++;
                try {
                    execute(clinit, new Object[0], session, owner);
                } finally {
                    session.clinitDepth--;
                }
            }
        } catch (RuntimeException e) {
            staticFields.remove(owner);
            impureClasses.add(owner);
            throw new Abort();
        } finally {
            initializing.remove(owner);
        }
    }

    private Object execute(Method method, Object[] args, Session session, String clinitOwner) {
        if (session.depth >= MAX_DEPTH) throw new Abort();
        if (method.getImplementation() == null) throw new Abort();
        session.depth++;
        try {
            CodeGraph graph = graph(method);
            int regCount = graph.registers();
            Object[] regs = new Object[regCount];
            List<? extends CharSequence> params = method.getParameterTypes();
            boolean isStatic = AccessFlags.STATIC.isSet(method.getAccessFlags());
            int inSlots = isStatic ? 0 : 1;
            for (CharSequence p : params) inSlots += isWideType(p.toString()) ? 2 : 1;
            int slot = regCount - inSlots;
            if (slot < 0) throw new Abort();
            int argIdx = 0;
            if (!isStatic) {
                if (argIdx >= args.length) throw new Abort();
                regs[slot++] = args[argIdx++];
            }
            for (CharSequence p : params) {
                if (argIdx >= args.length) throw new Abort();
                String pt = p.toString();
                Object val = args[argIdx++];
                if (isReferenceType(pt)) val = asObject(val);
                regs[slot++] = val;
                if (isWideType(pt)) regs[slot++] = null;
            }

            Object pendingResult = null;
            int pc = 0;
            while (pc >= 0 && pc < graph.size()) {
                if (--session.remainingSteps < 0) throw new Abort();
                Instruction insn = graph.at(pc);
                Opcode op = insn.getOpcode();
                switch (op) {
                    case NOP -> pc++;
                    case MOVE, MOVE_FROM16, MOVE_16, MOVE_OBJECT, MOVE_OBJECT_FROM16, MOVE_OBJECT_16 -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = regs[t.getRegisterB()];
                        pc++;
                    }
                    case MOVE_WIDE, MOVE_WIDE_FROM16, MOVE_WIDE_16 -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = regs[t.getRegisterB()];
                        regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case MOVE_RESULT, MOVE_RESULT_OBJECT -> {
                        regs[((OneRegisterInstruction) insn).getRegisterA()] = pendingResult;
                        pendingResult = null;
                        pc++;
                    }
                    case MOVE_RESULT_WIDE -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        regs[r] = pendingResult;
                        regs[r + 1] = null;
                        pendingResult = null;
                        pc++;
                    }
                    case RETURN_VOID -> { return null; }
                    case RETURN, RETURN_WIDE -> { return regs[((OneRegisterInstruction) insn).getRegisterA()]; }
                    case RETURN_OBJECT -> { return asObject(regs[((OneRegisterInstruction) insn).getRegisterA()]); }
                    case CONST_4, CONST_16, CONST, CONST_HIGH16 -> {
                        regs[((OneRegisterInstruction) insn).getRegisterA()] = ((NarrowLiteralInstruction) insn).getNarrowLiteral();
                        pc++;
                    }
                    case CONST_WIDE_16, CONST_WIDE_32, CONST_WIDE, CONST_WIDE_HIGH16 -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        regs[r] = ((WideLiteralInstruction) insn).getWideLiteral();
                        regs[r + 1] = null;
                        pc++;
                    }
                    case CONST_STRING, CONST_STRING_JUMBO -> {
                        regs[((OneRegisterInstruction) insn).getRegisterA()] =
                                ((StringReference) ((ReferenceInstruction) insn).getReference()).getString();
                        pc++;
                    }
                    case CHECK_CAST -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        Object obj = asObject(regs[r]);
                        String targetType = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                        if (obj != null && !isInstance(obj, targetType)) throw new Abort();
                        regs[r] = obj;
                        pc++;
                    }
                    case INSTANCE_OF -> {
                        var t = (TwoRegisterInstruction) insn;
                        Object obj = asObject(regs[t.getRegisterB()]);
                        String targetType = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                        regs[t.getRegisterA()] = (obj != null && isInstance(obj, targetType)) ? 1 : 0;
                        pc++;
                    }
                    case ARRAY_LENGTH -> {
                        var t = (TwoRegisterInstruction) insn;
                        Object arr = asObject(regs[t.getRegisterB()]);
                        if (arr == null || !arr.getClass().isArray()) throw new Abort();
                        regs[t.getRegisterA()] = Array.getLength(arr);
                        pc++;
                    }
                    case NEW_INSTANCE -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                        if (dex.classes().containsKey(type)) {
                            ensureClinit(type, session);
                            regs[r] = new DexObject(type);
                        } else if (isConstructiblePlatform(type)) {
                            regs[r] = new Uninit(type);
                        } else {
                            throw new Abort();
                        }
                        pc++;
                    }
                    case NEW_ARRAY -> {
                        var t = (TwoRegisterInstruction) insn;
                        int len = asInt(regs[t.getRegisterB()]);
                        if (len < 0 || len > MAX_ARRAY_LEN) throw new Abort();
                        String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                        regs[t.getRegisterA()] = allocateArray(type, len);
                        pc++;
                    }
                    case FILLED_NEW_ARRAY, FILLED_NEW_ARRAY_RANGE -> {
                        String type = ((TypeReference) ((ReferenceInstruction) insn).getReference()).getType();
                        int[] argRegs = ConstantEvaluator.arguments(insn);
                        Object arr = allocateArray(type, argRegs.length);
                        for (int k = 0; k < argRegs.length; k++) {
                            setArrayElem(arr, k, regs[argRegs[k]], type);
                        }
                        pendingResult = arr;
                        pc++;
                    }
                    case FILL_ARRAY_DATA -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        Object arr = asObject(regs[r]);
                        if (arr == null) throw new Abort();
                        int payloadIdx = graph.index(graph.address(pc) + ((OffsetInstruction) insn).getCodeOffset());
                        if (!(graph.at(payloadIdx) instanceof ArrayPayload payload)) throw new Abort();
                        fillArray(arr, payload);
                        session.markMutated(arr);
                        pc++;
                    }
                    case GOTO, GOTO_16, GOTO_32 ->
                            pc = graph.index(graph.address(pc) + ((OffsetInstruction) insn).getCodeOffset());
                    case PACKED_SWITCH, SPARSE_SWITCH -> {
                        int key = asInt(regs[((OneRegisterInstruction) insn).getRegisterA()]);
                        pc = graph.switchTarget(pc, key);
                    }
                    case IF_EQ, IF_NE, IF_LT, IF_GE, IF_GT, IF_LE,
                         IF_EQZ, IF_NEZ, IF_LTZ, IF_GEZ, IF_GTZ, IF_LEZ -> {
                        boolean taken = evalBranch(op, insn, regs);
                        pc = taken ? graph.index(graph.address(pc) + ((OffsetInstruction) insn).getCodeOffset()) : pc + 1;
                    }
                    case CMP_LONG -> {
                        var t = (ThreeRegisterInstruction) insn;
                        regs[t.getRegisterA()] = Long.compare(asLong(regs[t.getRegisterB()]), asLong(regs[t.getRegisterC()]));
                        pc++;
                    }
                    case AGET, AGET_WIDE, AGET_OBJECT, AGET_BOOLEAN, AGET_BYTE, AGET_CHAR, AGET_SHORT -> {
                        var t = (ThreeRegisterInstruction) insn;
                        Object arr = asObject(regs[t.getRegisterB()]);
                        int idx = asInt(regs[t.getRegisterC()]);
                        regs[t.getRegisterA()] = getArrayElem(op, arr, idx);
                        if (op == Opcode.AGET_WIDE) regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case APUT, APUT_WIDE, APUT_OBJECT, APUT_BOOLEAN, APUT_BYTE, APUT_CHAR, APUT_SHORT -> {
                        var t = (ThreeRegisterInstruction) insn;
                        Object arr = asObject(regs[t.getRegisterB()]);
                        int idx = asInt(regs[t.getRegisterC()]);
                        putArrayElem(op, arr, idx, regs[t.getRegisterA()]);
                        session.markMutated(arr);
                        pc++;
                    }
                    case IGET, IGET_WIDE, IGET_OBJECT, IGET_BOOLEAN, IGET_BYTE, IGET_CHAR, IGET_SHORT -> {
                        var t = (TwoRegisterInstruction) insn;
                        Object recv = asObject(regs[t.getRegisterB()]);
                        if (!(recv instanceof DexObject obj)) throw new Abort();
                        FieldReference ref = (FieldReference) ((ReferenceInstruction) insn).getReference();
                        Object val = obj.fields.get(resolveInstanceFieldKey(obj.type, ref));
                        regs[t.getRegisterA()] = val != null ? val : defaultValue(ref.getType());
                        if (op == Opcode.IGET_WIDE) regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case IPUT, IPUT_WIDE, IPUT_OBJECT, IPUT_BOOLEAN, IPUT_BYTE, IPUT_CHAR, IPUT_SHORT -> {
                        var t = (TwoRegisterInstruction) insn;
                        Object recv = asObject(regs[t.getRegisterB()]);
                        if (!(recv instanceof DexObject obj)) throw new Abort();
                        FieldReference ref = (FieldReference) ((ReferenceInstruction) insn).getReference();
                        Object val = op == Opcode.IPUT_OBJECT ? asObject(regs[t.getRegisterA()]) : regs[t.getRegisterA()];
                        obj.fields.put(resolveInstanceFieldKey(obj.type, ref), val);
                        pc++;
                    }
                    case SGET, SGET_WIDE, SGET_OBJECT, SGET_BOOLEAN, SGET_BYTE, SGET_CHAR, SGET_SHORT -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        FieldReference ref = (FieldReference) ((ReferenceInstruction) insn).getReference();
                        regs[r] = readStaticField(ref, session);
                        if (op == Opcode.SGET_WIDE) regs[r + 1] = null;
                        pc++;
                    }
                    case SPUT, SPUT_WIDE, SPUT_OBJECT, SPUT_BOOLEAN, SPUT_BYTE, SPUT_CHAR, SPUT_SHORT -> {
                        FieldReference ref = (FieldReference) ((ReferenceInstruction) insn).getReference();
                        if (clinitOwner == null || !clinitOwner.equals(ref.getDefiningClass())) throw new Abort();
                        Map<String, Object> fields = staticFields.get(clinitOwner);
                        if (fields == null) throw new Abort();
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        Object val = op == Opcode.SPUT_OBJECT ? asObject(regs[r]) : regs[r];
                        fields.put(fieldKey(ref), val);
                        pc++;
                    }
                    case INVOKE_STATIC, INVOKE_STATIC_RANGE,
                         INVOKE_DIRECT, INVOKE_DIRECT_RANGE,
                         INVOKE_VIRTUAL, INVOKE_VIRTUAL_RANGE,
                         INVOKE_SUPER, INVOKE_SUPER_RANGE,
                         INVOKE_INTERFACE, INVOKE_INTERFACE_RANGE -> {
                        MethodReference ref = (MethodReference) ((ReferenceInstruction) insn).getReference();
                        pendingResult = invoke(op, ref, ConstantEvaluator.arguments(insn), regs, session, clinitOwner);
                        pc++;
                    }
                    case NEG_INT -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = -asInt(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case NOT_INT -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = ~asInt(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case NEG_LONG -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = -asLong(regs[t.getRegisterB()]);
                        regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case NOT_LONG -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = ~asLong(regs[t.getRegisterB()]);
                        regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case INT_TO_LONG -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = (long) asInt(regs[t.getRegisterB()]);
                        regs[t.getRegisterA() + 1] = null;
                        pc++;
                    }
                    case LONG_TO_INT -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = (int) asLong(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case INT_TO_BYTE -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = (int) (byte) asInt(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case INT_TO_CHAR -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = (int) (char) asInt(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case INT_TO_SHORT -> {
                        var t = (TwoRegisterInstruction) insn;
                        regs[t.getRegisterA()] = (int) (short) asInt(regs[t.getRegisterB()]);
                        pc++;
                    }
                    case ADD_INT, ADD_INT_2ADDR, ADD_INT_LIT16, ADD_INT_LIT8,
                         SUB_INT, SUB_INT_2ADDR,
                         RSUB_INT, RSUB_INT_LIT8,
                         MUL_INT, MUL_INT_2ADDR, MUL_INT_LIT16, MUL_INT_LIT8,
                         DIV_INT, DIV_INT_2ADDR, DIV_INT_LIT16, DIV_INT_LIT8,
                         REM_INT, REM_INT_2ADDR, REM_INT_LIT16, REM_INT_LIT8,
                         AND_INT, AND_INT_2ADDR, AND_INT_LIT16, AND_INT_LIT8,
                         OR_INT, OR_INT_2ADDR, OR_INT_LIT16, OR_INT_LIT8,
                         XOR_INT, XOR_INT_2ADDR, XOR_INT_LIT16, XOR_INT_LIT8,
                         SHL_INT, SHL_INT_2ADDR, SHL_INT_LIT8,
                         SHR_INT, SHR_INT_2ADDR, SHR_INT_LIT8,
                         USHR_INT, USHR_INT_2ADDR, USHR_INT_LIT8 -> {
                        regs[((OneRegisterInstruction) insn).getRegisterA()] = evalIntOp(op, insn, regs);
                        pc++;
                    }
                    case ADD_LONG, ADD_LONG_2ADDR,
                         SUB_LONG, SUB_LONG_2ADDR,
                         MUL_LONG, MUL_LONG_2ADDR,
                         DIV_LONG, DIV_LONG_2ADDR,
                         REM_LONG, REM_LONG_2ADDR,
                         AND_LONG, AND_LONG_2ADDR,
                         OR_LONG, OR_LONG_2ADDR,
                         XOR_LONG, XOR_LONG_2ADDR,
                         SHL_LONG, SHL_LONG_2ADDR,
                         SHR_LONG, SHR_LONG_2ADDR,
                         USHR_LONG, USHR_LONG_2ADDR -> {
                        int r = ((OneRegisterInstruction) insn).getRegisterA();
                        regs[r] = evalLongOp(op, insn, regs);
                        regs[r + 1] = null;
                        pc++;
                    }
                    default -> throw new Abort();
                }
            }
            throw new Abort();
        } finally {
            session.depth--;
        }
    }

    private Object invoke(Opcode op, MethodReference ref, int[] argRegs, Object[] regs, Session session, String clinitOwner) {
        boolean isStatic = op == Opcode.INVOKE_STATIC || op == Opcode.INVOKE_STATIC_RANGE;
        List<? extends CharSequence> params = ref.getParameterTypes();
        Object[] callArgs = new Object[(isStatic ? 0 : 1) + params.size()];
        int regPos = 0;
        int outPos = 0;
        if (!isStatic) {
            Object recv = regs[argRegs[regPos++]];
            callArgs[outPos++] = (ref.getName().equals("<init>") && recv instanceof Uninit) ? recv : asObject(recv);
        }
        for (CharSequence p : params) {
            String pt = p.toString();
            Object v = regs[argRegs[regPos]];
            callArgs[outPos++] = isReferenceType(pt) ? asObject(v) : v;
            regPos += isWideType(pt) ? 2 : 1;
        }

        // Uninitialized platform object constructor
        if (!isStatic && ref.getName().equals("<init>") && callArgs[0] instanceof Uninit uninit) {
            Object created = constructPlatform(uninit.type, ref, callArgs, session);
            for (int i = 0; i < regs.length; i++) {
                if (regs[i] == uninit) regs[i] = created;
            }
            return null;
        }

        // Object.<init> on DexObject is a no-op
        if (!isStatic && ref.getDefiningClass().equals("Ljava/lang/Object;") && ref.getName().equals("<init>")) {
            return null;
        }

        // Resolve DEX-defined method
        if (isStatic) {
            Method target = findStaticOrDirect(ref);
            if (target != null) {
                ensureClinit(target.getDefiningClass(), session);
                return invokeDexMethod(target, callArgs, session, clinitOwner);
            }
        } else if (callArgs[0] instanceof DexObject obj) {
            Method target = switch (op) {
                case INVOKE_DIRECT, INVOKE_DIRECT_RANGE -> findStaticOrDirect(ref);
                case INVOKE_SUPER, INVOKE_SUPER_RANGE -> resolveVirtual(superclassOf(ref.getDefiningClass()), ref);
                default -> resolveVirtual(obj.type, ref);
            };
            if (target != null) {
                return invokeDexMethod(target, callArgs, session, clinitOwner);
            }
        }

        // Whitelisted pure platform API
        return invokePlatform(ref, callArgs, session);
    }

    private Object invokeDexMethod(Method target, Object[] callArgs, Session session, String clinitOwner) {
        if (session.clinitDepth == 0 && session.depth == 1 && target.getReturnType().equals("Ljava/lang/String;")) {
            boolean prevAny = session.decodingPrimitive;
            boolean prevInNested = session.inNestedStringCall;
            session.decodingPrimitive = false;
            session.inNestedStringCall = true;
            try {
                Object res = execute(target, callArgs, session, clinitOwner);
                if (session.decodingPrimitive) {
                    session.nestedStringDecryptorCalls++;
                    if (session.nestedStringDecryptorCalls == 1) {
                        session.singleNestedDecryptorResult = res;
                    } else {
                        session.singleNestedDecryptorResult = null;
                    }
                }
                return res;
            } finally {
                session.decodingPrimitive = prevAny || session.decodingPrimitive;
                session.inNestedStringCall = prevInNested;
            }
        }
        return execute(target, callArgs, session, clinitOwner);
    }

    private boolean isStraightLineDelegator(Method method) {
        CodeGraph g = graph(method);
        for (int i = 0; i < g.size(); i++) {
            Opcode op = g.at(i).getOpcode();
            if (op.name.startsWith("if-") || op == Opcode.PACKED_SWITCH || op == Opcode.SPARSE_SWITCH) {
                return false;
            }
        }
        return true;
    }

    private Method findStaticOrDirect(MethodReference ref) {
        Method direct = dex.methods().get(Signatures.of(ref));
        if (direct != null) return direct;
        String current = ref.getDefiningClass();
        while (current != null) {
            ClassDef cls = dex.classes().get(current);
            if (cls == null) return null;
            for (Method m : cls.getMethods()) {
                if (m.getName().equals(ref.getName()) && sameDescriptor(m, ref)) return m;
            }
            current = cls.getSuperclass();
        }
        return null;
    }

    private Method resolveVirtual(String startType, MethodReference ref) {
        String current = startType;
        while (current != null) {
            ClassDef cls = dex.classes().get(current);
            if (cls == null) return null;
            for (Method m : cls.getVirtualMethods()) {
                if (m.getName().equals(ref.getName()) && sameDescriptor(m, ref)) return m;
            }
            current = cls.getSuperclass();
        }
        return null;
    }

    private String superclassOf(String type) {
        ClassDef cls = dex.classes().get(type);
        return cls == null ? null : cls.getSuperclass();
    }

    private String resolveInstanceFieldKey(String objectType, FieldReference ref) {
        String current = objectType;
        while (current != null) {
            ClassDef cls = dex.classes().get(current);
            if (cls == null) break;
            for (Field f : cls.getInstanceFields()) {
                if (f.getName().equals(ref.getName()) && f.getType().equals(ref.getType())) {
                    return current + "->" + f.getName() + ":" + f.getType();
                }
            }
            current = cls.getSuperclass();
        }
        return ref.getDefiningClass() + "->" + ref.getName() + ":" + ref.getType();
    }

    private Object readStaticField(FieldReference ref, Session session) {
        String owner = ref.getDefiningClass();
        if (dex.classes().containsKey(owner)) {
            try {
                ensureClinit(owner, session);
                Map<String, Object> fields = staticFields.get(owner);
                if (fields == null) throw new Abort();
                Object val = fields.get(fieldKey(ref));
                return val != null ? val : defaultValue(ref.getType());
            } catch (Abort abort) {
                Optional<Object> fallback = immutableStaticArray(ref);
                if (fallback.isPresent()) return fallback.get();
                throw abort;
            }
        }
        Object platform = platformStaticField(owner, ref.getName());
        if (platform != null) return platform;
        throw new Abort();
    }

    private static Object platformStaticField(String owner, String name) {
        if (owner.equals("Ljava/nio/charset/StandardCharsets;")) {
            return switch (name) {
                case "UTF_8" -> StandardCharsets.UTF_8;
                case "US_ASCII" -> StandardCharsets.US_ASCII;
                case "ISO_8859_1" -> StandardCharsets.ISO_8859_1;
                case "UTF_16" -> StandardCharsets.UTF_16;
                case "UTF_16BE" -> StandardCharsets.UTF_16BE;
                case "UTF_16LE" -> StandardCharsets.UTF_16LE;
                default -> null;
            };
        }
        return null;
    }

    private static boolean isConstructiblePlatform(String type) {
        return switch (type) {
            case "Ljava/lang/String;",
                 "Ljava/lang/StringBuilder;",
                 "Ljava/lang/StringBuffer;",
                 "Ljavax/crypto/spec/PBEKeySpec;",
                 "Ljavax/crypto/spec/SecretKeySpec;",
                 "Ljavax/crypto/spec/IvParameterSpec;",
                 "Ljava/io/ByteArrayOutputStream;",
                 "Ljava/io/ByteArrayInputStream;" -> true;
            default -> false;
        };
    }

    private static Object constructPlatform(String type, MethodReference ref, Object[] args, Session session) {
        String sig = Signatures.of(ref);
        try {
            return switch (sig) {
                case "Ljava/lang/String;-><init>([B)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], StandardCharsets.UTF_8);
                }
                case "Ljava/lang/String;-><init>([BLjava/nio/charset/Charset;)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], (Charset) args[2]);
                }
                case "Ljava/lang/String;-><init>([BLjava/lang/String;)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], (String) args[2]);
                }
                case "Ljava/lang/String;-><init>([BII)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], asInt(args[2]), asInt(args[3]), StandardCharsets.UTF_8);
                }
                case "Ljava/lang/String;-><init>([BIILjava/nio/charset/Charset;)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], asInt(args[2]), asInt(args[3]), (Charset) args[4]);
                }
                case "Ljava/lang/String;-><init>([BIILjava/lang/String;)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((byte[]) args[1], asInt(args[2]), asInt(args[3]), (String) args[4]);
                }
                case "Ljava/lang/String;-><init>([C)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((char[]) args[1]);
                }
                case "Ljava/lang/String;-><init>([CII)V" -> {
                    session.markDecodingPrimitive();
                    yield new String((char[]) args[1], asInt(args[2]), asInt(args[3]));
                }
                case "Ljava/lang/String;-><init>(Ljava/lang/String;)V" -> new String((String) args[1]);
                case "Ljava/lang/StringBuilder;-><init>()V" -> new StringBuilder();
                case "Ljava/lang/StringBuilder;-><init>(I)V" -> new StringBuilder(asInt(args[1]));
                case "Ljava/lang/StringBuilder;-><init>(Ljava/lang/String;)V" -> new StringBuilder((String) args[1]);
                case "Ljava/lang/StringBuffer;-><init>()V" -> new StringBuffer();
                case "Ljava/lang/StringBuffer;-><init>(I)V" -> new StringBuffer(asInt(args[1]));
                case "Ljava/lang/StringBuffer;-><init>(Ljava/lang/String;)V" -> new StringBuffer((String) args[1]);
                case "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BII)V" ->
                        new PBEKeySpec((char[]) args[1], (byte[]) args[2], asInt(args[3]), asInt(args[4]));
                case "Ljavax/crypto/spec/PBEKeySpec;-><init>([C[BI)V" ->
                        new PBEKeySpec((char[]) args[1], (byte[]) args[2], asInt(args[3]));
                case "Ljavax/crypto/spec/SecretKeySpec;-><init>([BLjava/lang/String;)V" ->
                        new SecretKeySpec((byte[]) args[1], (String) args[2]);
                case "Ljavax/crypto/spec/SecretKeySpec;-><init>([BIILjava/lang/String;)V" ->
                        new SecretKeySpec((byte[]) args[1], asInt(args[2]), asInt(args[3]), (String) args[4]);
                case "Ljavax/crypto/spec/IvParameterSpec;-><init>([B)V" ->
                        new IvParameterSpec((byte[]) args[1]);
                case "Ljavax/crypto/spec/IvParameterSpec;-><init>([BII)V" ->
                        new IvParameterSpec((byte[]) args[1], asInt(args[2]), asInt(args[3]));
                case "Ljava/io/ByteArrayOutputStream;-><init>()V" -> new ByteArrayOutputStream();
                case "Ljava/io/ByteArrayOutputStream;-><init>(I)V" -> new ByteArrayOutputStream(asInt(args[1]));
                case "Ljava/io/ByteArrayInputStream;-><init>([B)V" -> new ByteArrayInputStream((byte[]) args[1]);
                default -> throw new Abort();
            };
        } catch (Abort a) {
            throw a;
        } catch (Exception e) {
            throw new Abort();
        }
    }

    private static Object invokePlatform(MethodReference ref, Object[] args, Session session) {
        String sig = Signatures.of(ref);
        try {
            return switch (sig) {
                case "Ljava/lang/String;->length()I" -> ((String) args[0]).length();
                case "Ljava/lang/String;->charAt(I)C" -> (int) ((String) args[0]).charAt(asInt(args[1]));
                case "Ljava/lang/String;->substring(I)Ljava/lang/String;" -> ((String) args[0]).substring(asInt(args[1]));
                case "Ljava/lang/String;->substring(II)Ljava/lang/String;" ->
                        ((String) args[0]).substring(asInt(args[1]), asInt(args[2]));
                case "Ljava/lang/String;->getBytes()[B" -> ((String) args[0]).getBytes(StandardCharsets.UTF_8);
                case "Ljava/lang/String;->getBytes(Ljava/nio/charset/Charset;)[B" ->
                        ((String) args[0]).getBytes((Charset) args[1]);
                case "Ljava/lang/String;->getBytes(Ljava/lang/String;)[B" -> ((String) args[0]).getBytes((String) args[1]);
                case "Ljava/lang/String;->toCharArray()[C" -> ((String) args[0]).toCharArray();
                case "Ljava/lang/String;->equals(Ljava/lang/Object;)Z" -> ((String) args[0]).equals(args[1]) ? 1 : 0;
                case "Ljava/lang/Object;->hashCode()I" -> {
                    if (args[0] instanceof String s) yield s.hashCode();
                    throw new Abort();
                }
                case "Ljava/lang/String;->hashCode()I" -> ((String) args[0]).hashCode();
                case "Ljava/lang/String;->indexOf(I)I" -> ((String) args[0]).indexOf(asInt(args[1]));
                case "Ljava/lang/String;->indexOf(Ljava/lang/String;)I" -> ((String) args[0]).indexOf((String) args[1]);
                case "Ljava/lang/String;->isEmpty()Z" -> ((String) args[0]).isEmpty() ? 1 : 0;
                case "Ljava/lang/String;->concat(Ljava/lang/String;)Ljava/lang/String;" ->
                        ((String) args[0]).concat((String) args[1]);
                case "Ljava/lang/String;->intern()Ljava/lang/String;" -> ((String) args[0]).intern();
                case "Ljava/lang/String;->valueOf([C)Ljava/lang/String;" -> {
                    session.markDecodingPrimitive();
                    yield String.valueOf((char[]) args[0]);
                }
                case "Ljava/lang/String;->valueOf(C)Ljava/lang/String;" -> String.valueOf((char) asInt(args[0]));
                case "Ljava/lang/String;->valueOf(I)Ljava/lang/String;" -> String.valueOf(asInt(args[0]));
                case "Ljava/lang/StringBuilder;->append(Ljava/lang/String;)Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).append((String) args[1]);
                case "Ljava/lang/StringBuilder;->append(C)Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).append((char) asInt(args[1]));
                case "Ljava/lang/StringBuilder;->append(I)Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).append(asInt(args[1]));
                case "Ljava/lang/StringBuilder;->append(J)Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).append(asLong(args[1]));
                case "Ljava/lang/StringBuilder;->append(Ljava/lang/Object;)Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).append(unwrapBoxed(args[1]));
                case "Ljava/lang/StringBuilder;->reverse()Ljava/lang/StringBuilder;" ->
                        ((StringBuilder) args[0]).reverse();
                case "Ljava/lang/StringBuilder;->toString()Ljava/lang/String;" ->
                        ((StringBuilder) args[0]).toString();
                case "Ljava/lang/StringBuffer;->append(Ljava/lang/String;)Ljava/lang/StringBuffer;" ->
                        ((StringBuffer) args[0]).append((String) args[1]);
                case "Ljava/lang/StringBuffer;->append(C)Ljava/lang/StringBuffer;" ->
                        ((StringBuffer) args[0]).append((char) asInt(args[1]));
                case "Ljava/lang/StringBuffer;->reverse()Ljava/lang/StringBuffer;" ->
                        ((StringBuffer) args[0]).reverse();
                case "Ljava/lang/StringBuffer;->toString()Ljava/lang/String;" ->
                        ((StringBuffer) args[0]).toString();
                case "Ljava/lang/Integer;->valueOf(I)Ljava/lang/Integer;" -> new Boxed(Integer.valueOf(asInt(args[0])));
                case "Ljava/lang/Integer;->valueOf(Ljava/lang/String;)Ljava/lang/Integer;" ->
                        new Boxed(Integer.valueOf((String) args[0]));
                case "Ljava/lang/Integer;->valueOf(Ljava/lang/String;I)Ljava/lang/Integer;" ->
                        new Boxed(Integer.valueOf((String) args[0], asInt(args[1])));
                case "Ljava/lang/Integer;->parseInt(Ljava/lang/String;)I" -> Integer.parseInt((String) args[0]);
                case "Ljava/lang/Integer;->parseInt(Ljava/lang/String;I)I" ->
                        Integer.parseInt((String) args[0], asInt(args[1]));
                case "Ljava/lang/Integer;->intValue()I" -> ((Integer) unwrapBoxed(args[0])).intValue();
                case "Ljava/lang/Integer;->byteValue()B" -> (int) ((Integer) unwrapBoxed(args[0])).byteValue();
                case "Ljava/lang/Integer;->shortValue()S" -> (int) ((Integer) unwrapBoxed(args[0])).shortValue();
                case "Ljava/lang/Byte;->parseByte(Ljava/lang/String;I)B" ->
                        (int) Byte.parseByte((String) args[0], asInt(args[1]));
                case "Ljava/lang/Character;->digit(CI)I" -> Character.digit((char) asInt(args[0]), asInt(args[1]));
                case "Ljava/lang/System;->arraycopy(Ljava/lang/Object;ILjava/lang/Object;II)V" -> {
                    System.arraycopy(args[0], asInt(args[1]), args[2], asInt(args[3]), asInt(args[4]));
                    session.markMutated(args[2]);
                    yield null;
                }
                case "Ljava/util/Arrays;->copyOf([BI)[B" -> Arrays.copyOf((byte[]) args[0], asInt(args[1]));
                case "Ljava/util/Arrays;->copyOfRange([BII)[B" ->
                        Arrays.copyOfRange((byte[]) args[0], asInt(args[1]), asInt(args[2]));
                case "Ljava/nio/charset/Charset;->forName(Ljava/lang/String;)Ljava/nio/charset/Charset;" ->
                        Charset.forName((String) args[0]);
                case "Landroid/util/Base64;->decode(Ljava/lang/String;I)[B" -> {
                    session.markDecodingPrimitive();
                    yield decodeAndroidBase64(((String) args[0]).getBytes(StandardCharsets.US_ASCII), asInt(args[1]));
                }
                case "Landroid/util/Base64;->decode([BI)[B" -> {
                    session.markDecodingPrimitive();
                    yield decodeAndroidBase64((byte[]) args[0], asInt(args[1]));
                }
                case "Ljava/util/Base64;->getDecoder()Ljava/util/Base64$Decoder;" -> Base64.getDecoder();
                case "Ljava/util/Base64;->getUrlDecoder()Ljava/util/Base64$Decoder;" -> Base64.getUrlDecoder();
                case "Ljava/util/Base64;->getMimeDecoder()Ljava/util/Base64$Decoder;" -> Base64.getMimeDecoder();
                case "Ljava/util/Base64$Decoder;->decode(Ljava/lang/String;)[B" -> {
                    session.markDecodingPrimitive();
                    yield ((Base64.Decoder) args[0]).decode((String) args[1]);
                }
                case "Ljava/util/Base64$Decoder;->decode([B)[B" -> {
                    session.markDecodingPrimitive();
                    yield ((Base64.Decoder) args[0]).decode((byte[]) args[1]);
                }
                case "Ljavax/crypto/SecretKeyFactory;->getInstance(Ljava/lang/String;)Ljavax/crypto/SecretKeyFactory;" ->
                        SecretKeyFactory.getInstance((String) args[0]);
                case "Ljavax/crypto/SecretKeyFactory;->generateSecret(Ljava/security/spec/KeySpec;)Ljavax/crypto/SecretKey;" ->
                        ((SecretKeyFactory) args[0]).generateSecret((KeySpec) args[1]);
                case "Ljavax/crypto/SecretKey;->getEncoded()[B",
                     "Ljava/security/Key;->getEncoded()[B" -> ((Key) args[0]).getEncoded();
                case "Ljavax/crypto/Cipher;->getInstance(Ljava/lang/String;)Ljavax/crypto/Cipher;" ->
                        Cipher.getInstance((String) args[0]);
                case "Ljavax/crypto/Cipher;->init(ILjava/security/Key;)V" -> {
                    int mode = asInt(args[1]);
                    if (mode != Cipher.DECRYPT_MODE) throw new Abort();
                    ((Cipher) args[0]).init(mode, (Key) args[2]);
                    yield null;
                }
                case "Ljavax/crypto/Cipher;->init(ILjava/security/Key;Ljava/security/spec/AlgorithmParameterSpec;)V" -> {
                    int mode = asInt(args[1]);
                    if (mode != Cipher.DECRYPT_MODE) throw new Abort();
                    ((Cipher) args[0]).init(mode, (Key) args[2], (AlgorithmParameterSpec) args[3]);
                    yield null;
                }
                case "Ljavax/crypto/Cipher;->doFinal([B)[B" -> {
                    session.markDecodingPrimitive();
                    yield ((Cipher) args[0]).doFinal((byte[]) args[1]);
                }
                case "Ljavax/crypto/Cipher;->doFinal([BII)[B" -> {
                    session.markDecodingPrimitive();
                    yield ((Cipher) args[0]).doFinal((byte[]) args[1], asInt(args[2]), asInt(args[3]));
                }
                case "Ljava/security/MessageDigest;->getInstance(Ljava/lang/String;)Ljava/security/MessageDigest;" ->
                        MessageDigest.getInstance((String) args[0]);
                case "Ljava/security/MessageDigest;->digest([B)[B" -> {
                    session.markDecodingPrimitive();
                    yield ((MessageDigest) args[0]).digest((byte[]) args[1]);
                }
                case "Ljava/io/ByteArrayOutputStream;->write(I)V" -> {
                    ((ByteArrayOutputStream) args[0]).write(asInt(args[1]));
                    yield null;
                }
                case "Ljava/io/ByteArrayOutputStream;->write([BII)V" -> {
                    ((ByteArrayOutputStream) args[0]).write((byte[]) args[1], asInt(args[2]), asInt(args[3]));
                    yield null;
                }
                case "Ljava/io/ByteArrayOutputStream;->toByteArray()[B" -> ((ByteArrayOutputStream) args[0]).toByteArray();
                case "Ljava/io/ByteArrayOutputStream;->toString(Ljava/lang/String;)Ljava/lang/String;" -> {
                    session.markDecodingPrimitive();
                    yield ((ByteArrayOutputStream) args[0]).toString((String) args[1]);
                }
                default -> {
                    if (sig.equals("Ljava/util/zip/GZIPInputStream;->read([B)I")) {
                        session.markDecodingPrimitive();
                        yield ((GZIPInputStream) args[0]).read((byte[]) args[1]);
                    }
                    throw new Abort();
                }
            };
        } catch (Abort a) {
            throw a;
        } catch (Exception e) {
            throw new Abort();
        }
    }

    private static byte[] decodeAndroidBase64(byte[] input, int flags) {
        Base64.Decoder decoder = (flags & 8) != 0 ? Base64.getUrlDecoder() : Base64.getMimeDecoder();
        return decoder.decode(input);
    }

    private static boolean evalBranch(Opcode op, Instruction insn, Object[] regs) {
        Object a = regs[((OneRegisterInstruction) insn).getRegisterA()];
        return switch (op) {
            case IF_EQZ -> isZero(a);
            case IF_NEZ -> !isZero(a);
            case IF_LTZ -> asInt(a) < 0;
            case IF_GEZ -> asInt(a) >= 0;
            case IF_GTZ -> asInt(a) > 0;
            case IF_LEZ -> asInt(a) <= 0;
            case IF_EQ -> equalsVal(a, regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            case IF_NE -> !equalsVal(a, regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            case IF_LT -> asInt(a) < asInt(regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            case IF_GE -> asInt(a) >= asInt(regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            case IF_GT -> asInt(a) > asInt(regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            case IF_LE -> asInt(a) <= asInt(regs[((TwoRegisterInstruction) insn).getRegisterB()]);
            default -> throw new Abort();
        };
    }

    private static boolean isZero(Object v) {
        return v == null || (v instanceof Integer n && n == 0);
    }

    private static boolean equalsVal(Object a, Object b) {
        if (a instanceof Integer ia && b instanceof Integer ib) return ia.intValue() == ib.intValue();
        return asObject(a) == asObject(b);
    }

    private static int evalIntOp(Opcode op, Instruction insn, Object[] regs) {
        int a;
        int b;
        if (insn instanceof ThreeRegisterInstruction t) {
            a = asInt(regs[t.getRegisterB()]);
            b = asInt(regs[t.getRegisterC()]);
        } else if (insn instanceof NarrowLiteralInstruction lit && insn instanceof TwoRegisterInstruction t) {
            a = asInt(regs[t.getRegisterB()]);
            b = lit.getNarrowLiteral();
        } else if (insn instanceof TwoRegisterInstruction t) {
            a = asInt(regs[t.getRegisterA()]);
            b = asInt(regs[t.getRegisterB()]);
        } else {
            throw new Abort();
        }
        return switch (op) {
            case ADD_INT, ADD_INT_2ADDR, ADD_INT_LIT16, ADD_INT_LIT8 -> a + b;
            case SUB_INT, SUB_INT_2ADDR -> a - b;
            case RSUB_INT, RSUB_INT_LIT8 -> b - a;
            case MUL_INT, MUL_INT_2ADDR, MUL_INT_LIT16, MUL_INT_LIT8 -> a * b;
            case DIV_INT, DIV_INT_2ADDR, DIV_INT_LIT16, DIV_INT_LIT8 -> {
                if (b == 0) throw new Abort();
                yield a / b;
            }
            case REM_INT, REM_INT_2ADDR, REM_INT_LIT16, REM_INT_LIT8 -> {
                if (b == 0) throw new Abort();
                yield a % b;
            }
            case AND_INT, AND_INT_2ADDR, AND_INT_LIT16, AND_INT_LIT8 -> a & b;
            case OR_INT, OR_INT_2ADDR, OR_INT_LIT16, OR_INT_LIT8 -> a | b;
            case XOR_INT, XOR_INT_2ADDR, XOR_INT_LIT16, XOR_INT_LIT8 -> a ^ b;
            case SHL_INT, SHL_INT_2ADDR, SHL_INT_LIT8 -> a << b;
            case SHR_INT, SHR_INT_2ADDR, SHR_INT_LIT8 -> a >> b;
            case USHR_INT, USHR_INT_2ADDR, USHR_INT_LIT8 -> a >>> b;
            default -> throw new Abort();
        };
    }

    private static long evalLongOp(Opcode op, Instruction insn, Object[] regs) {
        long a;
        Object rb;
        if (insn instanceof ThreeRegisterInstruction t) {
            a = asLong(regs[t.getRegisterB()]);
            rb = regs[t.getRegisterC()];
        } else if (insn instanceof TwoRegisterInstruction t) {
            a = asLong(regs[t.getRegisterA()]);
            rb = regs[t.getRegisterB()];
        } else {
            throw new Abort();
        }
        return switch (op) {
            case ADD_LONG, ADD_LONG_2ADDR -> a + asLong(rb);
            case SUB_LONG, SUB_LONG_2ADDR -> a - asLong(rb);
            case MUL_LONG, MUL_LONG_2ADDR -> a * asLong(rb);
            case DIV_LONG, DIV_LONG_2ADDR -> {
                long d = asLong(rb);
                if (d == 0L) throw new Abort();
                yield a / d;
            }
            case REM_LONG, REM_LONG_2ADDR -> {
                long d = asLong(rb);
                if (d == 0L) throw new Abort();
                yield a % d;
            }
            case AND_LONG, AND_LONG_2ADDR -> a & asLong(rb);
            case OR_LONG, OR_LONG_2ADDR -> a | asLong(rb);
            case XOR_LONG, XOR_LONG_2ADDR -> a ^ asLong(rb);
            case SHL_LONG, SHL_LONG_2ADDR -> a << asInt(rb);
            case SHR_LONG, SHR_LONG_2ADDR -> a >> asInt(rb);
            case USHR_LONG, USHR_LONG_2ADDR -> a >>> asInt(rb);
            default -> throw new Abort();
        };
    }

    private static Object allocateArray(String type, int len) {
        return switch (type) {
            case "[B" -> new byte[len];
            case "[C" -> new char[len];
            case "[S" -> new short[len];
            case "[I" -> new int[len];
            case "[J" -> new long[len];
            case "[Z" -> new boolean[len];
            case "[Ljava/lang/String;" -> new String[len];
            case "[Ljava/lang/Object;" -> new Object[len];
            default -> throw new Abort();
        };
    }

    private static void setArrayElem(Object arr, int idx, Object val, String type) {
        switch (type) {
            case "[B" -> ((byte[]) arr)[idx] = (byte) asInt(val);
            case "[C" -> ((char[]) arr)[idx] = (char) asInt(val);
            case "[S" -> ((short[]) arr)[idx] = (short) asInt(val);
            case "[I" -> ((int[]) arr)[idx] = asInt(val);
            case "[J" -> ((long[]) arr)[idx] = asLong(val);
            case "[Z" -> ((boolean[]) arr)[idx] = asInt(val) != 0;
            case "[Ljava/lang/String;" -> ((String[]) arr)[idx] = (String) asObject(val);
            case "[Ljava/lang/Object;" -> ((Object[]) arr)[idx] = asObject(val);
            default -> throw new Abort();
        }
    }

    private static void fillArray(Object arr, ArrayPayload payload) {
        List<Number> elements = payload.getArrayElements();
        if (arr instanceof byte[] b) {
            if (elements.size() > b.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) b[i] = elements.get(i).byteValue();
        } else if (arr instanceof char[] c) {
            if (elements.size() > c.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) c[i] = (char) elements.get(i).intValue();
        } else if (arr instanceof short[] s) {
            if (elements.size() > s.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) s[i] = elements.get(i).shortValue();
        } else if (arr instanceof int[] ints) {
            if (elements.size() > ints.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) ints[i] = elements.get(i).intValue();
        } else if (arr instanceof long[] longs) {
            if (elements.size() > longs.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) longs[i] = elements.get(i).longValue();
        } else if (arr instanceof boolean[] bools) {
            if (elements.size() > bools.length) throw new Abort();
            for (int i = 0; i < elements.size(); i++) bools[i] = elements.get(i).intValue() != 0;
        } else {
            throw new Abort();
        }
    }

    private static Object getArrayElem(Opcode op, Object arr, int idx) {
        if (arr == null) throw new Abort();
        return switch (op) {
            case AGET_BYTE -> (int) ((byte[]) arr)[idx];
            case AGET_CHAR -> (int) ((char[]) arr)[idx];
            case AGET_SHORT -> (int) ((short[]) arr)[idx];
            case AGET_BOOLEAN -> ((boolean[]) arr)[idx] ? 1 : 0;
            case AGET -> ((int[]) arr)[idx];
            case AGET_WIDE -> ((long[]) arr)[idx];
            case AGET_OBJECT -> ((Object[]) arr)[idx];
            default -> throw new Abort();
        };
    }

    private static void putArrayElem(Opcode op, Object arr, int idx, Object val) {
        if (arr == null) throw new Abort();
        switch (op) {
            case APUT_BYTE -> ((byte[]) arr)[idx] = (byte) asInt(val);
            case APUT_CHAR -> ((char[]) arr)[idx] = (char) asInt(val);
            case APUT_SHORT -> ((short[]) arr)[idx] = (short) asInt(val);
            case APUT_BOOLEAN -> ((boolean[]) arr)[idx] = asInt(val) != 0;
            case APUT -> ((int[]) arr)[idx] = asInt(val);
            case APUT_WIDE -> ((long[]) arr)[idx] = asLong(val);
            case APUT_OBJECT -> ((Object[]) arr)[idx] = asObject(val);
            default -> throw new Abort();
        }
    }

    private boolean isInstance(Object obj, String descriptor) {
        if (descriptor.equals("Ljava/lang/Object;")) return true;
        if (obj instanceof String) return descriptor.equals("Ljava/lang/String;") || descriptor.equals("Ljava/lang/CharSequence;");
        if (obj instanceof byte[]) return descriptor.equals("[B");
        if (obj instanceof char[]) return descriptor.equals("[C");
        if (obj instanceof short[]) return descriptor.equals("[S");
        if (obj instanceof int[]) return descriptor.equals("[I");
        if (obj instanceof long[]) return descriptor.equals("[J");
        if (obj instanceof boolean[]) return descriptor.equals("[Z");
        if (obj instanceof String[]) return descriptor.equals("[Ljava/lang/String;") || descriptor.equals("[Ljava/lang/Object;");
        if (obj instanceof DexObject dexObj) {
            String cur = dexObj.type;
            while (cur != null) {
                if (cur.equals(descriptor)) return true;
                ClassDef cls = dex.classes().get(cur);
                if (cls == null) break;
                for (String iface : cls.getInterfaces()) if (iface.equals(descriptor)) return true;
                cur = cls.getSuperclass();
            }
            return false;
        }
        return true;
    }

    private static Method findDirectMethod(ClassDef cls, String name, String desc) {
        for (Method m : cls.getDirectMethods()) {
            if (m.getName().equals(name) && ("(" + String.join("", m.getParameterTypes()) + ")" + m.getReturnType()).equals(desc)) {
                return m;
            }
        }
        return null;
    }

    private static boolean sameDescriptor(Method m, MethodReference ref) {
        if (!m.getReturnType().equals(ref.getReturnType())) return false;
        var a = m.getParameterTypes();
        var b = ref.getParameterTypes();
        if (a.size() != b.size()) return false;
        for (int i = 0; i < a.size(); i++) {
            if (!a.get(i).toString().equals(b.get(i).toString())) return false;
        }
        return true;
    }

    private static String fieldKey(FieldReference ref) {
        return ref.getName() + ":" + ref.getType();
    }

    private static Object initialValue(Field f) {
        EncodedValue v = f.getInitialValue();
        if (v == null) return defaultValue(f.getType());
        if (v instanceof IntEncodedValue x) return x.getValue();
        if (v instanceof LongEncodedValue x) return x.getValue();
        if (v instanceof ShortEncodedValue x) return (int) x.getValue();
        if (v instanceof ByteEncodedValue x) return (int) x.getValue();
        if (v instanceof CharEncodedValue x) return (int) x.getValue();
        if (v instanceof BooleanEncodedValue x) return x.getValue() ? 1 : 0;
        if (v instanceof StringEncodedValue x) return x.getValue();
        if (v instanceof NullEncodedValue) return null;
        return defaultValue(f.getType());
    }

    private static Object defaultValue(String type) {
        return switch (type) {
            case "I", "S", "B", "C", "Z", "F" -> 0;
            case "J", "D" -> 0L;
            default -> null;
        };
    }

    private static Object cloneIfArray(Object v) {
        if (v instanceof byte[] a) return a.clone();
        if (v instanceof char[] a) return a.clone();
        if (v instanceof short[] a) return a.clone();
        if (v instanceof int[] a) return a.clone();
        if (v instanceof long[] a) return a.clone();
        if (v instanceof boolean[] a) return a.clone();
        if (v instanceof String[] a) return a.clone();
        return v;
    }

    private static int asInt(Object v) {
        if (v instanceof Integer n) return n;
        throw new Abort();
    }

    private static long asLong(Object v) {
        if (v instanceof Long n) return n;
        throw new Abort();
    }

    private static Object unwrapBoxed(Object v) {
        return v instanceof Boxed b ? b.value() : v;
    }

    private static Object asObject(Object v) {
        if (v instanceof Integer n && n == 0) return null;
        if (v instanceof Uninit) throw new Abort();
        return v;
    }

    private static boolean isWideType(String type) {
        return type.equals("J") || type.equals("D");
    }

    private static boolean isReferenceType(String type) {
        return type.startsWith("L") || type.startsWith("[");
    }
}
