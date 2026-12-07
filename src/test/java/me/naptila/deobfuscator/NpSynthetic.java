package me.naptila.deobfuscator;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.instruction.BuilderArrayPayload;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableField;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.jf.dexlib2.immutable.value.ImmutableIntEncodedValue;

/**
 * In-memory builders for synthetic NP Manager scaffolding (helper classes, guards,
 * short[] XOR decoders, and static short[] tables) used by unit tests without binary DEX fixtures.
 */
public final class NpSynthetic {
    public static final String HELPER_OWNER = "Lnp/SyntheticHelper;";
    public static final String GUARD_FIELD_NAME = "guardSeed";
    public static final int DEFAULT_GUARD_SEED = 0x13572468;
    public static final int DEFAULT_GUARD_KEY = 0x24681357;

    public static final ImmutableFieldReference GUARD_FIELD =
            new ImmutableFieldReference(HELPER_OWNER, GUARD_FIELD_NAME, "I");
    public static final ImmutableMethodReference HASH_REF =
            new ImmutableMethodReference(HELPER_OWNER, "hash", List.of("Ljava/lang/Object;"), "I");
    public static final ImmutableMethodReference GUARD_REF =
            new ImmutableMethodReference(HELPER_OWNER, "guard", List.of(), "I");
    public static final ImmutableMethodReference DECODER_REF =
            new ImmutableMethodReference(HELPER_OWNER, "decode", List.of("[S", "I", "I", "I"), "Ljava/lang/String;");

    private static final int PUBLIC_STATIC = AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue();

    private NpSynthetic() {}

    public static int defaultGuardValue() {
        return DEFAULT_GUARD_SEED ^ DEFAULT_GUARD_KEY;
    }

    /** Builds a complete NP helper class recognized structurally by NpAnalysis. */
    public static ClassDef helperClass() {
        return helperClass(HELPER_OWNER, DEFAULT_GUARD_SEED, DEFAULT_GUARD_KEY);
    }

    public static ClassDef helperClass(String owner, int guardSeed, int guardKey) {
        Field guardField = new ImmutableField(
                owner, GUARD_FIELD_NAME, "I", PUBLIC_STATIC,
                new ImmutableIntEncodedValue(guardSeed), Set.of(), Set.of());
        return new ImmutableClassDef(
                owner,
                AccessFlags.PUBLIC.getValue(),
                "Ljava/lang/Object;",
                List.of(),
                null,
                Set.of(),
                List.of(guardField),
                List.of(
                        hashMethod(owner),
                        guardMethod(owner, GUARD_FIELD_NAME, guardKey),
                        decoderMethod(owner),
                        stringHelperMethod(owner)));
    }

    public static Method stringHelperMethod(String owner) {
        var b = new MethodImplementationBuilder(1);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        return new ImmutableMethod(
                owner, "str",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null)),
                "Ljava/lang/String;", PUBLIC_STATIC, Set.of(), Set.of(), b.getMethodImplementation());
    }

    public static Method hashMethod(String owner) {
        var b = new MethodImplementationBuilder(2);
        b.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "hashCode", List.of(), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return new ImmutableMethod(
                owner, "hash",
                List.of(new ImmutableMethodParameter("Ljava/lang/Object;", Set.of(), null)),
                "I", PUBLIC_STATIC, Set.of(), Set.of(), b.getMethodImplementation());
    }

    public static Method guardMethod(String owner, String fieldName, int key) {
        var b = new MethodImplementationBuilder(2);
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 0, key));
        b.addInstruction(new BuilderInstruction21c(
                Opcode.SGET, 1, new ImmutableFieldReference(owner, fieldName, "I")));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 0, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return new ImmutableMethod(
                owner, "guard", List.of(), "I", PUBLIC_STATIC, Set.of(), Set.of(), b.getMethodImplementation());
    }

    /**
     * Standard NP short[] XOR decoder matching NpDecoderShape:
     * String decode(short[] table, int start, int length, int key).
     * Registers: locals r0..r3, params p0=r4(table), p1=r5(start), p2=r6(length), p3=r7(key).
     */
    public static Method decoderMethod(String owner) {
        return decoderMethod(owner, "decode", PUBLIC_STATIC);
    }

    public static Method decoderMethod(String owner, String name, int accessFlags) {
        var b = new MethodImplementationBuilder(7);
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 5, new ImmutableTypeReference("[C")));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
        b.addLabel("loop");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 1, 5, b.getLabel("done")));
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 2, 4, 1));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET_SHORT, 2, 3, 2));
        b.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 2, 2, 6));
        b.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_CHAR, 2, 2));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_CHAR, 2, 0, 1));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 1, 1));
        b.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, b.getLabel("loop")));
        b.addLabel("done");
        b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 2, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_DIRECT, 2, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        return new ImmutableMethod(
                owner, name,
                List.of(
                        new ImmutableMethodParameter("[S", Set.of(), null),
                        new ImmutableMethodParameter("I", Set.of(), null),
                        new ImmutableMethodParameter("I", Set.of(), null),
                        new ImmutableMethodParameter("I", Set.of(), null)),
                "Ljava/lang/String;",
                accessFlags,
                Set.of(), Set.of(),
                b.getMethodImplementation());
    }

    public static List<Number> encodeShortTable(String text, int key) {
        List<Number> values = new ArrayList<>(text.length());
        for (int i = 0; i < text.length(); i++) {
            values.add((short) (text.charAt(i) ^ key));
        }
        return values;
    }

    public static Field shortTableField(String owner, String name, int accessFlags) {
        return new ImmutableField(owner, name, "[S", accessFlags, null, Set.of(), Set.of());
    }

    public static Method shortTableClinit(String owner, String fieldName, List<Number> values) {
        var b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 0, values.size()));
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[S")));
        if (values.size() == 1) {
            b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 1, 0));
            b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 2, values.get(0).shortValue()));
            b.addInstruction(new BuilderInstruction23x(Opcode.APUT_SHORT, 2, 0, 1));
        } else {
            b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 0, b.getLabel("data")));
        }
        b.addInstruction(new BuilderInstruction21c(
                Opcode.SPUT_OBJECT, 0, new ImmutableFieldReference(owner, fieldName, "[S")));
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        if (values.size() != 1) {
            b.addLabel("data");
            b.addInstruction(new BuilderArrayPayload(2, values));
        }
        return new ImmutableMethod(
                owner, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                Set.of(), Set.of(), b.getMethodImplementation());
    }

    public static DexFile withHelper(ClassDef... classes) {
        List<ClassDef> all = new ArrayList<>(List.of(classes));
        all.add(helperClass());
        return new ImmutableDexFile(Opcodes.forApi(28), all);
    }

    public static DexFile withHelper(Method... methods) {
        ClassDef subject = new ImmutableClassDef(
                "Lsample/Test;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), "Test.java", Set.of(), List.of(), List.of(methods));
        return withHelper(subject);
    }
}
