package me.naptila.deobfuscator.transformers.np.analysis;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.transformers.np.NpCleanup;
import me.naptila.deobfuscator.transformers.np.strings.NpStringCalls;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22s;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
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
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.jf.dexlib2.immutable.value.ImmutableIntEncodedValue;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

/** Unit tests for NP structural analysis: decoder loop shape, helper/guard recognition, and implicit-zero fields. */
public class NpAnalysisTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();

    private static final String OWNER = "Lshapes/Helper;";
    private static final int PUBLIC_STATIC = AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue();
    private static final ImmutableFieldReference FIELD = new ImmutableFieldReference(OWNER, "flag", "I");
    private static final ImmutableFieldReference DEPENDENT = new ImmutableFieldReference(OWNER, "dependent", "I");

    private static void constant(MethodImplementationBuilder b, int r, int n) {
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, r, n));
    }

    private static Method method(String name, List<ImmutableMethodParameter> args, String ret, MethodImplementationBuilder b) {
        return new ImmutableMethod(OWNER, name, args, ret, PUBLIC_STATIC, Set.of(), Set.of(), b.getMethodImplementation());
    }

    private static Method decoder(String defect) {
        var b = new MethodImplementationBuilder(10); // Params: v6 table, v7 start, v8 length, v9 key.
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 8, new ImmutableTypeReference("[C")));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 2, 0));
        b.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, b.getLabel("test")));
        b.addLabel("exit");
        b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 6, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 6, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 6));
        b.addLabel("body");
        b.addInstruction(new BuilderInstruction22b(Opcode.RSUB_INT_LIT8, 3, 7, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.SUB_INT, 3, 2, 3));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET_SHORT, 3, 6, defect.equals("offset") ? 2 : 3));
        b.addInstruction(new BuilderInstruction23x(defect.equals("add") ? Opcode.ADD_INT : Opcode.XOR_INT, 3, 3, 9));
        b.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_CHAR, 3, 3));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_CHAR, 3, 0, 2));
        if (defect.equals("effect")) {
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                    new ImmutableMethodReference("Lprobe/Effects;", "run", List.of(), "V")));
        }
        if (defect.equals("write")) b.addInstruction(new BuilderInstruction23x(Opcode.APUT_SHORT, 3, 6, 2));
        b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 3, defect.equals("step") ? 2 : 1));
        b.addInstruction(new BuilderInstruction12x(Opcode.ADD_INT_2ADDR, 3, 2));
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 2, 3));
        if (defect.equals("key")) b.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 9, 0));
        b.addLabel("test");
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 2, 8, b.getLabel("exit")));
        b.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, b.getLabel("body")));
        return new ImmutableMethod("Lproof/Helper;", "decode",
                List.of("[S", "I", "I", "I").stream().map(t -> new ImmutableMethodParameter(t, Set.of(), null)).toList(),
                "Ljava/lang/String;", 9, Set.of(), Set.of(), b.getMethodImplementation());
    }

    private static Method guard(boolean effect) {
        var b = new MethodImplementationBuilder(4);
        constant(b, 0, 292);
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 1, FIELD));
        b.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, b.getLabel("start")));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction23x(Opcode.OR_INT, 0, 2, 3));
        if (effect) {
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                    new ImmutableMethodReference("Lprobe/Effects;", "run", List.of(), "V")));
        }
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction23x(Opcode.AND_INT, 2, 0, 1));
        b.addInstruction(new BuilderInstruction12x(Opcode.NOT_INT, 1, 1));
        b.addInstruction(new BuilderInstruction22s(Opcode.AND_INT_LIT16, 3, 1, -293));
        b.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, b.getLabel("end")));
        return method("guard", List.of(), "I", b);
    }

    private static Method hash(boolean wrongArgument) {
        var b = new MethodImplementationBuilder(4);
        b.addInstruction(new BuilderInstruction32x(Opcode.MOVE_OBJECT_16, 0, 3));
        if (wrongArgument) constant(b, 0, 0);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "hashCode", List.of(), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        b.addInstruction(new BuilderInstruction32x(Opcode.MOVE_16, 2, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        return method("hash", List.of(new ImmutableMethodParameter("Ljava/lang/Object;", Set.of(), "arg")), "I", b);
    }

    private static DexFile ownerDex(List<Field> fields, Method... methods) {
        return new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                OWNER, 1, "Ljava/lang/Object;", List.of(), null, Set.of(), fields, List.of(methods))));
    }

    private static Field zeroField(int extraFlags) {
        return new ImmutableField(OWNER, "flag", "I", PUBLIC_STATIC | extraFlags, null, Set.of(), Set.of());
    }

    // --- Decoder shape ---

    @Test
    public void decoderShapeProvesLoopAcrossGotosAndRejectsDefects() {
        assertTrue(NpDecoderShape.matches(decoder("")));
        for (String defect : List.of("offset", "add", "step", "key", "effect", "write")) {
            assertFalse(defect, NpDecoderShape.matches(decoder(defect)));
        }
    }

    // --- Helper shapes & removal safety ---

    @Test
    public void helperShapesProveGuardsHashesInitializersAndAccessConstraints() {
        var summary = NpHelpers.guard(guard(false));
        assertNotNull(summary);
        assertEquals(-293, summary.key());
        assertEquals(Signatures.of(FIELD), summary.field());
        assertNull(NpHelpers.guard(guard(true)));
        assertTrue(NpHelpers.hash(hash(false)));
        assertFalse(NpHelpers.hash(hash(true)));

        // Modeled results do not make business <clinit> removable
        var init = new MethodImplementationBuilder(0);
        init.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Lprobe/Effects;", "run", List.of(), "V")));
        init.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        var field = new ImmutableField(OWNER, "flag", "I", PUBLIC_STATIC, new ImmutableIntEncodedValue(123), Set.of(), Set.of());
        var dex = new DexContext(ownerDex(List.of(field), guard(false), hash(false), method("<clinit>", List.of(), "V", init)));
        var helpers = new NpHelpers(dex);
        assertTrue(helpers.hashes.contains(Signatures.of(hash(false))));
        assertTrue(helpers.guards.containsKey(Signatures.of(guard(false))));
        assertFalse(helpers.removableHashes.contains(Signatures.of(hash(false))));
        assertFalse(helpers.removableGuards.contains(Signatures.of(guard(false))));

        // Normalized decoders keep removal proof only with harmless table initialization
        for (String mode : List.of("table", "empty", "business", "public-table", "superclass", "decoder-effect")) {
            var table = new ImmutableFieldReference(OWNER, "short", "[S");
            var b = new MethodImplementationBuilder(3);
            constant(b, 0, 1);
            b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[S")));
            constant(b, 1, 0);
            constant(b, 2, 42);
            b.addInstruction(new BuilderInstruction23x(Opcode.APUT_SHORT, 2, 0, 1));
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, table));
            if (mode.equals("business")) {
                b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                        new ImmutableMethodReference("Lprobe/Effects;", "run", List.of(), "V")));
            }
            b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            if (mode.equals("empty")) {
                b = new MethodImplementationBuilder(0);
                b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            }
            Method template = decoder("");
            var code = new MutableMethodImplementation(template.getImplementation());
            code.addInstruction(0, mode.equals("decoder-effect")
                    ? new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                            new ImmutableMethodReference("Lprobe/Effects;", "run", List.of(), "V"))
                    : new BuilderInstruction10x(Opcode.NOP));
            var dec = new ImmutableMethod(OWNER, "decode", template.getParameters(), template.getReturnType(), PUBLIC_STATIC, Set.of(), Set.of(), code);
            var shortField = new ImmutableField(OWNER, "short", "[S",
                    (mode.equals("public-table") ? AccessFlags.PUBLIC : AccessFlags.PRIVATE).getValue()
                            | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                    null, Set.of(), Set.of());
            var cls = new ImmutableClassDef(OWNER, 1, mode.equals("superclass") ? "Lprobe/Parent;" : "Ljava/lang/Object;",
                    List.of(), null, Set.of(), List.of(field, shortField),
                    List.of(guard(false), hash(false), dec, method("<clinit>", List.of(), "V", b)));
            var ctx = new DexContext(new ImmutableDexFile(Opcodes.forApi(28), List.of(cls)));
            var model = NpAnalysis.of(ctx).model();
            assertEquals(mode, Set.of("table", "empty", "decoder-effect").contains(mode),
                    NpStringCalls.initializationSafe(ctx, OWNER, "Lother/Caller;"));
            assertEquals(mode, mode.equals("table") || mode.equals("empty"),
                    model.helpers().removableDecoders().contains(Signatures.of(dec)));
        }

        // Scratch normalization preserves field dependency without registering restoration evidence
        var guarded = new MutableMethodImplementation(guard(false).getImplementation());
        guarded.addInstruction(0, new BuilderInstruction21c(Opcode.CONST_STRING, 3, new ImmutableStringReference("dispatch")));
        guarded.addInstruction(1, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 3, 0, 0, 0, 0, hash(false)));
        Method hidden = new ImmutableMethod(OWNER, "guard", List.of(), "I", PUBLIC_STATIC, Set.of(), Set.of(), guarded);
        assertNull(NpHelpers.guard(hidden));
        Method template = decoder("");
        Method dec = new ImmutableMethod(OWNER, "decode", template.getParameters(), template.getReturnType(), PUBLIC_STATIC, Set.of(), Set.of(), template.getImplementation());
        var scratchDex = new DexContext(ownerDex(List.of(field), hidden, hash(false), dec));
        var scratchModel = NpAnalysis.of(scratchDex).model;
        assertEquals(new NpHelpers.Guard(Signatures.of(FIELD), -293), scratchModel.helpers.guards.get(Signatures.of(hidden)));
        assertEquals(Integer.valueOf(123), scratchModel.fields.get(Signatures.of(FIELD)));
        assertTrue(scratchDex.evidence().snapshot().candidates().isEmpty());

        // Cleanup keeps inaccessible private calls and fields
        Method h = hash(false);
        var privateHash = new ImmutableMethod(OWNER, h.getName(), h.getParameters(), h.getReturnType(), 10, Set.of(), Set.of(), h.getImplementation());
        var privateField = new ImmutableField(OWNER, "flag", "I", 10, new ImmutableIntEncodedValue(123), Set.of(), Set.of());
        var helperCls = new ImmutableClassDef(OWNER, 1, "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(privateField), List.of(privateHash, guard(false)));
        var cb = new MethodImplementationBuilder(2);
        cb.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference("known")));
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, privateHash));
        cb.addInstruction(new BuilderInstruction21c(Opcode.SGET, 1, FIELD));
        cb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        var caller = new ImmutableMethod("Lother/Caller;", "run", List.of(), "V", PUBLIC_STATIC, Set.of(), Set.of(), cb.getMethodImplementation());
        var callerCls = new ImmutableClassDef(caller.getDefiningClass(), 1, "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(caller));
        var privDex = new DexContext(new ImmutableDexFile(Opcodes.forApi(28), List.of(helperCls, callerCls)));
        var pass = new NpCleanup();
        pass.prepare(privDex);
        var context = new MethodContext(privDex, caller);
        pass.run(context);
        assertTrue(context.code().getInstructions().stream().anyMatch(i -> i.getOpcode() == Opcode.INVOKE_STATIC));
        assertTrue(context.code().getInstructions().stream().anyMatch(i -> i.getOpcode() == Opcode.SGET));
    }

    // --- Implicit zero static fields ---

    @Test
    public void implicitZeroFieldsSurviveReloadSupportDependentGuardsAndRejectNonZeroOrVolatile() throws Exception {
        for (boolean writeZero : new boolean[] {false, true}) {
            var methods = new ArrayList<Method>(List.of(guard(false)));
            if (writeZero) {
                var b = new MethodImplementationBuilder(1);
                constant(b, 0, 0);
                b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, FIELD));
                b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
                methods.add(method("write", List.of(), "V", b));
            }
            DexFile input = ownerDex(List.of(zeroField(0)), methods.toArray(Method[]::new));
            Path path = directory.getRoot().toPath().resolve("zero-" + writeZero + ".dex");
            DexFiles.write(path, input);
            var dex = new DexContext(DexFiles.read(path));
            var analysis = NpAnalysis.of(dex);
            assertEquals(Integer.valueOf(0), analysis.model().fields().get(Signatures.of(FIELD)));
            assertEquals(1, analysis.stableIntegerFields());
            assertEquals(0, analysis.rejectedIntegerFields());
            var call = new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, guard(false));
            var state = new Constants();
            analysis.model().step(call, state);
            assertEquals(-293, state.result());
        }

        // Dependent field gated by zero guard
        var dg = new MethodImplementationBuilder(2);
        constant(dg, 0, 1);
        dg.addInstruction(new BuilderInstruction21c(Opcode.SGET, 1, DEPENDENT));
        dg.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 0, 1));
        dg.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method dependentGuard = method("dependentGuard", List.of(), "I", dg);
        var wb = new MethodImplementationBuilder(1);
        wb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, guard(false)));
        wb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        wb.addInstruction(new BuilderInstruction21t(Opcode.IF_LTZ, 0, wb.getLabel("stable")));
        constant(wb, 0, 11);
        wb.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, wb.getLabel("store")));
        wb.addLabel("stable");
        constant(wb, 0, 7);
        wb.addLabel("store");
        wb.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, DEPENDENT));
        wb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method writer = method("writeDependent", List.of(), "V", wb);
        var depField = new ImmutableField(OWNER, "dependent", "I", PUBLIC_STATIC, new ImmutableIntEncodedValue(7), Set.of(), Set.of());
        Path depPath = directory.getRoot().toPath().resolve("dependent.dex");
        DexFiles.write(depPath, ownerDex(List.of(zeroField(0), depField), guard(false), dependentGuard, writer));
        var depAnalysis = NpAnalysis.of(new DexContext(DexFiles.read(depPath)));
        assertEquals(Map.of(Signatures.of(FIELD), 0, Signatures.of(DEPENDENT), 7), depAnalysis.model().fields());
        assertEquals(0, depAnalysis.rejectedIntegerFields());

        // Nonzero, unknown, initializer writes and volatile fields reject
        for (String mode : List.of("nonzero", "unknown", "initializer", "volatile")) {
            var b = new MethodImplementationBuilder(1);
            List<ImmutableMethodParameter> params = List.of();
            if (mode.equals("unknown")) params = List.of(new ImmutableMethodParameter("I", Set.of(), "input"));
            else constant(b, 0, 1);
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, FIELD));
            b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            Method w = mode.equals("initializer")
                    ? new ImmutableMethod(OWNER, "<clinit>", params, "V",
                            AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                            Set.of(), Set.of(), b.getMethodImplementation())
                    : method("write", params, "V", b);
            var f = zeroField(mode.equals("volatile") ? AccessFlags.VOLATILE.getValue() : 0);
            var a = NpAnalysis.of(new DexContext(ownerDex(List.of(f), guard(false), w)));
            assertTrue(mode, a.model().fields().isEmpty());
            assertEquals(mode, mode.equals("volatile") ? 0 : 1, a.rejectedIntegerFields());
        }
    }
}
