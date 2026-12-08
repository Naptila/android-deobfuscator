package me.naptila.deobfuscator;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Set;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.BranchThreading;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConditionalCopies;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.DeadArrayAllocations;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.dex.HandlerEntries;
import me.naptila.deobfuscator.dex.HandlerLiteralRegisters;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.MethodFingerprint;
import me.naptila.deobfuscator.dex.RedundantMoves;
import me.naptila.deobfuscator.dex.SharedConditionalRegions;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.dex.SpecializedTails;
import me.naptila.deobfuscator.dex.SwitchDefaultEdges;
import me.naptila.deobfuscator.dex.SwitchDefaults;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import me.naptila.deobfuscator.transformers.cleanup.UnreachableCodeTransformer;
import me.naptila.deobfuscator.transformers.np.NpCleanup;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.instruction.BuilderArrayPayload;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21ih;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l;
import org.jf.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.ExceptionHandler;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.VariableRegisterInstruction;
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

/** Unit tests for residual cleanup passes: ConditionalCopies, SharedConditionalRegions, SpecializedTails, RedundantMoves, HandlerLiteralRegisters, HandlerEntries. */
public class DexResidualCleanupTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();

    private static final String OWNER = "Lsample/Test;";
    private static final ImmutableFieldReference TRACE = new ImmutableFieldReference(OWNER, "trace", "I");
    private static final ImmutableMethodReference EFFECT = new ImmutableMethodReference(OWNER, "effect", List.of("I"), "I");
    private static final ImmutableMethodReference MARK = new ImmutableMethodReference(OWNER, "mark", List.of("I", "I"), "Z");
    private static final ImmutableMethodReference CONSUME = new ImmutableMethodReference("Lsample/Effect;", "consume", List.of("Ljava/lang/String;"), "V");
    private static final int[] VALUES = {Integer.MIN_VALUE, -101, -1, 0, 1, 101, Integer.MAX_VALUE};

    private static List<ImmutableMethodParameter> params(String... types) {
        return Arrays.stream(types).map(t -> new ImmutableMethodParameter(t, Set.of(), null)).toList();
    }

    private static boolean twoRegCond(Opcode op) {
        return op == Opcode.IF_EQ || op == Opcode.IF_NE || op == Opcode.IF_LT
                || op == Opcode.IF_LE || op == Opcode.IF_GT || op == Opcode.IF_GE;
    }

    private static DexFile effectDex(Method method) {
        var b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, TRACE));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 1));
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        Method effect = Fixtures.method("effect", params("I"), "I", b.getMethodImplementation());
        Field trace = new ImmutableField(OWNER, "trace", "I", AccessFlags.STATIC.getValue(), new ImmutableIntEncodedValue(0), Set.of(), Set.of());
        return new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                OWNER, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null,
                Set.of(), List.of(trace), List.of(method, effect))));
    }

    private static DexFile markDex(Method method) {
        var b = new MethodImplementationBuilder(4);
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, TRACE));
        b.addInstruction(new BuilderInstruction22b(Opcode.MUL_INT_LIT8, 0, 0, 10));
        b.addInstruction(new BuilderInstruction12x(Opcode.ADD_INT_2ADDR, 0, 2));
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        b.addInstruction(new BuilderInstruction23x(Opcode.AND_INT, 0, 2, 3));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, b.getLabel("zero")));
        Fixtures.integer(b, 0, 1);
        b.addLabel("zero");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method marker = Fixtures.method("mark", params("I", "I"), "Z", b.getMethodImplementation());
        Field trace = new ImmutableField(OWNER, "trace", "I", AccessFlags.STATIC.getValue(), new ImmutableIntEncodedValue(0), Set.of(), Set.of());
        return new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                OWNER, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null,
                Set.of(), List.of(trace), List.of(method, marker))));
    }

    private Method roundTrip(DexFile dex, Method method, String name) throws Exception {
        Path file = directory.getRoot().toPath().resolve(name + ".dex");
        DexFiles.write(file, dex);
        return new DexContext(DexFiles.read(file)).findMethod(Signatures.of(method)).orElseThrow();
    }

    // --- ConditionalCopies (moves & literals) ---

    private Method copyFixture(Opcode copy, Opcode condition, boolean taken, boolean object, String hazard) {
        var b = new MethodImplementationBuilder(10);
        Fixtures.integer(b, 2, 0);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 2, TRACE));
        if (hazard.equals("join")) {
            Fixtures.integer(b, 0, 77);
            b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 9, b.getLabel("guard")));
        }
        b.addLineNumber(10);
        b.addInstruction(copy == Opcode.MOVE || copy == Opcode.MOVE_OBJECT
                ? new BuilderInstruction12x(copy, 0, 8)
                : copy == Opcode.MOVE_FROM16 || copy == Opcode.MOVE_OBJECT_FROM16
                        ? new BuilderInstruction22x(copy, 0, 8)
                        : new BuilderInstruction32x(copy, 0, 8));
        if (hazard.equals("local")) b.addStartLocal(0, new ImmutableStringReference("saved"), new ImmutableTypeReference("I"), null);
        if (hazard.equals("write-source")) Fixtures.integer(b, 8, 123);
        if (hazard.equals("wide-source")) b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 7, 123));
        if (hazard.equals("write-destination")) Fixtures.integer(b, 0, 123);
        if (hazard.equals("read-destination")) b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        if (hazard.equals("loop")) { b.addLabel("loop"); Fixtures.go(b, "loop"); }
        if (hazard.equals("budget")) for (int i = 0; i < 70; i++) b.addInstruction(new BuilderInstruction10x(Opcode.NOP));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 9, 0, 0, 0, 0, EFFECT));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        Fixtures.go(b, "guard");
        b.addLabel("guard");
        b.addInstruction(twoRegCond(condition)
                ? new BuilderInstruction22t(condition, 9, 8, b.getLabel("taken"))
                : new BuilderInstruction21t(condition, 9, b.getLabel("taken")));
        if (taken && !hazard.equals("both")) {
            if (object) Fixtures.string(b, 0, "fallback"); else Fixtures.integer(b, 0, -17);
        }
        b.addInstruction(new BuilderInstruction11x(object ? Opcode.RETURN_OBJECT : Opcode.RETURN, 0));
        b.addLabel("taken");
        if (!taken && !hazard.equals("both")) {
            if (object) Fixtures.string(b, 0, "fallback"); else Fixtures.integer(b, 0, -17);
        }
        b.addInstruction(new BuilderInstruction11x(object ? Opcode.RETURN_OBJECT : Opcode.RETURN, 0));
        return Fixtures.method("flow", params(object ? "Ljava/lang/String;" : "I", "I"), object ? "Ljava/lang/String;" : "I", b.getMethodImplementation());
    }

    @Test
    public void conditionalCopiesDelaysMovesAndRejectsHazards() throws Exception {
        int idx = 0;
        for (Opcode copy : List.of(Opcode.MOVE, Opcode.MOVE_FROM16, Opcode.MOVE_16)) {
            for (Opcode cond : List.of(Opcode.IF_EQ, Opcode.IF_LT, Opcode.IF_EQZ, Opcode.IF_GTZ)) {
                for (boolean taken : List.of(false, true)) {
                    Method input = copyFixture(copy, cond, taken, false, "");
                    var ctx = new MethodContext(input);
                    assertEquals(1, ConditionalCopies.run(ctx));
                    assertEquals(0, ConditionalCopies.run(ctx));
                    Method output = roundTrip(effectDex(ctx.finish()), input, "cc-" + idx++);
                    var before = new NpNumericInterpreter(effectDex(input));
                    var after = new NpNumericInterpreter(effectDex(output));
                    for (int v : VALUES) for (int s : new int[] {-1, 0, 1}) {
                        assertEquals(before.run(Signatures.of(input), v, s), after.run(Signatures.of(output), v, s));
                        assertEquals(before.field(Signatures.of(TRACE)), after.field(Signatures.of(TRACE)));
                    }
                }
            }
        }
        for (Opcode copy : List.of(Opcode.MOVE_OBJECT, Opcode.MOVE_OBJECT_FROM16, Opcode.MOVE_OBJECT_16)) {
            Method input = copyFixture(copy, Opcode.IF_EQZ, true, true, "");
            var ctx = new MethodContext(input);
            assertEquals(1, ConditionalCopies.run(ctx));
            Method output = roundTrip(effectDex(ctx.finish()), input, "obj-" + idx++);
            var after = new NpNumericInterpreter(effectDex(output));
            String s = new String("中文🙂");
            assertSame(s, after.run(Signatures.of(output), s, 0));
            assertEquals("fallback", after.run(Signatures.of(output), s, 1));
        }
        for (String hazard : List.of("join", "local", "write-source", "wide-source", "write-destination", "read-destination", "loop", "budget", "both")) {
            assertEquals(hazard, 0, ConditionalCopies.run(new MethodContext(copyFixture(Opcode.MOVE, Opcode.IF_EQZ, true, false, hazard))));
        }
    }

    @Test
    public void conditionalLiteralsDelaysAllEncodingsAndPreservesNullCheck() throws Exception {
        List<Opcode> ops = List.of(Opcode.CONST_4, Opcode.CONST_16, Opcode.CONST, Opcode.CONST_HIGH16);
        int[] vals = {7, -32768, Integer.MAX_VALUE, 0x7fff0000};
        for (int k = 0; k < ops.size(); k++) {
            var b = new MethodImplementationBuilder(10);
            Fixtures.integer(b, 2, 0);
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 2, TRACE));
            Opcode op = ops.get(k);
            int val = vals[k];
            b.addInstruction(switch (op) {
                case CONST_4 -> new BuilderInstruction11n(op, 0, val);
                case CONST_16 -> new BuilderInstruction21s(op, 0, val);
                case CONST_HIGH16 -> new BuilderInstruction21ih(op, 0, val);
                default -> new BuilderInstruction31i(op, 0, val);
            });
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 9, 0, 0, 0, 0, EFFECT));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
            b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 9, b.getLabel("taken")));
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 0, 8));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            b.addLabel("taken");
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            Method input = Fixtures.method("flow", params("I", "I"), "I", b.getMethodImplementation());
            var ctx = new MethodContext(input);
            assertEquals(1, ConditionalCopies.runLiterals(ctx));
            assertEquals(0, ConditionalCopies.runLiterals(ctx));
            Method output = roundTrip(effectDex(ctx.finish()), input, "lit-" + k);
            var before = new NpNumericInterpreter(effectDex(input));
            var after = new NpNumericInterpreter(effectDex(output));
            for (int a : new int[] {-1, 0, 1}) for (int c : new int[] {0, 1}) {
                assertEquals(before.run(Signatures.of(input), a, c), after.run(Signatures.of(output), a, c));
            }
        }

        // Zero literal keeps null reference comparison intact
        var nb = new MethodImplementationBuilder(4);
        Fixtures.integer(nb, 0, 0);
        nb.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 3, nb.getLabel("use")));
        Fixtures.integer(nb, 1, -1);
        nb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        nb.addLabel("use");
        nb.addInstruction(new BuilderInstruction22t(Opcode.IF_EQ, 2, 0, nb.getLabel("null")));
        Fixtures.integer(nb, 1, 0);
        nb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        nb.addLabel("null");
        Fixtures.integer(nb, 1, 1);
        nb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        Method nullCheck = Fixtures.method("flow", params("Ljava/lang/Object;", "I"), "I", nb.getMethodImplementation());
        var nctx = new MethodContext(nullCheck);
        assertEquals(1, ConditionalCopies.runLiterals(nctx));
        Method nout = roundTrip(effectDex(nctx.finish()), nullCheck, "null-lit");
        var interp = new NpNumericInterpreter(effectDex(nout));
        assertEquals(1, interp.run(Signatures.of(nout), null, 0));
        assertEquals(0, interp.run(Signatures.of(nout), "中文", 0));
        assertEquals(-1, interp.run(Signatures.of(nout), null, 1));
    }

    // --- SharedArrayPrefixes & SpecializedTails ---

    private Method arrayPrefixFixture(Opcode factory, boolean reference, String hazard) {
        String type = reference ? "[Ljava/lang/String;" : "[I";
        var b = new MethodImplementationBuilder(8);
        if (hazard.equals("debug")) b.addLineNumber(71);
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 6, b.getLabel("missing")));
        b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 0, 6));
        Fixtures.integer(b, 3, 1);
        b.addInstruction(new BuilderInstruction22t(Opcode.IF_LT, 0, 3, b.getLabel("short")));
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 1, 6));
        Fixtures.go(b, "join");
        b.addLabel("missing");
        b.addInstruction(new BuilderInstruction12x(reference ? Opcode.MOVE_OBJECT : Opcode.MOVE, 2, 7));
        Fixtures.go(b, "factory");
        b.addLabel("short");
        b.addInstruction(new BuilderInstruction12x(reference ? Opcode.MOVE_OBJECT : Opcode.MOVE, 2, 7));
        Fixtures.go(b, "factory");
        b.addLabel("factory");
        if (hazard.equals("loop")) Fixtures.go(b, "factory");
        if (factory == Opcode.NEW_ARRAY) {
            b.addInstruction(new BuilderInstruction22c(factory, 1, 2, new ImmutableTypeReference(type)));
        } else {
            b.addInstruction(factory == Opcode.FILLED_NEW_ARRAY
                    ? new BuilderInstruction35c(factory, 1, 2, 0, 0, 0, 0, new ImmutableTypeReference(type))
                    : new BuilderInstruction3rc(factory, 2, 1, new ImmutableTypeReference(type)));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        }
        if (hazard.equals("business-call")) {
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0,
                    new ImmutableMethodReference("Lunknown/Effects;", "observe", List.of("I"), "V")));
        }
        if (hazard.equals("monitor")) {
            b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_ENTER, 1));
            b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_EXIT, 1));
        }
        Fixtures.go(b, "join");
        b.addLabel("join");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        if (hazard.equals("protected")) {
            b.addLabel("handler");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 6));
            b.addCatch("Ljava/lang/Exception;", b.getLabel("factory"), b.getLabel("join"), b.getLabel("handler"));
        }
        return Fixtures.method("flow", params(type, reference ? "Ljava/lang/String;" : "I"), type, b.getMethodImplementation());
    }

    @Test
    public void sharedArrayPrefixesSpecializesSafelyAndRejectsHazards() throws Exception {
        int idx = 0;
        for (Opcode factory : List.of(Opcode.NEW_ARRAY, Opcode.FILLED_NEW_ARRAY, Opcode.FILLED_NEW_ARRAY_RANGE)) {
            Method input = arrayPrefixFixture(factory, false, "");
            var ctx = new MethodContext(input);
            int rounds = 0;
            while (SharedConditionalRegions.runArrayPrefixes(ctx) != 0) {
                rounds++;
                assertTrue(rounds < 8);
            }
            assertTrue(rounds > 0);
            Method output = roundTrip(Fixtures.dex(ctx.finish()), input, "arr-" + idx++);
            assertEquals(0, SharedConditionalRegions.runArrayPrefixes(new MethodContext(output)));
            for (int[] arr : new int[][] {null, new int[0], new int[] {3, 4}}) {
                var b = new NpNumericInterpreter(Fixtures.dex(input));
                var a = new NpNumericInterpreter(Fixtures.dex(output));
                assertArrayEquals((int[]) b.run(Signatures.of(input), arr, 2), (int[]) a.run(Signatures.of(output), arr, 2));
                assertEquals(b.allocationAttempts(), a.allocationAttempts());
            }
        }
        for (String hazard : List.of("protected", "debug", "business-call", "loop", "monitor")) {
            assertEquals(hazard, 0, SharedConditionalRegions.runArrayPrefixes(new MethodContext(arrayPrefixFixture(Opcode.NEW_ARRAY, false, hazard))));
        }
    }

    private Method specializedTailFixture(String hazard) {
        var b = new MethodImplementationBuilder(8);
        Fixtures.integer(b, 0, 0);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        if (hazard.equals("debug")) b.addLineNumber(9);
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_LEZ, 6, b.getLabel("false")));
        Fixtures.integer(b, 2, 1);
        Fixtures.go(b, "common");
        b.addLabel("false");
        Fixtures.integer(b, 2, 0);
        Fixtures.go(b, "common");
        b.addLabel("common");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, EFFECT));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, hazard.equals("opaque-write") ? 2 : 0));
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 3, 7, new ImmutableTypeReference("[I")));
        if (hazard.equals("monitor")) {
            b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_ENTER, 3));
            b.addInstruction(new BuilderInstruction11x(Opcode.MONITOR_EXIT, 3));
        }
        if (hazard.equals("loop")) Fixtures.go(b, "common");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, b.getLabel("no")));
        Fixtures.integer(b, 4, 11);
        Fixtures.go(b, "result");
        b.addLabel("no");
        Fixtures.integer(b, 4, 22);
        b.addLabel("result");
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 4, 4, 6));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 4, 0, 0, 0, 0, EFFECT));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        if (hazard.equals("protected")) {
            b.addLabel("handler");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.integer(b, 0, -1);
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            b.addCatch("Ljava/lang/Exception;", b.getLabel("common"), b.getLabel("end"), b.getLabel("handler"));
        }
        return Fixtures.method("flow", params("I", "I"), "I", b.getMethodImplementation());
    }

    @Test
    public void specializedTailsHandlesKnownBranchesThrowsAndPipelineTrigger() throws Exception {
        Method input = specializedTailFixture("");
        var ctx = new MethodContext(input);
        int rounds = 0;
        while (SpecializedTails.run(ctx) != 0) {
            rounds++;
            assertTrue(rounds < 8);
        }
        assertTrue(rounds > 0);
        Method output = roundTrip(effectDex(ctx.finish()), input, "tail");
        assertEquals(0, SpecializedTails.run(new MethodContext(output)));
        for (int v : new int[] {-1, 0, 1}) {
            var b = new NpNumericInterpreter(effectDex(input));
            var a = new NpNumericInterpreter(effectDex(output));
            assertEquals(b.run(Signatures.of(input), v, 2), a.run(Signatures.of(output), v, 2));
            assertEquals(2, a.field(Signatures.of(TRACE)));
            assertThrows(NegativeArraySizeException.class, () -> a.run(Signatures.of(output), v, -1));
            assertEquals(1, a.field(Signatures.of(TRACE)));
        }
        for (String hazard : List.of("opaque-write", "loop", "monitor", "protected", "debug")) {
            assertEquals(hazard, 0, SpecializedTails.run(new MethodContext(specializedTailFixture(hazard))));
        }

        // Full pipeline uses SpecializedTails on NP evidence
        var code = new MutableMethodImplementation(input.getImplementation());
        code.addInstruction(0, new BuilderInstruction21c(Opcode.CONST_STRING, 4, new ImmutableStringReference("tail")));
        code.addInstruction(1, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 4, 0, 0, 0, 0, Fixtures.NP_HASH));
        Method withNp = new ImmutableMethod(OWNER, input.getName(), input.getParameters(), input.getReturnType(), input.getAccessFlags(), Set.of(), Set.of(), code);
        var classes = new ArrayList<ClassDef>(Fixtures.npDex().getClasses());
        classes.removeIf(c -> c.getType().equals(OWNER));
        classes.addAll(effectDex(withNp).getClasses());
        var result = new Deobfuscator(TransformerRegistry.discover()).transform(
                new ImmutableDexFile(Opcodes.forApi(28), classes), RunConfiguration.defaults().transformers(), 20);
        assertEquals(0, result.failedMethods());
        assertTrue(result.methods().stream().flatMap(m -> m.steps().stream()).flatMap(s -> s.result().notes().stream())
                .anyMatch(s -> s.startsWith("constant terminal traces specialized:")));
    }

    // --- RedundantMoves, HandlerLiteralRegisters, HandlerEntries ---

    @Test
    public void redundantMovesAndHandlerLiteralRegistersRespectJoinsCastsAndExceptions() {
        // Inverse moves & wide overlap
        for (boolean entry : List.of(false, true)) {
            var b = new MethodImplementationBuilder(3);
            if (entry) { Fixtures.integer(b, 2, 0); b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, b.getLabel("second"))); }
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 0, 1));
            b.addLabel("second");
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 1, 0));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            assertEquals(entry ? 0 : 1, RedundantMoves.run(new MethodContext(Fixtures.method("copies", List.of(), "Ljava/lang/Object;", b.getMethodImplementation()))));
        }
        for (int src : new int[] {1, 2}) {
            var b = new MethodImplementationBuilder(4);
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_WIDE, 0, src));
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_WIDE, src, 0));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            assertEquals(src == 1 ? 0 : 1, RedundantMoves.run(new MethodContext(Fixtures.method("wide", List.of(), "J", b.getMethodImplementation()))));
        }

        // Cast / partial-wide / exception-entry barriers
        var castB = new MethodImplementationBuilder(4);
        castB.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 0, 2));
        castB.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 1, 0));
        castB.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/String;")));
        castB.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 0, 1));
        castB.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        assertEquals(0, RedundantMoves.run(new MethodContext(Fixtures.method("cast", List.of(), "Ljava/lang/Object;", castB.getMethodImplementation()))));

        // Joins require equal registers on every path
        for (boolean div : new boolean[] {false, true}) {
            var jb = new MethodImplementationBuilder(4);
            jb.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 0, 2));
            jb.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 3, jb.getLabel("other")));
            jb.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 1, 0));
            Fixtures.go(jb, "join");
            jb.addLabel("other");
            jb.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 1, div ? 3 : 0));
            jb.addLabel("join");
            jb.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 0, 1));
            jb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            var ctx = new MethodContext(Fixtures.method("joinCopies", params("I", "I"), "I", jb.getMethodImplementation()));
            assertEquals(div ? 0 : 1, RedundantMoves.run(ctx));
        }

        // HandlerLiteralRegisters
        var lb = new MethodImplementationBuilder(3);
        Fixtures.string(lb, 0, "old");
        Fixtures.string(lb, 2, "live");
        lb.addLabel("start");
        lb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, CONSUME));
        lb.addLabel("end");
        Fixtures.string(lb, 0, "new");
        lb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, CONSUME));
        lb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, CONSUME));
        lb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        lb.addLabel("handler");
        lb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        lb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, CONSUME));
        lb.addInstruction(new BuilderInstruction11x(Opcode.THROW, 1));
        lb.addCatch(lb.getLabel("start"), lb.getLabel("end"), lb.getLabel("handler"));
        var lctx = new MethodContext(Fixtures.method("literal", List.of(), "V", lb.getMethodImplementation()));
        CodeGraph before = lctx.graph();
        assertEquals(1, HandlerLiteralRegisters.run(lctx));
        CodeGraph after = lctx.graph();
        int changed = 0;
        for (int i = 0; i < before.size(); i++) {
            assertEquals(before.protection(i), after.protection(i));
            if (before.at(i) instanceof VariableRegisterInstruction
                    && !Arrays.equals(ConstantEvaluator.arguments(before.at(i)), ConstantEvaluator.arguments(after.at(i)))) {
                changed++;
            }
        }
        assertEquals(2, changed);
        assertEquals(0, HandlerLiteralRegisters.run(lctx));
    }

    // --- SharedConditionalRegions, HandlerEntries, and NpCleanup triggering ---

    private Method shortCircuitMethod(boolean protectedCode) {
        var b = new MethodImplementationBuilder(5);
        Fixtures.integer(b, 0, 0);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        Fixtures.integer(b, 1, 0);
        b.addLabel("start");
        Fixtures.integer(b, 2, 1);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 4, 0, 0, 0, MARK));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, b.getLabel("c")));
        Fixtures.integer(b, 2, 2);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 4, 0, 0, 0, MARK));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 0, b.getLabel("yes")));
        b.addLabel("c");
        Fixtures.integer(b, 2, 4);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 4, 0, 0, 0, MARK));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, b.getLabel("join")));
        b.addLabel("yes");
        Fixtures.integer(b, 1, 1);
        b.addLabel("join");
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, TRACE));
        b.addInstruction(new BuilderInstruction22b(Opcode.MUL_INT_LIT8, 0, 0, 10));
        b.addInstruction(new BuilderInstruction12x(Opcode.ADD_INT_2ADDR, 0, 1));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        if (protectedCode) {
            b.addLabel("handler");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.integer(b, 0, -1);
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            b.addCatch(b.getLabel("start"), b.getLabel("join"), b.getLabel("handler"));
        }
        return Fixtures.method("flow", params("I"), "I", b.getMethodImplementation());
    }

    @Test
    public void shortCircuitSplittingNpCleanupTriggeringAndHandlerReconnection() throws Exception {
        Method original = shortCircuitMethod(false);
        var ctx = new MethodContext(original);
        assertEquals(1, SharedConditionalRegions.run(ctx));
        assertEquals(1, SharedConditionalRegions.run(ctx));
        assertEquals(0, SharedConditionalRegions.run(ctx));
        Method output = roundTrip(markDex(ctx.finish()), original, "sc");
        var before = new NpNumericInterpreter(markDex(original));
        var after = new NpNumericInterpreter(markDex(output));
        for (int bits = 0; bits < 8; bits++) {
            assertEquals(before.run(Signatures.of(original), bits), after.run(Signatures.of(output), bits));
        }
        assertEquals(0, SharedConditionalRegions.run(new MethodContext(shortCircuitMethod(true))));

        // Plain layouts without NP helpers stay unchanged; with synthetic NP helper class they normalize cleanly.
        assertEquals(0, new DexEngine(List.of(new NpCleanup()), 20).transform(markDex(original)).changedMethods());
        List<ClassDef> withNp = new ArrayList<>(markDex(original).getClasses());
        withNp.add(NpSynthetic.helperClass());
        DexFile npInput = new ImmutableDexFile(Opcodes.forApi(28), withNp);
        var npRes = new DexEngine(List.of(new UnreachableCodeTransformer(), new NpCleanup()), 20).transform(npInput);
        assertEquals(0, npRes.failedMethods());
        assertTrue(npRes.methods().stream().filter(m -> m.method().equals(Signatures.of(original))).findFirst().orElseThrow().edits() > 0);
        assertEquals(0, new DexEngine(List.of(new UnreachableCodeTransformer(), new NpCleanup()), 20).transform(npRes.dex()).changedMethods());

        // Unrelated plain return stays untouched even with synthetic NP helpers present.
        var rb = new MethodImplementationBuilder(1);
        Fixtures.integer(rb, 0, 7);
        Fixtures.go(rb, "done");
        rb.addLabel("done");
        rb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method plainRet = Fixtures.method("plainReturn", List.of(), "I", rb.getMethodImplementation());
        List<ClassDef> plainClasses = new ArrayList<>(markDex(plainRet).getClasses());
        plainClasses.add(NpSynthetic.helperClass());
        DexFile plainDex = new ImmutableDexFile(Opcodes.forApi(28), plainClasses);
        var plainRes = new DexEngine(List.of(new NpCleanup()), 20).transform(plainDex);
        assertEquals(0, plainRes.methods().stream().filter(m -> m.method().equals(Signatures.of(plainRet))).findFirst().orElseThrow().edits());

        // HandlerEntries reconnection keeps ordered catch handlers and refuses shared normal entries
        var hb = new MethodImplementationBuilder(3);
        Fixtures.integer(hb, 0, 42);
        Fixtures.integer(hb, 1, 0);
        hb.addLabel("start");
        hb.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 0, 0, 1));
        hb.addLabel("end");
        hb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        hb.addLabel("stub");
        hb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        Fixtures.go(hb, "body");
        hb.addLabel("typed");
        hb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        Fixtures.integer(hb, 0, 7);
        hb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        hb.addLabel("body");
        hb.addInstruction(new BuilderInstruction11x(Opcode.THROW, 2));
        hb.addCatch("Ljava/lang/ArithmeticException;", hb.getLabel("start"), hb.getLabel("end"), hb.getLabel("typed"));
        hb.addCatch(hb.getLabel("start"), hb.getLabel("end"), hb.getLabel("stub"));
        Method handlerMethod = Fixtures.method("handler", List.of(), "I", hb.getMethodImplementation());
        var hctx = new MethodContext(handlerMethod);
        assertEquals(1, HandlerEntries.run(hctx));
        new UnreachableCodeTransformer().run(hctx);
        assertEquals(0, HandlerEntries.run(hctx));
        Method hout = roundTrip(Fixtures.dex(hctx.finish()), handlerMethod, "handler");
        var handlers = hout.getImplementation().getTryBlocks().get(0).getExceptionHandlers();
        assertEquals(Arrays.asList("Ljava/lang/ArithmeticException;", null),
                handlers.stream().map(ExceptionHandler::getExceptionType).toList());
        CodeGraph hg = new CodeGraph(hout.getImplementation());
        int all = hg.index(handlers.get(1).getHandlerCodeAddress());
        assertEquals(Opcode.MOVE_EXCEPTION, hg.at(all).getOpcode());
        assertEquals(Opcode.THROW, hg.at(all + 1).getOpcode());
    }

    @Test
    public void deadArrayAllocationsPrunesWriteOnlyPrimitiveArraysAndPreservesUnsafeOrEscapingOnes() {
        // Dead primitive arrays with fill-array-data and in-bounds aput-byte are eliminated with payloads
        var b = new MethodImplementationBuilder(5);
        Fixtures.integer(b, 0, 3);
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 1, b.getLabel("data")));
        Fixtures.integer(b, 2, 1);
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 3, 2, new ImmutableTypeReference("[B")));
        Fixtures.integer(b, 4, 0);
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 0, 3, 4));
        Fixtures.string(b, 1, "done");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        b.addLabel("data");
        b.addInstruction(new BuilderArrayPayload(1, List.of((byte) 1, (byte) 2, (byte) 3)));
        Method dead = Fixtures.method("deadArrays", List.of(), "Ljava/lang/String;", b.getMethodImplementation());
        var dctx = new MethodContext(dead);
        assertTrue(DeadArrayAllocations.remove(dctx) > 0);
        List<Opcode> ops = new ArrayList<>();
        dctx.finish().getImplementation().getInstructions().forEach(i -> ops.add(i.getOpcode()));
        assertEquals(List.of(Opcode.CONST_STRING, Opcode.RETURN_OBJECT), ops);
        assertEquals(0, DeadArrayAllocations.remove(new MethodContext(dctx.finish())));

        // Counterexample 1: negative or unknown array length may throw NegativeArraySizeException -> kept
        var neg = new MethodImplementationBuilder(2);
        Fixtures.integer(neg, 0, -1);
        neg.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        neg.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        assertEquals(0, DeadArrayAllocations.remove(new MethodContext(Fixtures.method("negLen", List.of(), "V", neg.getMethodImplementation()))));

        // Counterexample 2: out-of-bounds aput-byte may throw ArrayIndexOutOfBoundsException -> kept
        var oob = new MethodImplementationBuilder(3);
        Fixtures.integer(oob, 0, 1);
        oob.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        Fixtures.integer(oob, 2, 5);
        oob.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 0, 1, 2));
        oob.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        assertEquals(0, DeadArrayAllocations.remove(new MethodContext(Fixtures.method("oobPut", List.of(), "V", oob.getMethodImplementation()))));

        // Counterexample 3: escaping array (returned) -> kept
        var esc = new MethodImplementationBuilder(2);
        Fixtures.integer(esc, 0, 2);
        esc.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        esc.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        assertEquals(0, DeadArrayAllocations.remove(new MethodContext(Fixtures.method("escape", List.of(), "[B", esc.getMethodImplementation()))));
    }

    @Test
    public void forwardingTrampolinesInlineRangeAndVirtualCallsPruneDeadAndGuardSafety() {
        var targetRange = new ImmutableMethodReference("Lsample/Target;", "mix", List.of("J", "J", "I"), "J");
        var targetVirt = new ImmutableMethodReference("Ljava/lang/String;", "length", List.of(), "I");
        var trampRange = new ImmutableMethodReference(OWNER, "trampRange", List.of("J", "J", "I"), "J");
        var trampVirt = new ImmutableMethodReference(OWNER, "trampVirt", List.of("Ljava/lang/String;"), "I");
        var trampReorder = new ImmutableMethodReference(OWNER, "trampReorder", List.of("I", "I"), "I");
        var targetTwo = new ImmutableMethodReference("Lsample/Target;", "sub", List.of("I", "I"), "I");
        var trampSide = new ImmutableMethodReference("Lsample/Side;", "trampSide", List.of("Ljava/lang/String;"), "I");

        // Trampoline 1: invoke-static/range with wide J, J, I (5 register slots: v0..v4) wrapped in goto bounce
        var rb = new MethodImplementationBuilder(5);
        Fixtures.go(rb, "body");
        rb.addLabel("body");
        rb.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 0, 5, targetRange));
        rb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
        rb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        Method mTrampRange = Fixtures.method("trampRange", List.of(
                new ImmutableMethodParameter("J", null, null),
                new ImmutableMethodParameter("J", null, null),
                new ImmutableMethodParameter("I", null, null)), "J", rb.getMethodImplementation());

        // Trampoline 2: invoke-virtual forwarding
        var vb = new MethodImplementationBuilder(2);
        vb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 1, 0, 0, 0, 0, targetVirt));
        vb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        vb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method mTrampVirt = Fixtures.method("trampVirt", List.of(
                new ImmutableMethodParameter("Ljava/lang/String;", null, null)), "I", vb.getMethodImplementation());

        // Counterexample 1: reordered arguments (p1, p0) -> must NOT be inlined
        var ob = new MethodImplementationBuilder(2);
        ob.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 0, 0, 0, 0, targetTwo));
        ob.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        ob.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method mTrampReorder = Fixtures.method("trampReorder", List.of(
                new ImmutableMethodParameter("I", null, null),
                new ImmutableMethodParameter("I", null, null)), "I", ob.getMethodImplementation());

        // Caller exercising range (start=2, count=5 -> v2..v6!), virtual, reorder, side-effect clinit, and disjoint reflection
        var cb = new MethodImplementationBuilder(8);
        cb.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 2, 5, trampRange));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
        Fixtures.string(cb, 7, "hello");
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 7, 0, 0, 0, 0, trampVirt));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 6));
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 6, 6, 0, 0, 0, trampReorder));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 6));
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 7, 0, 0, 0, 0, trampSide));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 6));
        // Disjoint constant reflection lookup must not block pruning unrelated dead trampolines
        Fixtures.string(cb, 7, "otherMethod");
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 7, 7, 7, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Class;", "getDeclaredMethod",
                        List.of("Ljava/lang/String;", "[Ljava/lang/Class;"), "Ljava/lang/reflect/Method;")));
        cb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        Method caller = Fixtures.method("caller", List.of(), "J", cb.getMethodImplementation());

        // Counterexample 2: cross-class trampoline with side-effecting <clinit>
        var clb = new MethodImplementationBuilder(1);
        clb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Lsample/Hook;", "ping", List.of(), "V")));
        clb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method sideClinit = new ImmutableMethod("Lsample/Side;", "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), clb.getMethodImplementation());
        Method sideTramp = new ImmutableMethod("Lsample/Side;", "trampSide",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", null, null)), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(), vb.getMethodImplementation());

        ClassDef ownerCls = new ImmutableClassDef(OWNER, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, Set.of(), List.of(), List.of(caller, mTrampRange, mTrampVirt, mTrampReorder));
        ClassDef sideCls = new ImmutableClassDef("Lsample/Side;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, Set.of(), List.of(), List.of(sideClinit, sideTramp));
        DexFile input = new ImmutableDexFile(Opcodes.forApi(28), List.of(ownerCls, sideCls));

        var closedSpec = List.of(new TransformerSpec("dex.inline-trampolines",
                TransformerOptions.empty().with("assumeClosedWorld", true)));
        var res = new Deobfuscator(TransformerRegistry.discover()).transform(input, closedSpec, 10);
        assertEquals(0, res.failedMethods());
        DexContext out = new DexContext(res.dex());
        // Dead inlined trampolines pruned; non-inlined trampReorder & sideTramp retained
        assertFalse(out.methods().containsKey(Signatures.of(mTrampRange)));
        assertFalse(out.methods().containsKey(Signatures.of(mTrampVirt)));
        assertTrue(out.methods().containsKey(Signatures.of(mTrampReorder)));
        assertTrue(out.methods().containsKey(Signatures.of(sideTramp)));
        // Verify BuilderInstruction3rc preserved exact start=2, count=5!
        Method outCaller = out.methods().get(Signatures.of(caller));
        List<Instruction> insns = new ArrayList<>();
        outCaller.getImplementation().getInstructions().forEach(insns::add);
        var rangeInsn = (org.jf.dexlib2.iface.instruction.RegisterRangeInstruction) insns.get(0);
        assertEquals(Opcode.INVOKE_STATIC_RANGE, insns.get(0).getOpcode());
        assertEquals(2, rangeInsn.getStartRegister());
        assertEquals(5, rangeInsn.getRegisterCount());
        assertEquals(Signatures.of(targetRange), Signatures.of((MethodReference) ((ReferenceInstruction) insns.get(0)).getReference()));
        assertEquals(Opcode.INVOKE_VIRTUAL, insns.get(3).getOpcode());
        assertEquals(Signatures.of(targetVirt), Signatures.of((MethodReference) ((ReferenceInstruction) insns.get(3)).getReference()));
        // Idempotent on second run
        assertEquals(0, new Deobfuscator(TransformerRegistry.discover()).transform(res.dex(), closedSpec, 10).changedMethods());
        // Open-world mode keeps public trampolines even after inlining
        var openRes = new Deobfuscator(TransformerRegistry.discover()).transform(input,
                List.of(new TransformerSpec("dex.inline-trampolines")), 10);
        assertTrue(new DexContext(openRes.dex()).methods().containsKey(Signatures.of(mTrampVirt)));

        // Multi-hop chain: ExternalCaller -> Helper.pubWrap -> Helper.privInner -> PkgTarget.pkgMethod
        // Must converge in a single run (idempotent on second pass) even though privInner is private to Helper.
        var pkgTargetRef = new ImmutableMethodReference("Lsample/PkgTarget;", "pkgMethod", List.of("I"), "I");
        var privInnerRef = new ImmutableMethodReference("Lsample/Helper;", "privInner", List.of("I"), "I");
        var pubWrapRef = new ImmutableMethodReference("Lsample/Helper;", "pubWrap", List.of("I"), "I");
        var tb = new MethodImplementationBuilder(2);
        tb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        Method pkgTargetMethod = new ImmutableMethod("Lsample/PkgTarget;", "pkgMethod",
                List.of(new ImmutableMethodParameter("I", null, null)), "I",
                AccessFlags.STATIC.getValue(), Set.of(), Set.of(), tb.getMethodImplementation());
        var ib1 = new MethodImplementationBuilder(2);
        ib1.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, pkgTargetRef));
        ib1.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        ib1.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method privInner = new ImmutableMethod("Lsample/Helper;", "privInner",
                List.of(new ImmutableMethodParameter("I", null, null)), "I",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(), ib1.getMethodImplementation());
        var ib2 = new MethodImplementationBuilder(2);
        ib2.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, privInnerRef));
        ib2.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        ib2.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method pubWrap = new ImmutableMethod("Lsample/Helper;", "pubWrap",
                List.of(new ImmutableMethodParameter("I", null, null)), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(), ib2.getMethodImplementation());
        var eb = new MethodImplementationBuilder(2);
        eb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, pubWrapRef));
        eb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        eb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method extCaller = new ImmutableMethod("Lsample/ExtCaller;", "call",
                List.of(new ImmutableMethodParameter("I", null, null)), "I",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(), eb.getMethodImplementation());
        DexFile chainDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                new ImmutableClassDef("Lsample/PkgTarget;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(pkgTargetMethod)),
                new ImmutableClassDef("Lsample/Helper;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(privInner, pubWrap)),
                new ImmutableClassDef("Lsample/ExtCaller;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), List.of(extCaller))));
        var chainSpec = List.of(new TransformerSpec("dex.inline-trampolines"));
        var chainPass1 = new Deobfuscator(TransformerRegistry.discover()).transform(chainDex, chainSpec, 10);
        assertEquals(0, chainPass1.failedMethods());
        var chainPass2 = new Deobfuscator(TransformerRegistry.discover()).transform(chainPass1.dex(), chainSpec, 10);
        assertEquals(0, chainPass2.changedMethods());
        assertEquals(0, chainPass2.dexEdits());
    }
}
