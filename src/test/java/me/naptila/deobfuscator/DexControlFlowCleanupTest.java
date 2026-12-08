package me.naptila.deobfuscator;

import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;
import java.util.TreeMap;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.BlockLayout;
import me.naptila.deobfuscator.dex.BranchThreading;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DeadAssignments;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.dex.SwitchDefaultEdges;
import me.naptila.deobfuscator.dex.SwitchDefaults;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.BuilderInstruction;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.MutableMethodImplementation;
import org.jf.dexlib2.builder.SwitchLabelElement;
import org.jf.dexlib2.builder.instruction.BuilderArrayPayload;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22s;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import org.jf.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.debug.LineNumber;
import org.jf.dexlib2.iface.instruction.Instruction;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableField;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.jf.dexlib2.immutable.value.ImmutableIntEncodedValue;
import org.jf.dexlib2.writer.pool.DexPool;
import org.junit.BeforeClass;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

/** Unit tests for generic DEX CFG transformations: BranchRelaxation, SwitchDefaults, SwitchDefaultEdges, BranchThreading, BlockLayout, and ExceptionFlow. */
public class DexControlFlowCleanupTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();

    private static final String OWNER = "Lsample/Test;";
    private static final ImmutableFieldReference TRACE = new ImmutableFieldReference(OWNER, "trace", "I");
    private static final int[] INPUTS = {Integer.MIN_VALUE, -1024, -1, 0, 1, 1024, Integer.MAX_VALUE};

    private static DexFile exceptionInput;
    private static DexFile exceptionOutput;

    @BeforeClass
    public static void prepareExceptionFixtures() {
        exceptionInput = ExceptionFixtures.input();
        var result = ExceptionFixtures.transform(exceptionInput);
        assertEquals(result.methods().toString(), 0, result.failedMethods());
        assertTrue(result.methods().stream().allMatch(DexEngine.MethodReport::converged));
        exceptionOutput = result.dex();
    }

    private static List<ImmutableMethodParameter> params(String... types) {
        return Arrays.stream(types).map(t -> new ImmutableMethodParameter(t, Set.of(), null)).toList();
    }

    private static DexFile traceDex(Method method) {
        Field trace = new ImmutableField(
                OWNER, "trace", "I", AccessFlags.STATIC.getValue(),
                new ImmutableIntEncodedValue(0), Set.of(), Set.of());
        return new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                OWNER, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), "Layout.java", Set.of(), List.of(trace), List.of(method))));
    }

    // --- BranchRelaxation ---

    @Test
    public void distantForwardAndBackwardConditionalsRelaxAndPreserveProtection() throws Exception {
        var b = new MethodImplementationBuilder(2);
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 1, b.getLabel("far")));
        b.addLabel("end");
        Fixtures.integer(b, 0, 10);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        for (int i = 0; i < 32740; i++) b.addInstruction(new BuilderInstruction10x(Opcode.NOP));
        b.addLabel("far");
        Fixtures.integer(b, 0, 20);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("handler");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.THROW, 0));
        b.addCatch(b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        Method forward = Fixtures.method("wide", params("I"), "I", b.getMethodImplementation());

        var context = new MethodContext(forward);
        List<BuilderInstruction> padding = new ArrayList<>();
        for (int i = 0; i < 100; i++) padding.add(new BuilderInstruction10x(Opcode.NOP));
        Edits.apply(context.code(), List.of(new Edits.Edit(3, true, padding)));
        Method output = context.finish();

        CodeGraph graph = new CodeGraph(output.getImplementation());
        assertEquals(Opcode.IF_NEZ, graph.at(0).getOpcode());
        assertEquals(Opcode.GOTO_32, graph.at(1).getOpcode());
        assertEquals(2, (int) graph.successors(0).get(0));
        assertEquals(graph.protection(0), graph.protection(1));
        assertFalse(graph.protection(0).isEmpty());
        Path file = directory.getRoot().toPath().resolve("wide.dex");
        DexFiles.write(file, Fixtures.dex(output));
        var interpreter = new NpNumericInterpreter(DexFiles.read(file));
        assertEquals(20, interpreter.run(Signatures.of(output), 0));
        assertEquals(10, interpreter.run(Signatures.of(output), -1));
        assertEquals(10, interpreter.run(Signatures.of(output), 1));

        var back = new MethodImplementationBuilder(2);
        back.addLabel("start");
        for (int i = 0; i < 32740; i++) back.addInstruction(new BuilderInstruction10x(Opcode.NOP));
        back.addInstruction(new BuilderInstruction22t(Opcode.IF_LT, 0, 1, back.getLabel("start")));
        back.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        var c = new MethodContext(Fixtures.method("back", List.of(), "V", back.getMethodImplementation()));
        for (int i = 0; i < 100; i++) c.code().addInstruction(1, new BuilderInstruction10x(Opcode.NOP));
        var g = c.graph();
        assertEquals(Opcode.IF_GE, g.at(g.size() - 3).getOpcode());
        assertEquals(Opcode.GOTO_32, g.at(g.size() - 2).getOpcode());
        assertEquals(0, (int) g.successors(g.size() - 2).get(0));
    }

    // --- SwitchDefaults, BranchThreading, SwitchDefaultEdges ---

    private Method sharedDefault(String mode) {
        var b = new MethodImplementationBuilder(4);
        if (mode.equals("read")) Fixtures.integer(b, 0, 90);
        if (mode.equals("bypass")) b.addInstruction(new BuilderInstruction21t(Opcode.IF_LEZ, 3, b.getLabel("default")));
        b.addLabel("switch");
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 3, b.getLabel("payload")));
        Fixtures.go(b, "default");
        b.addLabel("positive");
        if (mode.equals("read")) b.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 1, 0));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_LEZ, 3, b.getLabel("default")));
        Fixtures.integer(b, 0, 7);
        Fixtures.go(b, "return");
        b.addLabel("negative");
        if (mode.equals("write")) Fixtures.integer(b, 0, 9);
        Fixtures.go(b, "default");
        b.addLabel("default");
        Fixtures.integer(b, 0, -1);
        Fixtures.go(b, "return");
        b.addLabel("return");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("payload");
        b.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement(-1, b.getLabel("negative")),
                new SwitchLabelElement(1, b.getLabel("positive")))));
        return Fixtures.method("sharedDefault", params("I"), "I", b.getMethodImplementation());
    }

    @Test
    public void switchDefaultsAndBranchThreadingPreserveSemanticsAndCycles() throws Exception {
        Method original = sharedDefault("safe");
        MethodContext context = new MethodContext(original);
        assertEquals(1, SwitchDefaults.run(context));
        assertEquals(0, SwitchDefaults.run(context));
        Path path = directory.getRoot().toPath().resolve("default.dex");
        DexPool.writeTo(path.toString(), Fixtures.dex(context.finish()));
        Method reloaded = Fixtures.first(DexFiles.read(path));
        for (int value : new int[] {Integer.MIN_VALUE, -1, 0, 1, 2, Integer.MAX_VALUE}) {
            assertEquals(Fixtures.execute(original, value), Fixtures.execute(reloaded, value));
        }

        for (String mode : List.of("read", "write", "bypass")) {
            assertEquals(mode, 0, SwitchDefaults.run(new MethodContext(sharedDefault(mode))));
        }

        MethodContext threaded = new MethodContext(original);
        assertTrue(BranchThreading.run(threaded) > 0);
        assertEquals(0, BranchThreading.run(threaded));
        for (int value : new int[] {-2, -1, 0, 1, 2}) {
            assertEquals(Fixtures.execute(original, value), Fixtures.execute(threaded.finish(), value));
        }

        var cycle = new MethodImplementationBuilder(0);
        cycle.addLabel("one");
        Fixtures.go(cycle, "two");
        cycle.addLabel("two");
        Fixtures.go(cycle, "one");
        assertEquals(0, BranchThreading.run(new MethodContext(Fixtures.method("cycle", List.of(), "V", cycle.getMethodImplementation()))));
    }

    private Method switchEdgeFixture(Opcode condition, boolean protectedCode) {
        var b = new MethodImplementationBuilder(4);
        Fixtures.integer(b, 0, 91);
        Fixtures.integer(b, 1, 0);
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 3, b.getLabel("hash")));
        Fixtures.go(b, "default");
        b.addLabel("default");
        Fixtures.integer(b, 0, -1);
        Fixtures.go(b, "select");
        b.addLabel("case");
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 2, 0));
        if (condition.name.endsWith("z")) {
            b.addInstruction(new BuilderInstruction21t(condition, 3, b.getLabel("default")));
        } else {
            b.addInstruction(new BuilderInstruction22t(condition, 3, 1, b.getLabel("default")));
        }
        Fixtures.integer(b, 0, 7);
        Fixtures.go(b, "select");
        b.addLabel("select");
        b.addInstruction(new BuilderInstruction31t(Opcode.PACKED_SWITCH, 0, b.getLabel("selector")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("matched");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        if (protectedCode) {
            b.addLabel("catch");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.integer(b, 0, -9);
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            b.addCatch(b.getLabel("case"), b.getLabel("select"), b.getLabel("catch"));
        }
        b.addLabel("hash");
        b.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement(-1, b.getLabel("case")),
                new SwitchLabelElement(0, b.getLabel("case")),
                new SwitchLabelElement(1, b.getLabel("case")))));
        b.addLabel("selector");
        b.addInstruction(new BuilderPackedSwitchPayload(7, List.of(b.getLabel("matched"))));
        return Fixtures.method("classify", params("I"), "I", b.getMethodImplementation());
    }

    @Test
    public void switchDefaultEdgesHandlesEveryConditionAndRemovesFallthroughGoto() throws Exception {
        for (Opcode op : List.of(
                Opcode.IF_EQ, Opcode.IF_NE, Opcode.IF_LT, Opcode.IF_GE, Opcode.IF_LE, Opcode.IF_GT,
                Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_GEZ, Opcode.IF_LEZ, Opcode.IF_GTZ)) {
            Method before = switchEdgeFixture(op, false);
            var context = new MethodContext(before);
            assertEquals(0, SwitchDefaults.run(context));
            assertEquals(op.name, 1, SwitchDefaultEdges.run(context));
            assertEquals(0, SwitchDefaultEdges.run(context));
            Path path = directory.getRoot().toPath().resolve(op.toString() + ".dex");
            DexFiles.write(path, Fixtures.dex(context.finish()));
            var orig = new NpNumericInterpreter(Fixtures.dex(before));
            var out = new NpNumericInterpreter(DexFiles.read(path));
            for (int value : new int[] {Integer.MIN_VALUE, -2, -1, 0, 1, 2, Integer.MAX_VALUE}) {
                assertEquals(op.name + " " + value, orig.run(Signatures.of(before), value), out.run(Signatures.of(before), value));
            }
        }
        assertEquals(0, SwitchDefaultEdges.run(new MethodContext(switchEdgeFixture(Opcode.IF_EQZ, true))));

        var b = new MethodImplementationBuilder(2);
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_LEZ, 1, b.getLabel("jump")));
        Fixtures.integer(b, 0, 8);
        b.addLabel("jump");
        Fixtures.go(b, "next");
        b.addLabel("next");
        Fixtures.integer(b, 0, 7);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method method = Fixtures.method("next", params("I"), "I", b.getMethodImplementation());
        var context = new MethodContext(method);
        assertTrue(BranchThreading.run(context) > 0);
        assertEquals(0, BranchThreading.run(context));
        Path path = directory.getRoot().toPath().resolve("next.dex");
        DexFiles.write(path, Fixtures.dex(context.finish()));
        var output = new NpNumericInterpreter(DexFiles.read(path));
        for (int value : new int[] {-1, 0, 1}) assertEquals(7, output.run(Signatures.of(method), value));
    }

    // --- BlockLayout & ProtectedBlockLayout ---

    private int normalizeLayout(MethodContext context) {
        int changes = 0;
        while (BlockLayout.run(context) != 0) {
            changes++;
            assertTrue("Block order did not stabilize", changes < 8);
        }
        return changes;
    }

    private Method serializeLayout(Method method, String name) throws Exception {
        Path path = directory.getRoot().toPath().resolve(name + ".dex");
        DexFiles.write(path, traceDex(method));
        Method output = new DexContext(DexFiles.read(path)).findMethod(Signatures.of(method)).orElseThrow();
        assertEquals(0, BlockLayout.run(new MethodContext(output)));
        assertEquals(method.getImplementation().getRegisterCount(), output.getImplementation().getRegisterCount());
        return output;
    }

    private Method randomDag(int seed) {
        Random random = new Random(seed);
        int count = 12;
        var b = new MethodImplementationBuilder(4);
        Fixtures.integer(b, 0, 17);
        Fixtures.go(b, "block0");
        List<Integer> order = new ArrayList<>();
        for (int i = 0; i < count; i++) order.add(i);
        Collections.shuffle(order, random);
        List<Opcode> conditions = List.of(
                Opcode.IF_EQZ, Opcode.IF_NEZ, Opcode.IF_LTZ, Opcode.IF_LEZ, Opcode.IF_GTZ, Opcode.IF_GEZ);
        for (int block : order) {
            b.addLabel("block" + block);
            b.addInstruction(new BuilderInstruction22b(Opcode.MUL_INT_LIT8, 0, 0, 3));
            b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, block + 1));
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
            if (block == count - 1) {
                b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            } else {
                b.addInstruction(new BuilderInstruction22s(Opcode.XOR_INT_LIT16, 1, 3, block * 257));
                int left = block + 1 + random.nextInt(count - block - 1);
                int right = block + 1 + random.nextInt(count - block - 1);
                b.addInstruction(new BuilderInstruction21t(
                        conditions.get(random.nextInt(conditions.size())), 1, b.getLabel("block" + left)));
                Fixtures.go(b, "block" + right);
            }
        }
        return Fixtures.method("flow", params("I"), "I", b.getMethodImplementation());
    }

    @Test
    public void blockLayoutPreservesDagsLoopsReferencesExceptionsAndMetadataGuards() throws Exception {
        int changed = 0;
        for (int seed = 0; seed < 40; seed++) {
            Method input = randomDag(seed);
            var context = new MethodContext(input);
            changed += normalizeLayout(context);
            Method output = serializeLayout(context.finish(), "dag-" + seed);
            var before = new NpNumericInterpreter(traceDex(input));
            var after = new NpNumericInterpreter(traceDex(output));
            for (int value : INPUTS) {
                assertEquals(before.run(Signatures.of(input), value), after.run(Signatures.of(output), value));
                assertEquals(before.field(Signatures.of(TRACE)), after.field(Signatures.of(TRACE)));
            }
        }
        assertTrue(changed > 0);

        // Loop backedges & effects
        var lb = new MethodImplementationBuilder(5);
        Fixtures.integer(lb, 0, 0);
        Fixtures.integer(lb, 1, 0);
        Fixtures.go(lb, "guard");
        lb.addLabel("exit");
        lb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        lb.addLabel("body");
        lb.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 3));
        lb.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 1, 1));
        lb.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 1, TRACE));
        Fixtures.go(lb, "guard");
        lb.addLabel("guard");
        lb.addInstruction(new BuilderInstruction22t(Opcode.IF_LT, 1, 4, lb.getLabel("body")));
        Fixtures.go(lb, "exit");
        Method loop = Fixtures.method("flow", params("I", "I"), "I", lb.getMethodImplementation());
        var lctx = new MethodContext(loop);
        assertTrue(normalizeLayout(lctx) > 0);
        Method loopOut = serializeLayout(lctx.finish(), "loop");
        for (int value : INPUTS) {
            for (int rounds = 0; rounds <= 6; rounds++) {
                var before = new NpNumericInterpreter(traceDex(loop));
                var after = new NpNumericInterpreter(traceDex(loopOut));
                assertEquals(before.run(Signatures.of(loop), value, rounds), after.run(Signatures.of(loopOut), value, rounds));
                assertEquals(before.field(Signatures.of(TRACE)), after.field(Signatures.of(TRACE)));
            }
        }

        // Reference identity
        var rb = new MethodImplementationBuilder(5);
        Fixtures.go(rb, "guard");
        rb.addLabel("use");
        rb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 3));
        rb.addLabel("fallback");
        Fixtures.string(rb, 0, "fallback");
        rb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        rb.addLabel("guard");
        rb.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 4, rb.getLabel("use")));
        Fixtures.go(rb, "fallback");
        Method refMethod = Fixtures.method("flow", params("Ljava/lang/String;", "I"), "Ljava/lang/String;", rb.getMethodImplementation());
        var rctx = new MethodContext(refMethod);
        assertTrue(normalizeLayout(rctx) > 0);
        Method refOut = serializeLayout(rctx.finish(), "refs");
        var rbefore = new NpNumericInterpreter(traceDex(refMethod));
        var rafter = new NpNumericInterpreter(traceDex(refOut));
        for (String text : new String[] {null, "", new String("对象🙂")}) {
            for (int sel : INPUTS) {
                Object expected = rbefore.run(Signatures.of(refMethod), text, sel);
                Object actual = rafter.run(Signatures.of(refOut), text, sel);
                if (sel == 0) assertSame(text, actual);
                else assertEquals(expected, actual);
            }
        }

        // Debug metadata, switches, and array payloads prevent layout changes
        Method withLines = throwingMethod(false, true, false);
        Method withLocals = throwingMethod(false, false, true);
        for (Method input : List.of(withLines, withLocals)) {
            var ctx = new MethodContext(input);
            assertEquals(0, BlockLayout.run(ctx));
            List<String> bdbg = new ArrayList<>(), adbg = new ArrayList<>();
            for (var d : input.getImplementation().getDebugItems()) {
                bdbg.add(d.getDebugItemType() + ":" + d.getCodeAddress() + ":" + (d instanceof LineNumber l ? l.getLineNumber() : "local"));
            }
            for (var d : ctx.finish().getImplementation().getDebugItems()) {
                adbg.add(d.getDebugItemType() + ":" + d.getCodeAddress() + ":" + (d instanceof LineNumber l ? l.getLineNumber() : "local"));
            }
            assertEquals(bdbg, adbg);
        }
        assertEquals(0, BlockLayout.run(new MethodContext(Fixtures.flattened(false, false, false))));
        var ap = new MethodImplementationBuilder(1);
        Fixtures.integer(ap, 0, 7);
        ap.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        ap.addInstruction(new BuilderArrayPayload(1, List.of(1, 2, 3)));
        assertEquals(0, BlockLayout.run(new MethodContext(Fixtures.method("flow", List.of(), "I", ap.getMethodImplementation()))));

        // DeadAssignments.removeNonThrowing preserves potentially throwing definitions
        var db = new MethodImplementationBuilder(3);
        Fixtures.string(db, 0, "keep linkage");
        Fixtures.integer(db, 1, 7);
        Fixtures.integer(db, 2, 9);
        db.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        var dctx = new MethodContext(Fixtures.method("flow", List.of(), "I", db.getMethodImplementation()));
        assertEquals(1, DeadAssignments.removeNonThrowing(dctx));
        assertEquals(Opcode.CONST_STRING, dctx.graph().at(0).getOpcode());
    }

    private Method throwingMethod(boolean protect, boolean lines, boolean locals) {
        var b = new MethodImplementationBuilder(4);
        if (lines) b.addLineNumber(7);
        Fixtures.integer(b, 0, 11);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        Fixtures.go(b, "call");
        b.addLabel("done");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        b.addLabel("call");
        Fixtures.integer(b, 0, 22);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        if (locals) b.addStartLocal(0, new ImmutableStringReference("saved"), new ImmutableTypeReference("I"), null);
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 3, 0, 0, 0, 0, Fixtures.HASH));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        b.addLabel("end");
        Fixtures.integer(b, 0, 33);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        Fixtures.go(b, "done");
        if (protect) {
            b.addLabel("handler");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
            Fixtures.integer(b, 1, -1);
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
            b.addCatch("Ljava/lang/Exception;", b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        }
        return Fixtures.method("flow", params("Ljava/lang/String;"), "I", b.getMethodImplementation());
    }

    @Test
    public void blockLayoutPreservesUncaughtAndProtectedHandlerOrderAndRunsOnNpEvidence() throws Exception {
        Method uncaught = throwingMethod(false, false, false);
        var uctx = new MethodContext(uncaught);
        assertTrue(normalizeLayout(uctx) > 0);
        Method uout = serializeLayout(uctx.finish(), "throwing");
        var before = new NpNumericInterpreter(traceDex(uncaught));
        var after = new NpNumericInterpreter(traceDex(uout));
        assertThrows(NullPointerException.class, () -> before.run(Signatures.of(uncaught), (Object) null));
        assertThrows(NullPointerException.class, () -> after.run(Signatures.of(uout), (Object) null));
        assertEquals(22, before.field(Signatures.of(TRACE)));
        assertEquals(22, after.field(Signatures.of(TRACE)));
        for (String text : List.of("", "abc", "测试🙂")) {
            assertEquals(before.run(Signatures.of(uncaught), text), after.run(Signatures.of(uout), text));
            assertEquals(33, after.field(Signatures.of(TRACE)));
        }

        // Protected typed handlers, broader precedence, and nested catch-all
        for (boolean[] cfg : new boolean[][] {{false, false}, {false, true}, {true, false}}) {
            Method input = protectedLayoutFixture(cfg[0], cfg[1]);
            var ctx = new MethodContext(input);
            assertTrue(normalizeLayout(ctx) > 0);
            Method output = serializeLayout(ctx.finish(), "prot-" + cfg[0] + "-" + cfg[1]);
            assertEquals(agetCoverage(input), agetCoverage(output));
            if (cfg[1]) {
                assertEquals(List.of("Ljava/lang/RuntimeException;", "Ljava/lang/NullPointerException;"), agetCoverage(output).get(5));
            }
            for (byte[] primary : new byte[][] {null, new byte[0], new byte[] {-3, 9}}) {
                for (int idx : new int[] {-1, 0, 1}) {
                    var b1 = new NpNumericInterpreter(traceDex(input));
                    var a1 = new NpNumericInterpreter(traceDex(output));
                    assertEquals(b1.run(Signatures.of(input), primary, new byte[] {7}, idx),
                            a1.run(Signatures.of(output), primary, new byte[] {7}, idx));
                    assertEquals(b1.field(Signatures.of(TRACE)), a1.field(Signatures.of(TRACE)));
                }
            }
        }

        // Direct NP evidence triggers BlockLayout inside full pipeline
        Method dag = randomDag(21);
        var code = new MutableMethodImplementation(dag.getImplementation());
        code.addInstruction(0, new BuilderInstruction21c(Opcode.CONST_STRING, 2, new ImmutableStringReference("layout")));
        code.addInstruction(1, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, Fixtures.NP_HASH));
        Method input = new ImmutableMethod(OWNER, dag.getName(), dag.getParameters(), dag.getReturnType(), dag.getAccessFlags(), Set.of(), Set.of(), code);
        var classes = new ArrayList<ClassDef>(Fixtures.npDex().getClasses());
        classes.removeIf(c -> c.getType().equals(OWNER));
        classes.addAll(traceDex(input).getClasses());
        var result = new Deobfuscator(TransformerRegistry.discover()).transform(
                new ImmutableDexFile(Opcodes.forApi(28), classes), RunConfiguration.defaults().transformers(), 20);
        assertEquals(0, result.failedMethods());
        assertTrue(result.methods().stream().allMatch(DexEngine.MethodReport::converged));
        assertTrue(result.methods().stream().flatMap(m -> m.steps().stream()).flatMap(s -> s.result().notes().stream())
                .anyMatch(s -> s.startsWith("NP method blocks reordered:")));
        Method output = new DexContext(result.dex()).findMethod(Signatures.of(input)).orElseThrow();
        assertEquals(0, BlockLayout.run(new MethodContext(output)));
    }

    private Method protectedLayoutFixture(boolean nested, boolean runtimeFirst) {
        var b = new MethodImplementationBuilder(8);
        Fixtures.integer(b, 0, 41);
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        Fixtures.go(b, "load");
        b.addLabel("null");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        if (nested) {
            b.addLabel("nestedStart");
            b.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 1, 6, 7));
            b.addLabel("nestedEnd");
            Fixtures.go(b, "done");
        } else {
            b.addInstruction(new BuilderInstruction22s(Opcode.ADD_INT_LIT16, 0, 0, 2000));
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        }
        b.addLabel("done");
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 1));
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("range");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        b.addInstruction(new BuilderInstruction22s(Opcode.ADD_INT_LIT16, 0, 0, 1000));
        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("load");
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 1, 5, 7));
        b.addLabel("end");
        Fixtures.go(b, "done");
        if (runtimeFirst) {
            b.addCatch("Ljava/lang/RuntimeException;", b.getLabel("load"), b.getLabel("end"), b.getLabel("range"));
            b.addCatch("Ljava/lang/NullPointerException;", b.getLabel("load"), b.getLabel("end"), b.getLabel("null"));
        } else {
            b.addCatch("Ljava/lang/NullPointerException;", b.getLabel("load"), b.getLabel("end"), b.getLabel("null"));
            b.addCatch("Ljava/lang/IndexOutOfBoundsException;", b.getLabel("load"), b.getLabel("end"), b.getLabel("range"));
        }
        if (nested) {
            b.addLabel("outer");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
            b.addInstruction(new BuilderInstruction22s(Opcode.ADD_INT_LIT16, 0, 0, 3000));
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, TRACE));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            b.addCatch(b.getLabel("nestedStart"), b.getLabel("nestedEnd"), b.getLabel("outer"));
        }
        return Fixtures.method("flow", params("[B", "[B", "I"), "I", b.getMethodImplementation());
    }

    private Map<Integer, List<String>> agetCoverage(Method method) {
        var g = new CodeGraph(method.getImplementation());
        Map<Integer, List<String>> result = new TreeMap<>();
        for (int i = 0; i < g.size(); i++) {
            if (g.at(i).getOpcode() == Opcode.AGET_BYTE) {
                result.put(((TwoRegisterInstruction) g.at(i)).getRegisterB(),
                        g.protection(i).stream().map(CodeGraph.Handler::type).toList());
            }
        }
        return result;
    }

    // --- ExceptionFlow ---

    private static Method exceptionMethod(DexFile dex, String name) {
        return new DexContext(dex).methods().values().stream()
                .filter(m -> m.getDefiningClass().equals(ExceptionFixtures.OWNER) && m.getName().equals(name))
                .findFirst().orElseThrow();
    }

    private static long countOp(Method method, Opcode opcode) {
        long n = 0;
        for (Instruction i : method.getImplementation().getInstructions()) if (i.getOpcode() == opcode) n++;
        return n;
    }

    private static List<String> handlersOfCall(Method method, String invokedName) {
        CodeGraph graph = new CodeGraph(method.getImplementation());
        for (int i = 0; i < graph.size(); i++) {
            if (graph.at(i) instanceof ReferenceInstruction r
                    && r.getReference() instanceof MethodReference m && m.getName().equals(invokedName)) {
                return graph.protection(i).stream().map(CodeGraph.Handler::type).toList();
            }
        }
        throw new AssertionError("Missing invocation " + invokedName);
    }

    @Test
    public void exceptionFlowPreservesLivenessHandlersAndPrunesDeadTryAndReloadsIdempotently() throws Exception {
        Method wide = exceptionMethod(exceptionOutput, "wideOnThrow");
        Method destination = exceptionMethod(exceptionOutput, "destinationOnThrow");
        assertEquals(1, countOp(wide, Opcode.CONST_WIDE));
        assertEquals(1, countOp(wide, Opcode.DIV_INT));
        assertEquals(1, countOp(destination, Opcode.DIV_INT));
        boolean retained = false;
        for (Instruction i : destination.getImplementation().getInstructions()) {
            if (i instanceof NarrowLiteralInstruction n && n.getNarrowLiteral() == 42) retained = true;
        }
        assertTrue(retained);

        var expected = Arrays.asList("Ljava/lang/ArithmeticException;", "Ljava/lang/RuntimeException;", null);
        assertEquals(expected, handlersOfCall(exceptionMethod(exceptionInput, "orderedCatch"), "raise"));
        assertEquals(expected, handlersOfCall(exceptionMethod(exceptionOutput, "orderedCatch"), "raise"));
        assertEquals(3, countOp(exceptionMethod(exceptionOutput, "orderedCatch"), Opcode.MOVE_EXCEPTION));
        assertEquals(Arrays.asList("Ljava/lang/ArithmeticException;", null),
                handlersOfCall(exceptionMethod(exceptionOutput, "nestedFinally"), "raise"));
        assertEquals(1, countOp(exceptionMethod(exceptionOutput, "nestedFinally"), Opcode.THROW));
        assertEquals(2, countOp(exceptionMethod(exceptionOutput, "nestedFinally"), Opcode.MOVE_EXCEPTION));

        Method deadTry = exceptionMethod(exceptionOutput, "deadTry");
        assertTrue(deadTry.getImplementation().getTryBlocks().isEmpty());
        assertEquals(0, countOp(deadTry, Opcode.MOVE_EXCEPTION));
        assertEquals(0, countOp(deadTry, Opcode.INVOKE_STATIC));

        assertEquals(0, countOp(exceptionMethod(exceptionOutput, "sharedSame"), Opcode.SPARSE_SWITCH));
        assertEquals(1, countOp(exceptionMethod(exceptionOutput, "sharedCross"), Opcode.SPARSE_SWITCH));
        assertEquals(0, countOp(exceptionMethod(exceptionOutput, "sharedSame"), Opcode.INVOKE_STATIC));

        Method nullHash = exceptionMethod(exceptionOutput, "protectedNullHash");
        assertEquals(1, countOp(nullHash, Opcode.INVOKE_STATIC));
        assertEquals(1, countOp(nullHash, Opcode.MOVE_EXCEPTION));
        assertEquals("Ljava/lang/NullPointerException;",
                nullHash.getImplementation().getTryBlocks().get(0).getExceptionHandlers().get(0).getExceptionType());

        Path path = directory.getRoot().toPath().resolve("exceptions.dex");
        DexFiles.write(path, exceptionOutput);
        DexFile reread = DexFiles.read(path);
        var again = ExceptionFixtures.transform(reread);
        assertEquals(0, again.failedMethods());
        assertEquals(0, again.changedMethods());
        assertEquals(handlersOfCall(exceptionMethod(exceptionOutput, "orderedCatch"), "raise"),
                handlersOfCall(exceptionMethod(reread, "orderedCatch"), "raise"));
    }

    @Test
    public void cfgSimplifyFoldsArithmeticBranchesThreadsGotosAndPreservesDivByZero() {
        var b = new MethodImplementationBuilder(4);
        Fixtures.go(b, "bounce");
        b.addLabel("start");
        Fixtures.integer(b, 0, 6);
        Fixtures.integer(b, 1, 16);
        b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 0, 0, 1));
        b.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 0, 0, 1));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_GTZ, 0, b.getLabel("real")));
        Fixtures.go(b, "dead");
        b.addLabel("real");
        Fixtures.integer(b, 2, 1);
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, b.getLabel("dead")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 3));
        b.addLabel("dead");
        Fixtures.integer(b, 3, -999);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 3));
        b.addLabel("bounce");
        Fixtures.go(b, "start");
        Method arith = Fixtures.method("arithBranch", List.of(new ImmutableMethodParameter("I", null, null)), "I", b.getMethodImplementation());

        // Counterexample: div/rem by zero or unknown divisor must stay even when result is dead
        var z = new MethodImplementationBuilder(3);
        Fixtures.integer(z, 0, 10);
        Fixtures.integer(z, 1, 0);
        z.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 0, 0, 1));
        z.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 1, 0, 2));
        z.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 2));
        Method keepThrowing = Fixtures.method("keepThrowing", List.of(new ImmutableMethodParameter("I", null, null)), "I", z.getMethodImplementation());

        DexFile input = Fixtures.dex(arith, keepThrowing);
        var specs = List.of(new TransformerSpec("dex.cfg-simplify"));
        var result = new Deobfuscator(TransformerRegistry.discover()).transform(input, specs, 10);
        assertEquals(0, result.failedMethods());
        Method outArith = new DexContext(result.dex()).findMethod(Signatures.of(arith)).orElseThrow();
        List<Opcode> opcodes = new ArrayList<>();
        outArith.getImplementation().getInstructions().forEach(i -> opcodes.add(i.getOpcode()));
        assertEquals(List.of(Opcode.RETURN), opcodes);
        Method outKeep = new DexContext(result.dex()).findMethod(Signatures.of(keepThrowing)).orElseThrow();
        assertEquals(1, countOp(outKeep, Opcode.REM_INT));
        assertEquals(1, countOp(outKeep, Opcode.DIV_INT));
        var second = new Deobfuscator(TransformerRegistry.discover()).transform(result.dex(), specs, 10);
        assertEquals(0, second.changedMethods());
    }

    @Test
    public void npCleanupPreservesSharedReturnsWhenMethodHasNoNpControlFlowObfuscation() {
        // Method only reads an NP guard field for numeric constant folding (no NP hash/guard/dispatcher):
        // NpCleanup must NOT duplicate shared return-void targets across ordinary switch/branch exits.
        var b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, NpSynthetic.GUARD_FIELD));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 2, b.getLabel("ret")));
        Fixtures.integer(b, 1, 1);
        Fixtures.go(b, "ret");
        b.addLabel("ret");
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method method = Fixtures.method("plainNumeric", List.of(new ImmutableMethodParameter("I", null, null)),
                "V", b.getMethodImplementation());
        DexFile input = Fixtures.npDex(method);
        var res = new Deobfuscator(TransformerRegistry.discover()).transform(input,
                List.of(new TransformerSpec("np.numbers")), 10);
        assertEquals(0, res.failedMethods());
        Method out = new DexContext(res.dex()).findMethod(Signatures.of(method)).orElseThrow();
        assertEquals("Shared return-void must not be duplicated without NP control-flow evidence",
                1, countOp(out, Opcode.RETURN_VOID));

        // BranchThreading.threadJumps must preserve goto edges into a switch's fallthrough default goto
        var sb = new MethodImplementationBuilder(2);
        sb.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 1, sb.getLabel("spay")));
        sb.addLabel("def");
        Fixtures.go(sb, "exit");
        sb.addLabel("case0");
        Fixtures.integer(sb, 0, 1);
        Fixtures.go(sb, "def");
        sb.addLabel("exit");
        sb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        sb.addLabel("spay");
        sb.addInstruction(new BuilderSparseSwitchPayload(List.of(new SwitchLabelElement(0, sb.getLabel("case0")))));
        var sctx = new MethodContext(Fixtures.method("switchDef",
                List.of(new ImmutableMethodParameter("I", null, null)), "V", sb.getMethodImplementation()));
        assertEquals(0, BranchThreading.threadJumps(sctx));
    }

    @Test
    public void flowerRecognizesHighRegisterCopiedSwitchSelector() {
        var b = new MethodImplementationBuilder(24);
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 1, new ImmutableStringReference("A")));
        b.addLabel("loop");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 1, 0, 0, 0, 0, Fixtures.NP_HASH));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 2));
        b.addInstruction(new BuilderInstruction22x(Opcode.MOVE_FROM16, 20, 2));
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 20, b.getLabel("pay")));
        // Real case placed directly at the sparse-switch fallthrough default (not a looping default).
        Fixtures.integer(b, 0, 7);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addLabel("caseA");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 1, new ImmutableStringReference("B")));
        Fixtures.go(b, "loop");
        b.addLabel("caseB");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 1, new ImmutableStringReference("C")));
        Fixtures.go(b, "loop");
        b.addLabel("pay");
        int hA = "A".hashCode();
        int hB = "B".hashCode();
        List<SwitchLabelElement> entries = hA < hB
                ? List.of(new SwitchLabelElement(hA, b.getLabel("caseA")), new SwitchLabelElement(hB, b.getLabel("caseB")))
                : List.of(new SwitchLabelElement(hB, b.getLabel("caseB")), new SwitchLabelElement(hA, b.getLabel("caseA")));
        b.addInstruction(new BuilderSparseSwitchPayload(entries));

        Method method = Fixtures.method("highRegFlower", List.of(), "I", b.getMethodImplementation());
        DexFile input = Fixtures.npDex(method);
        var res = new Deobfuscator(TransformerRegistry.discover()).transform(input,
                List.of(new TransformerSpec("np.flower")), 10);
        assertEquals(0, res.failedMethods());
        Method out = new DexContext(res.dex()).findMethod(Signatures.of(method)).orElseThrow();
        assertEquals("High-register hash switch must be fully unflattened", 0, countOp(out, Opcode.SPARSE_SWITCH));
        assertEquals("Hash calls must be eliminated", 0, countOp(out, Opcode.INVOKE_STATIC));
        assertEquals(7, new NpNumericInterpreter(res.dex()).run(Signatures.of(method)));
    }
}
