package me.naptila.deobfuscator;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.Random;
import java.util.Set;
import java.util.jar.JarEntry;
import java.util.jar.JarOutputStream;
import javax.tools.ToolProvider;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.ConstantAnalysis;
import me.naptila.deobfuscator.dex.ConstantEvaluator;
import me.naptila.deobfuscator.dex.Constants;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.HandlerValueRegisters;
import me.naptila.deobfuscator.dex.LibraryTypes;
import me.naptila.deobfuscator.dex.MemberResolver;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.WideConstantAnalysis;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction51l;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.FiveRegisterInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.TwoRegisterInstruction;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

import static org.junit.Assert.*;

/** Unit tests for core DEX analysis primitives: ConstantAnalysis, WideConstantAnalysis, LibraryTypes, and HandlerValueRegisters. */
public class DexAnalysisTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();

    // --- ConstantAnalysis & ConstantEvaluator ---

    @Test
    public void unknownInvokeInvalidatesPendingResultAndWideWriteKillsBothRegisters() {
        Constants state = new Constants();
        state.put(0, "abc");
        ConstantEvaluator.step(
                new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, Fixtures.HASH), state);
        ConstantEvaluator.step(
                new BuilderInstruction35c(
                        Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                        new ImmutableMethodReference("Lsample/X;", "unknown", List.of(), "I")),
                state);
        ConstantEvaluator.step(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1), state);
        assertNull(state.get(1));
        state.put(1, 123);
        state.put(2, 456);
        ConstantEvaluator.step(new BuilderInstruction21s(Opcode.CONST_WIDE_16, 1, 100), state);
        assertEquals(Long.valueOf(100L), state.get(1));
        assertNull(state.get(2));
        state.put(2, 789);
        ConstantEvaluator.step(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 1), state);
        assertNull(state.get(1));
        assertNull(state.get(2));
    }

    @Test
    public void constantAnalysisDoesNotMergeDifferentBranchValuesAsOneConstant() {
        Method method = Fixtures.flattened(false, false, false);
        CodeGraph graph = new CodeGraph(method.getImplementation());
        ConstantAnalysis analysis = new ConstantAnalysis(graph);
        boolean found = false;
        for (int i = 0; i < graph.size(); i++) {
            if (CodeGraph.isSwitch(graph.at(i).getOpcode())) {
                found = true;
                assertNull(analysis.before(i).get(0));
                assertEquals(-123456789, analysis.before(i).get(1));
            }
        }
        assertTrue(found);
    }

    // --- WideConstantAnalysis ---

    private WideConstantAnalysis analyzeWide(MethodImplementationBuilder b) {
        CodeGraph graph = new CodeGraph(b.getMethodImplementation());
        return new WideConstantAnalysis(graph, new ConstantAnalysis(graph));
    }

    @Test
    public void wideSignExtensionAndXorMatchJavaForBoundaryAndRandomBits() {
        Random random = new Random(0x4e503830L);
        int[] edges = {Integer.MIN_VALUE, Integer.MAX_VALUE, -1, 0, 1};
        for (int n = 0; n < 128; n++) {
            int key = n < edges.length ? edges[n] : random.nextInt();
            long encoded = random.nextLong();
            var b = new MethodImplementationBuilder(7);
            Fixtures.integer(b, 0, key);
            b.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_LONG, 1, 0));
            b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 3, encoded));
            b.addInstruction(new BuilderInstruction32x(Opcode.MOVE_WIDE_16, 5, 3));
            b.addInstruction(new BuilderInstruction12x(Opcode.XOR_LONG_2ADDR, 1, 5));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 1));
            var facts = analyzeWide(b);
            assertEquals(Long.valueOf(key), facts.valueAt(1));
            assertEquals(Long.valueOf(encoded ^ (long) key), facts.valueAt(4));
        }
    }

    @Test
    public void wideClobberingEitherHalfInvalidatesWholeValue() {
        for (int word : new int[] {0, 1}) {
            var b = new MethodImplementationBuilder(4);
            b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 123));
            Fixtures.integer(b, word, 7);
            b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 2, 456));
            b.addInstruction(new BuilderInstruction12x(Opcode.XOR_LONG_2ADDR, 0, 2));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            assertNull(analyzeWide(b).valueAt(3));
        }
    }

    @Test
    public void wideDisagreeingPathsDoNotInventConstants() {
        var b = new MethodImplementationBuilder(5);
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 4, b.getLabel("other")));
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 7));
        Fixtures.go(b, "join");
        b.addLabel("other");
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 8));
        b.addLabel("join");
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 2, 9));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_LONG_2ADDR, 0, 2));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        assertNull(analyzeWide(b).valueAt(5));
    }

    @Test
    public void wideHandlerFactsUsePreThrowValuesAndInvalidateThrowingDestinations() {
        var b = new MethodImplementationBuilder(6);
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 7));
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 2, 9));
        Fixtures.integer(b, 5, 0);
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 1, 5, 5));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        b.addLabel("handler");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 4));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_LONG_2ADDR, 0, 2));
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_WIDE, 0, 2));
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        b.addCatch(b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        var facts = analyzeWide(b);
        assertNull(facts.valueAt(6));
        assertEquals(Long.valueOf(9), facts.valueAt(7));
    }

    @Test
    public void constantAnalysisTracksLongConstantsShiftsAndHalfClobber() {
        var b = new MethodImplementationBuilder(6);
        b.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, 0x123456789abcdef0L));
        Fixtures.integer(b, 2, 16);
        b.addInstruction(new BuilderInstruction23x(Opcode.USHR_LONG, 3, 0, 2));
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_WIDE, 0, 3));
        // Overwriting high half v1 must invalidate Long in (v0, v1)
        Fixtures.integer(b, 1, 99);
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));

        CodeGraph graph = new CodeGraph(b.getMethodImplementation());
        ConstantAnalysis facts = new ConstantAnalysis(graph);
        assertEquals(Long.valueOf(0x123456789abcdef0L >>> 16), facts.before(3).get(3));
        assertEquals(Long.valueOf(0x123456789abcdef0L >>> 16), facts.before(4).get(0));
        assertNull("Writing v1 must invalidate wide constant in (v0, v1)", facts.before(5).get(0));
    }

    // --- LibraryTypes & MemberResolver ---

    @Test
    public void libraryTypesReadsMetadataWithoutInitializingClassesAndResolvesInheritance() throws Exception {
        Path root = folder.getRoot().toPath();
        Path source = root.resolve("Library.java");
        Files.writeString(
                source,
                "package probe; "
                        + "public class Library { "
                        + "  static { if (true) throw new Error(\"must not run\"); } "
                        + "  public static final long value=4; "
                        + "  private int secret; "
                        + "  public long twice(long x){return 2*x;} "
                        + "} "
                        + "class Child extends Library {} "
                        + "interface Calls { int run(); } "
                        + "class ViaInterface implements Calls { public int run(){return 1;} }");
        assertEquals(0, ToolProvider.getSystemJavaCompiler().run(null, null, null, "-d", root.toString(), source.toString()));
        Path jar = root.resolve("library.jar");
        try (var out = new JarOutputStream(Files.newOutputStream(jar));
             var files = Files.walk(root)) {
            for (Path file : files.filter(p -> p.toString().endsWith(".class")).toList()) {
                out.putNextEntry(new JarEntry(root.relativize(file).toString()));
                out.write(Files.readAllBytes(file));
                out.closeEntry();
            }
        }
        LibraryTypes library = new LibraryTypes(List.of(jar.toString()));
        var dex = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of()));
        var resolver = new MemberResolver(dex, library);
        var resolved = resolver.resolve(new ImmutableMethodReference("Lprobe/Child;", "twice", List.of("J"), "J"));
        assertEquals("Lprobe/Library;", resolved.owner());
        assertTrue(AccessFlags.PUBLIC.isSet(resolved.flags()));
        assertNull(resolver.resolve(new ImmutableMethodReference("Lprobe/Child;", "twice", List.of("I"), "J")));
        var field = resolver.resolve(new ImmutableFieldReference("Lprobe/Child;", "value", "J"));
        assertTrue(AccessFlags.FINAL.isSet(field.flags()));
        assertTrue(AccessFlags.STATIC.isSet(field.flags()));
        assertTrue(AccessFlags.PRIVATE.isSet(
                resolver.resolve(new ImmutableFieldReference("Lprobe/Library;", "secret", "I")).flags()));
        assertEquals("Ljava/lang/Object;", library.get("Lprobe/Library;").parent());
    }

    // --- HandlerValueRegisters ---

    private MethodContext handlerValueCode(boolean protectDefinition, boolean laterUse) {
        var b = new MethodImplementationBuilder(5);
        b.addInstruction(new BuilderInstruction21c(
                Opcode.NEW_INSTANCE, 2, new ImmutableTypeReference("Ljava/lang/Object;")));
        b.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_DIRECT, 1, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
        b.addLabel("try");
        b.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("LCalls;", "mightThrow", List.of(), "V")));
        if (!protectDefinition) {
            b.addLabel("end");
        }
        b.addInstruction(Edits.constant(2, 7));
        b.addInstruction(new BuilderInstruction32x(Opcode.MOVE_16, 3, 2));
        if (protectDefinition) {
            b.addLabel("end");
        }
        if (laterUse) {
            b.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 3, 3, 2));
        }
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 3));
        b.addLabel("handler");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
        b.addInstruction(new BuilderInstruction35c(
                Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "hashCode", List.of(), "I")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        b.addCatch("Ljava/lang/Exception;", b.getLabel("try"), b.getLabel("end"), b.getLabel("handler"));
        return new MethodContext(new ImmutableMethod(
                "LCalls;", "test", List.of(), "I", 9, Set.of(), Set.of(), b.getMethodImplementation()));
    }

    @Test
    public void handlerValueRegistersSeparatesScalarTemporaryAndUnprotectedReadsSafely() {
        var context = handlerValueCode(false, false);
        assertEquals(1, HandlerValueRegisters.run(context));
        var g = context.graph();
        int fresh = ((OneRegisterInstruction) g.at(3)).getRegisterA();
        assertNotEquals(2, fresh);
        assertEquals(fresh, ((TwoRegisterInstruction) g.at(4)).getRegisterB());
        assertEquals(2, ((FiveRegisterInstruction) g.at(7)).getRegisterC());
        assertEquals(0, HandlerValueRegisters.run(context));

        var fieldContext = handlerValueCode(false, false);
        fieldContext.code().replaceInstruction(
                3, new BuilderInstruction21c(Opcode.SGET, 2, new ImmutableFieldReference("LCalls;", "value", "I")));
        assertEquals(1, HandlerValueRegisters.run(fieldContext));
        assertEquals(Opcode.SGET, fieldContext.graph().at(3).getOpcode());
        assertNotEquals(2, ((OneRegisterInstruction) fieldContext.graph().at(3)).getRegisterA());

        assertEquals(0, HandlerValueRegisters.run(handlerValueCode(true, false)));
        assertEquals(0, HandlerValueRegisters.run(handlerValueCode(false, true)));
    }
}
