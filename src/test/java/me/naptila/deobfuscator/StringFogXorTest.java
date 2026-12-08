package me.naptila.deobfuscator;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.*;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import me.naptila.deobfuscator.app.DeobfuscationRunner;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.config.RunConfiguration;
import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.*;
import me.naptila.deobfuscator.io.ApkArchive;
import me.naptila.deobfuscator.io.DexFiles;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import me.naptila.deobfuscator.strings.StringFogXorDecoder;
import me.naptila.deobfuscator.strings.StringDecoder;
import me.naptila.deobfuscator.transformers.strings.PureStringDecryptTransformer;
import me.naptila.deobfuscator.transformers.strings.StringDecryptTransformer;
import org.jf.dexlib2.*;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.instruction.*;
import org.jf.dexlib2.iface.*;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.immutable.*;
import org.jf.dexlib2.immutable.reference.*;
import org.jf.dexlib2.immutable.value.ImmutableIntEncodedValue;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;
import static org.junit.Assert.*;

public class StringFogXorTest {
    @Rule public TemporaryFolder directory = new TemporaryFolder();
    static final String SIGNATURE = "Lsample/Fog;->decrypt(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    @Test public void decodesBytesAndUtf8WithCyclicKey() {
        var decoder = new StringFogXorDecoder(SIGNATURE);
        for (String plain : List.of("", "ASCII", "中文\u0000😀")) {
            byte[] bytes = plain.getBytes(StandardCharsets.UTF_8), key = {(byte)0x81, 7, (byte)0xff};
            for (int i = 0; i < bytes.length; i++) bytes[i] ^= key[i % key.length];
            String text = Base64.getEncoder().withoutPadding().encodeToString(bytes);
            assertEquals(Optional.of(plain), decoder.decode(SIGNATURE, List.of("\n" + text + "\r\n", Base64.getEncoder().encodeToString(key))));
        }
    }
    @Test public void rejectsUnknownArgumentsInvalidBase64AndEmptyKeyForNonemptyText() {
        var decoder = new StringFogXorDecoder(SIGNATURE);
        for (List<Object> args : List.of(Arrays.<Object>asList(null, "QQ=="), List.<Object>of("!", "QQ=="), List.<Object>of("QQ==", "")))
            assertTrue(decoder.decode(SIGNATURE, args).isEmpty());
        assertTrue(decoder.decode(SIGNATURE + "wrong", List.of("", "")).isEmpty());
        assertEquals(Optional.of(""), decoder.decode(SIGNATURE, List.of("", "")));
    }
    @Test public void decryptsThroughStringCastsAndRetainsCallsAndHandlers() {
        var input = castFixture("Ljava/lang/String;", false);
        var pass = new StringDecryptTransformer(List.of(new StringFogXorDecoder(SIGNATURE)));
        var result = new DexEngine(List.of(pass), 5).transform(Fixtures.dex(input));
        assertEquals(0, result.failedMethods());
        assertEquals(1, result.changedMethods());
        var output = Fixtures.first(result.dex());
        var graph = new CodeGraph(output.getImplementation());
        assertEquals(input.getImplementation().getTryBlocks().size(), output.getImplementation().getTryBlocks().size());
        int casts = 0, calls = 0; boolean plaintext = false;
        for (int i = 0; i < graph.size(); i++) {
            if (graph.at(i).getOpcode() == Opcode.CHECK_CAST) {
                casts++; assertFalse(graph.protection(i).isEmpty());
            }
            if (graph.at(i).getOpcode() == Opcode.INVOKE_STATIC) calls++;
            if (graph.at(i) instanceof ReferenceInstruction r && r.getReference() instanceof StringReference s)
                plaintext |= s.getString().equals("hello");
        }
        assertEquals(1, casts); assertEquals(1, calls); assertTrue(plaintext);
        assertEquals(0, new DexEngine(List.of(pass), 5).transform(result.dex()).changedMethods());
    }
    @Test public void unknownOrIncompatibleCastsKeepEncryptedResults() {
        for (Method input : List.of(castFixture("Ljava/lang/String;", true), castFixture("Ljava/lang/StringBuilder;", false))) {
            var result = new DexEngine(List.of(new StringDecryptTransformer(List.of(new StringFogXorDecoder(SIGNATURE)))), 5)
                    .transform(Fixtures.dex(input));
            assertEquals(0, result.failedMethods());
            assertEquals(0, result.changedMethods());
        }
    }
    @Test public void catchPathsPreserveUnaffectedArgumentsAndSelectReassignedKeys() {
        for (boolean overwriteKey : new boolean[]{false, true}) {
            var pass = new StringDecryptTransformer(List.of(new StringFogXorDecoder(SIGNATURE)));
            var result = new DexEngine(List.of(pass), 5).transform(Fixtures.dex(handlerFixture(overwriteKey)));
            assertEquals(0, result.failedMethods());
            assertEquals(1, result.changedMethods());
            int calls = 0;
            for (var i : Fixtures.first(result.dex()).getImplementation().getInstructions())
                if (i.getOpcode() == Opcode.INVOKE_STATIC) calls++;
            assertEquals(2, calls);
            if (overwriteKey) {
                Set<String> strings = new HashSet<>();
                for (var i : Fixtures.first(result.dex()).getImplementation().getInstructions())
                    if (i instanceof ReferenceInstruction r && r.getReference() instanceof StringReference s) strings.add(s.getString());
                assertTrue(strings.containsAll(List.of("hello", "idmmn")));
            }
        }
    }
    @Test public void decryptsThroughGuardedObjectProxiesAndPreservesCalls() throws Exception {
        for (String mode : List.of("known", "alias", "range", "protected", "chain")) {
            var result = decryptProxies(proxyFixture(mode));
            assertEquals(mode, 0, result.failedMethods());
            Method caller = new DexContext(result.dex()).methods().get("Lsample/Test;->proxyCall()Ljava/lang/String;");
            CodeGraph graph = new CodeGraph(caller.getImplementation());
            int calls = 0; boolean plain = false;
            for (int i = 0; i < graph.size(); i++) {
                var insn = graph.at(i);
                if (insn instanceof ReferenceInstruction r && r.getReference() instanceof StringReference s
                        && s.getString().equals("hello")) plain = true;
                if (insn.getOpcode() == Opcode.INVOKE_STATIC || insn.getOpcode() == Opcode.INVOKE_STATIC_RANGE) calls++;
            }
            assertTrue(mode, plain);
            assertEquals(mode, mode.equals("chain") ? 2 : 1, calls);
            assertEquals(mode, 0, decryptProxies(result.dex()).changedMethods());
        }
    }
    @Test public void unprovenGuardsArgumentsCastsAndCyclesKeepProxyResults() throws Exception {
        for (String mode : List.of("unknown", "mutated", "cycle", "wrong-cast", "unknown-arg", "guard-cycle")) {
            var result = decryptProxies(proxyFixture(mode));
            assertEquals(mode, 0, result.failedMethods());
            assertEquals(mode, 0, result.changedMethods());
        }
    }
    @Test public void configuredDecodersStillAllowArgumentSpecificFallbacks() {
        StringDecoder unavailable = new StringDecoder() {
            public String id() { return "test.unavailable"; }
            public boolean supports(String signature) { return SIGNATURE.equals(signature); }
            public Optional<String> decode(String signature, List<Object> arguments) { return Optional.empty(); }
        };
        var pass = new StringDecryptTransformer(List.of(unavailable, new StringFogXorDecoder(SIGNATURE)));
        var result = new DexEngine(List.of(pass), 5).transform(Fixtures.dex(castFixture("Ljava/lang/String;", false)));
        assertEquals(0, result.failedMethods()); assertEquals(1, result.changedMethods());
    }
    private static final ImmutableMethodReference FOG = new ImmutableMethodReference("Lsample/Fog;", "decrypt",
            List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;");
    private static final String CLEANUP_PROBE = "LStringFogCleanupProbe;";
    private static void cleanupCall(MethodImplementationBuilder b, int first, String cipher, boolean result) {
        Fixtures.string(b, first, cipher); Fixtures.string(b, first + 1, "AA==");
        b.addInstruction(first > 15 ? new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, first, 2, FOG)
                : new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, first, first + 1, 0, 0, 0, FOG));
        if (result) b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
    }
    private static void cleanupEffect(MethodImplementationBuilder b, String name) {
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference(CLEANUP_PROBE, name, List.of(), "V")));
    }
    private static DexFile cleanupFixture(String mode) {
        // Actual Base64 / cyclic byte XOR / UTF-8 implementation for ART checks.
        var b = new MethodImplementationBuilder(8);
        if (mode.equals("unknown-first")) b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 6, b.getLabel("null")));
        b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, new ImmutableFieldReference("Lsample/FogDependency;", "loaded", "I")));
        Fixtures.integer(b, 0, 0);
        var base64 = new ImmutableMethodReference("Landroid/util/Base64;", "decode", List.of("Ljava/lang/String;", "I"), "[B");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 6, 0, 0, 0, 0, base64));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 7, 0, 0, 0, 0, base64));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 3, 1));
        b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 4, 2));
        b.addLabel("loop"); b.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 0, 3, b.getLabel("done")));
        b.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 5, 0, 4));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 5, 2, 5));
        b.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 6, 1, 0));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 5, 6));
        b.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_BYTE, 5, 5));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 5, 1, 0));
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 1)); Fixtures.go(b, "loop");
        b.addLabel("done"); b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/lang/String;")));
        Fixtures.string(b, 2, "UTF-8");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 1, 2, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[B", "Ljava/lang/String;"), "V")));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        if (mode.equals("unknown-first")) {
            b.addLabel("null"); Fixtures.integer(b, 0, 0); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        }
        Method decrypt = proxyMethod("Lsample/Fog;", "decrypt", List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;", b.getMethodImplementation());
        if (mode.equals("synchronized")) decrypt = new ImmutableMethod(decrypt.getDefiningClass(), decrypt.getName(), decrypt.getParameters(),
                decrypt.getReturnType(), decrypt.getAccessFlags() | AccessFlags.DECLARED_SYNCHRONIZED.getValue(), Set.of(), Set.of(), decrypt.getImplementation());
        var fogLoaded = new ImmutableField("Lsample/Fog;", "loaded", "I", AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), new ImmutableIntEncodedValue(1), Set.of(), Set.of());
        b = new MethodImplementationBuilder(0); cleanupEffect(b, "initialize"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        var classes = new ArrayList<ClassDef>();
        if (!mode.equals("unresolved")) classes.add(new ImmutableClassDef("Lsample/Fog;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(fogLoaded),
                List.of(decrypt, proxyMethod("Lsample/Fog;", "<clinit>", List.of(), "V", b.getMethodImplementation()))));
        b = new MethodImplementationBuilder(0); cleanupEffect(b, "initializeDependency"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        var dependencyField = new ImmutableField("Lsample/FogDependency;", "loaded", "I", AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), new ImmutableIntEncodedValue(1), Set.of(), Set.of());
        classes.add(new ImmutableClassDef("Lsample/FogDependency;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(dependencyField),
                List.of(proxyMethod("Lsample/FogDependency;", "<clinit>", List.of(), "V", b.getMethodImplementation()))));
        int first = mode.equals("range") ? 16 : 0;
        b = new MethodImplementationBuilder(first == 16 ? 20 : 4);
        if (mode.equals("field-initialized")) b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 2, fogLoaded));
        if (mode.startsWith("branch")) b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 3, b.getLabel("other")));
        b.addLabel("start");
        if (mode.equals("unknown-first")) {
            Fixtures.string(b, 1, "AA==");
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                    new ImmutableMethodReference(CLEANUP_PROBE, "unknownCipher", List.of(), "Ljava/lang/String;")));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, FOG));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        } else cleanupCall(b, first, "aGVsbG8=", true);
        b.addLabel("end");
        if (mode.startsWith("branch") || mode.equals("exception")) {
            Fixtures.go(b, "join"); b.addLabel("other");
            if (mode.equals("exception")) b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
            if (!mode.equals("branch-missing")) cleanupCall(b, first, "Ynll", true);
            b.addLabel("join");
        }
        cleanupEffect(b, "touch");
        if (mode.equals("unknown")) {
            Fixtures.string(b, first, "YXJtNjQ=");
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                    new ImmutableMethodReference(CLEANUP_PROBE, "unknownKey", List.of(), "Ljava/lang/String;")));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, first + 1));
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, first, first + 1, 0, 0, 0, FOG));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        } else cleanupCall(b, first, mode.equals("invalid") ? "A" : "YXJtNjQ=", !mode.equals("dead"));
        if (mode.equals("dead")) Fixtures.string(b, 0, "arm64");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        if (mode.equals("protected")) {
            b.addLabel("handler"); b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.string(b, 0, "caught"); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            b.addCatch("Ljava/lang/Throwable;", b.getLabel("start"), b.getLabel("handler"), b.getLabel("handler"));
        } else if (mode.equals("exception")) b.addCatch("Ljava/lang/Throwable;", b.getLabel("start"), b.getLabel("end"), b.getLabel("other"));
        classes.add(proxyClass("Lsample/Test;", List.of(proxyMethod("Lsample/Test;", "cleanup", List.of("I"), "Ljava/lang/String;", b.getMethodImplementation()))));
        return new ImmutableDexFile(Opcodes.forApi(28), classes);
    }
    private static DexEngine.Result cleanupStrings(DexFile input, boolean remove) {
        return new DexEngine(List.of(new StringDecryptTransformer(List.of(new StringFogXorDecoder(SIGNATURE)), remove ? Set.of(SIGNATURE) : Set.of())), 10).transform(input);
    }
    private static long cleanupCalls(DexFile dex) {
        Method caller = new DexContext(dex).methods().get("Lsample/Test;->cleanup(I)Ljava/lang/String;");
        long calls = 0;
        for (var i : caller.getImplementation().getInstructions()) if (i instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m && Signatures.of(m).equals(SIGNATURE)) calls++;
        return calls;
    }
    private static DexFile cleanupProxyFixture(String mode) {
        DexFile input = cleanupFixture(mode.equals("unknown-first") ? "unknown-first" : "straight");
        var proxy = new ImmutableMethodReference("Lsample/Forwarder;", "decode", List.of("Ljava/lang/Object;", "Ljava/lang/Object;"), "Ljava/lang/String;");
        var inner = new ImmutableMethodReference("Lsample/Nested;", "decode", proxy.getParameterTypes(), proxy.getReturnType());
        var b = new MethodImplementationBuilder(3);
        if (mode.equals("effects")) cleanupEffect(b, "touch");
        if (mode.equals("throws")) {
            Fixtures.integer(b, 0, 0); b.addInstruction(new BuilderInstruction23x(Opcode.DIV_INT, 0, 0, 0));
        }
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, mode.equals("nested") ? inner : FOG));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        var methods = new ArrayList<Method>();
        methods.add(proxyMethod(proxy.getDefiningClass(), proxy.getName(), proxy.getParameterTypes(), proxy.getReturnType(), b.getMethodImplementation()));
        if (mode.equals("initializer")) {
            b = new MethodImplementationBuilder(0); cleanupEffect(b, "initialize"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            methods.add(proxyMethod(proxy.getDefiningClass(), "<clinit>", List.of(), "V", b.getMethodImplementation()));
        }
        var classes = new ArrayList<ClassDef>();
        for (ClassDef cls : input.getClasses()) {
            var rewritten = new ArrayList<Method>();
            for (Method method : cls.getMethods()) {
                if (method.getName().equals("cleanup")) {
                    var context = new MethodContext(method); int ordinal = 0;
                    for (int i = 0; i < context.code().getInstructions().size(); i++) {
                        var insn = context.code().getInstructions().get(i);
                        if (!(insn instanceof ReferenceInstruction ref) || !(ref.getReference() instanceof MethodReference target)
                                || !Signatures.of(target).equals(SIGNATURE)) continue;
                        ordinal++;
                        if (!mode.equals("first") && !mode.equals("unknown-first") && ordinal == 1 || mode.equals("first") && ordinal == 2) continue;
                        int[] args = ConstantEvaluator.arguments(insn);
                        context.code().replaceInstruction(i, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, args[0], args[1], 0, 0, 0, proxy));
                    }
                    method = context.finish();
                }
                rewritten.add(method);
            }
            classes.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(), cls.getSourceFile(),
                    cls.getAnnotations(), cls.getFields(), rewritten));
        }
        classes.add(proxyClass(proxy.getDefiningClass(), methods));
        if (mode.equals("nested")) {
            b = new MethodImplementationBuilder(3);
            b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/String;")));
            b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference("Ljava/lang/String;")));
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, FOG));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            classes.add(proxyClass(inner.getDefiningClass(), List.of(proxyMethod(inner.getDefiningClass(), inner.getName(), inner.getParameterTypes(), inner.getReturnType(), b.getMethodImplementation()))));
        }
        return new ImmutableDexFile(input.getOpcodes(), classes);
    }
    @Test public void recordedProxyPathsShareLeafCompletionAndKeepUnknownEffectsAndInitialization() throws Exception {
        for (String mode : List.of("plain", "first", "nested", "effects", "initializer", "throws", "unknown-first")) {
            var result = cleanupStrings(cleanupProxyFixture(mode), true);
            assertEquals(mode, 0, result.failedMethods());
            assertTrue(mode, result.methods().stream().allMatch(DexEngine.MethodReport::converged));
            Method caller = new DexContext(result.dex()).methods().get("Lsample/Test;->cleanup(I)Ljava/lang/String;");
            long calls = 0, proxies = 0;
            for (var i : caller.getImplementation().getInstructions())
                if (i instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m
                        && (Signatures.of(m).equals(SIGNATURE) || m.getDefiningClass().equals("Lsample/Forwarder;"))) {
                    calls++; if (m.getDefiningClass().equals("Lsample/Forwarder;")) proxies++;
                }
            assertEquals(mode, List.of("plain", "first", "nested").contains(mode) ? 1 : 2, calls);
            assertEquals(mode, mode.equals("plain") || mode.equals("nested") ? 0 : mode.equals("unknown-first") ? 2 : 1, proxies);
            Path file = directory.newFolder().toPath().resolve("proxy-cleanup.dex");
            DexFiles.write(file, result.dex());
            assertEquals(mode, 0, cleanupStrings(DexFiles.read(file), true).changedMethods());
        }
    }
    @Test public void explicitCleanupRemovesDecodedCallsAndKeepsFirstSuccessAndBusinessEffects() throws Exception {
        for (String mode : List.of("straight", "dead", "range", "field-initialized", "protected", "branch-both", "exception")) {
            DexFile input = cleanupFixture(mode); var result = cleanupStrings(input, true);
            assertEquals(mode, 0, result.failedMethods()); assertTrue(mode, result.methods().stream().allMatch(DexEngine.MethodReport::converged));
            assertEquals(mode, mode.equals("branch-both") || mode.equals("exception") ? 2 : 1, cleanupCalls(result.dex()));
            Method caller = new DexContext(result.dex()).methods().get("Lsample/Test;->cleanup(I)Ljava/lang/String;");
            assertTrue(mode, java.util.stream.StreamSupport.stream(caller.getImplementation().getInstructions().spliterator(), false)
                    .anyMatch(i -> i instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m && m.getName().equals("touch")));
            Path file = directory.newFolder().toPath().resolve("fog-cleanup.dex");
            DexFiles.write(file, result.dex());
            assertEquals(mode, 0, cleanupStrings(DexFiles.read(file), true).changedMethods());
        }
    }
    @Test public void unknownInputsUnresolvedMembersAndSynchronizationBlockCleanup() {
        for (String mode : List.of("invalid", "unknown", "unknown-first", "unresolved", "synchronized", "branch-missing")) {
            var result = cleanupStrings(cleanupFixture(mode), true);
            assertEquals(mode, 0, result.failedMethods()); assertEquals(mode, 2, cleanupCalls(result.dex()));
        }
    }
    @Test public void cleanupIsOptInAndDoesNotRemoveGuardedBusinessProxies() throws Exception {
        assertEquals(2, cleanupCalls(cleanupStrings(cleanupFixture("straight"), false).dex()));
        var result = cleanupStrings(proxyFixture("known"), true);
        Method caller = new DexContext(result.dex()).methods().get("Lsample/Test;->proxyCall()Ljava/lang/String;");
        assertTrue(java.util.stream.StreamSupport.stream(caller.getImplementation().getInstructions().spliterator(), false)
                .anyMatch(i -> i instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m && m.getDefiningClass().equals("Lsample/Outer;")));
    }
    @Test public void providerValidatesAndAppliesRemovalOption() {
        var provider = new StringDecryptTransformer.Provider();
        var pass = provider.create(new TransformerOptions(Map.of("stringFogXorMethods", List.of(SIGNATURE), "removeDecryptedCalls", true)));
        assertEquals(1, cleanupCalls(new DexEngine(List.of(pass), 10).transform(cleanupFixture("straight")).dex()));
        assertThrows(IllegalArgumentException.class, () -> provider.create(new TransformerOptions(Map.of("removeDecryptedCalls", "true"))));
    }
    private static DexFile harmlessFixture(String mode) {
        DexFile input = mode.equals("proxy") ? cleanupProxyFixture("nested")
                : cleanupFixture(mode.equals("protected") || mode.equals("unknown-first") ? mode : "straight");
        String cell = "Lsample/FogCell;", iface = "Lsample/FogInterface;", bridge = "Lsample/FogBridge;";
        var b = new MethodImplementationBuilder(1);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
        if (mode.equals("constructor-effect")) cleanupEffect(b, "initialize");
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method constructor = new ImmutableMethod(cell, "<init>", List.of(), "V", AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), b.getMethodImplementation());
        var cellMethods = new ArrayList<Method>(); cellMethods.add(constructor);
        if (mode.equals("finalizer")) {
            b = new MethodImplementationBuilder(1); cleanupEffect(b, "initialize"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            cellMethods.add(new ImmutableMethod(cell, "finalize", List.of(), "V", AccessFlags.PROTECTED.getValue(), Set.of(), Set.of(), b.getMethodImplementation()));
        }
        var classes = new ArrayList<ClassDef>();
        classes.add(new ImmutableClassDef(cell, AccessFlags.PUBLIC.getValue() | (mode.equals("abstract-object") ? AccessFlags.ABSTRACT.getValue() : AccessFlags.FINAL.getValue()), "Ljava/lang/Object;", List.of(iface), null, Set.of(), List.of(), cellMethods));
        var interfaceMethods = new ArrayList<Method>();
        interfaceMethods.add(new ImmutableMethod(iface, "unused", List.of(), "V", AccessFlags.PUBLIC.getValue() | AccessFlags.ABSTRACT.getValue(), Set.of(), Set.of(), null));
        if (mode.equals("interface-effect")) {
            b = new MethodImplementationBuilder(0); cleanupEffect(b, "initialize"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            interfaceMethods.add(proxyMethod(iface, "<clinit>", List.of(), "V", b.getMethodImplementation()));
            b = new MethodImplementationBuilder(1); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            interfaceMethods.add(new ImmutableMethod(iface, "defaultMethod", List.of(), "V", AccessFlags.PUBLIC.getValue(), Set.of(), Set.of(), b.getMethodImplementation()));
        }
        classes.add(new ImmutableClassDef(iface, AccessFlags.PUBLIC.getValue() | AccessFlags.INTERFACE.getValue() | AccessFlags.ABSTRACT.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), interfaceMethods));
        for (ClassDef cls : input.getClasses()) {
            var fields = new ArrayList<Field>(); cls.getFields().forEach(fields::add);
            var methods = new ArrayList<Method>();
            boolean fog = cls.getType().equals("Lsample/Fog;"), dependency = cls.getType().equals("Lsample/FogDependency;");
            for (Method method : cls.getMethods()) {
                if ((fog || dependency) && method.getName().equals("<clinit>")) {
                    if (fog && mode.equals("initializer-effect") || dependency && mode.equals("transitive-effect")) { methods.add(method); continue; }
                    b = new MethodImplementationBuilder(1);
                    for (int table = 0; table < (fog ? 1 : 2); table++) {
                        String type = fog ? "[S" : "[I";
                        var field = new ImmutableField(cls.getType(), "table" + table, type,
                                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(), null, Set.of(), Set.of());
                        fields.add(field); Fixtures.integer(b, 0, mode.equals("invalid-table") ? 1 : 2);
                        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference(type)));
                        b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 0, b.getLabel("data" + table)));
                        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, field));
                    }
                    if (fog) {
                        var field = new ImmutableField(cls.getType(), "impl", cell,
                                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(), null, Set.of(), Set.of());
                        fields.add(field);
                        b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference(cell)));
                        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, constructor));
                        b.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, field));
                    }
                    b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
                    for (int table = 0; table < (fog ? 1 : 2); table++) {
                        b.addLabel("data" + table); b.addInstruction(new BuilderArrayPayload(fog ? 2 : 4, List.of(7, 11)));
                    }
                    method = proxyMethod(cls.getType(), "<clinit>", List.of(), "V", b.getMethodImplementation());
                } else if (fog && method.getName().equals("decrypt") && (mode.equals("transitive-effect") || mode.startsWith("virtual"))) {
                    var context = new MethodContext(method);
                    context.code().replaceInstruction(0, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                            new ImmutableMethodReference(bridge, "read", List.of(), "I")));
                    context.code().addInstruction(1, new BuilderInstruction11x(Opcode.MOVE_RESULT, 0)); method = context.finish();
                }
                methods.add(method);
            }
            classes.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(), cls.getSourceFile(), cls.getAnnotations(), fields, methods));
        }
        if (mode.equals("transitive-effect")) {
            b = new MethodImplementationBuilder(1);
            b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, new ImmutableFieldReference("Lsample/FogDependency;", "loaded", "I")));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            classes.add(proxyClass(bridge, List.of(proxyMethod(bridge, "read", List.of(), "I", b.getMethodImplementation()))));
        } else if (mode.startsWith("virtual")) {
            String child = "Lsample/FogChild;", deep = "Lsample/FogDeepDependency;";
            var baseConstructor = new ImmutableMethodReference(bridge, "<init>", List.of(), "V");
            b = new MethodImplementationBuilder(1);
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                    new ImmutableMethodReference("Ljava/lang/Object;", "<init>", List.of(), "V")));
            b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            var baseMethods = new ArrayList<Method>();
            baseMethods.add(new ImmutableMethod(bridge, "<init>", List.of(), "V", AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), b.getMethodImplementation()));
            b = new MethodImplementationBuilder(2);
            b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, new ImmutableFieldReference(mode.equals("virtual-effect") ? deep : "Lsample/FogDependency;", "loaded", "I")));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            var read = new ImmutableMethod(bridge, "value", List.of(), "I", AccessFlags.PUBLIC.getValue(), Set.of(), Set.of(), b.getMethodImplementation());
            baseMethods.add(read);
            b = new MethodImplementationBuilder(2);
            if (mode.equals("virtual-join")) {
                Fixtures.integer(b, 1, 1);
                b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 1, b.getLabel("base")));
                b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference(child)));
                b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, new ImmutableMethodReference(child, "<init>", List.of(), "V")));
                Fixtures.go(b, "join"); b.addLabel("base");
            }
            b.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference(bridge)));
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, baseConstructor));
            b.addLabel("join");
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, read));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
            baseMethods.add(proxyMethod(bridge, "read", List.of(), "I", b.getMethodImplementation()));
            classes.add(proxyClass(bridge, baseMethods));
            if (!mode.equals("virtual")) {
                var deepField = new ImmutableField(deep, "loaded", "I", AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), new ImmutableIntEncodedValue(1), Set.of(), Set.of());
                b = new MethodImplementationBuilder(0); cleanupEffect(b, "initializeDependency"); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
                classes.add(new ImmutableClassDef(deep, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(deepField), List.of(proxyMethod(deep, "<clinit>", List.of(), "V", b.getMethodImplementation()))));
            }
            if (mode.equals("virtual-join")) {
                b = new MethodImplementationBuilder(1);
                b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0, baseConstructor));
                b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
                var childConstructor = new ImmutableMethod(child, "<init>", List.of(), "V", AccessFlags.PUBLIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), b.getMethodImplementation());
                b = new MethodImplementationBuilder(2);
                b.addInstruction(new BuilderInstruction21c(Opcode.SGET, 0, new ImmutableFieldReference(deep, "loaded", "I")));
                b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
                classes.add(new ImmutableClassDef(child, AccessFlags.PUBLIC.getValue(), bridge, List.of(), null, Set.of(), List.of(), List.of(childConstructor,
                        new ImmutableMethod(child, "value", List.of(), "I", AccessFlags.PUBLIC.getValue(), Set.of(), Set.of(), b.getMethodImplementation()))));
            }
        }
        return new ImmutableDexFile(input.getOpcodes(), classes);
    }
    @Test public void harmlessInitializationAllowsFirstDirectProtectedAndProxyCallsToDisappear() throws Exception {
        for (String mode : List.of("tables", "protected", "proxy", "unknown-first", "virtual")) {
            DexFile input = harmlessFixture(mode); var result = cleanupStrings(input, true);
            assertEquals(mode, 0, result.failedMethods()); assertTrue(mode, result.methods().stream().allMatch(DexEngine.MethodReport::converged));
            assertEquals(mode, mode.equals("unknown-first") ? 1 : 0, cleanupCalls(result.dex()));
            var caller = new DexContext(result.dex()).methods().get("Lsample/Test;->cleanup(I)Ljava/lang/String;");
            for (var insn : caller.getImplementation().getInstructions()) if (insn instanceof ReferenceInstruction ref && ref.getReference() instanceof MethodReference target)
                assertFalse(mode, target.getDefiningClass().equals("Lsample/Forwarder;") || target.getDefiningClass().equals("Lsample/Nested;"));
            assertEquals(mode, 2, cleanupCalls(cleanupStrings(input, false).dex()) + (mode.equals("proxy") ? 1 : 0));
            Path file = directory.newFolder().toPath().resolve("harmless-initialization.dex");
            DexFiles.write(file, result.dex());
            assertEquals(mode, 0, cleanupStrings(DexFiles.read(file), true).changedMethods());
        }
    }
    @Test public void businessInitializersConstructorsInterfacesAndFinalizersKeepFirstDecryption() {
        for (String mode : List.of("initializer-effect", "constructor-effect", "transitive-effect", "interface-effect", "finalizer", "virtual-effect", "virtual-join", "abstract-object", "invalid-table")) {
            var result = cleanupStrings(harmlessFixture(mode), true);
            assertEquals(mode, 0, result.failedMethods()); assertEquals(mode, 1, cleanupCalls(result.dex()));
        }
    }
    private static String fogText(String text, int key) {
        byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < bytes.length; i++) bytes[i] ^= (byte) key;
        return Base64.getEncoder().encodeToString(bytes);
    }
    private static Method branchFixture(String mode) {
        int registers = mode.equals("limit") ? 300 : mode.equals("unknown") ? 6 : 5;
        var b = new MethodImplementationBuilder(registers);
        if (mode.equals("limit")) b.addInstruction(new BuilderInstruction22x(Opcode.MOVE_FROM16, 4, 299));
        b.addLabel("start");
        Fixtures.string(b, 1, "AA==");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 4, b.getLabel("other")));
        Fixtures.string(b, 0, fogText("✅", 0));
        Fixtures.go(b, "join");
        b.addLabel("other");
        if (mode.equals("correlated")) Fixtures.string(b, 1, "AQ==");
        if (mode.equals("unknown")) b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 0, 5));
        else Fixtures.string(b, 0, mode.equals("invalid") ? "!" : fogText(mode.equals("same") ? "✅" : "❌", mode.equals("correlated") ? 1 : 0));
        b.addLabel("join");
        int arg = 0;
        if (mode.equals("moves")) {
            b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 2, 0));
            b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference("Ljava/lang/String;")));
            arg = 2;
        }
        b.addLabel("call");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, arg, 1, 0, 0, 0,
                new ImmutableMethodReference("Lsample/Fog;", "decrypt", List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        if (mode.equals("protected") || mode.equals("mixed-protection")) {
            b.addLabel("handler"); b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.string(b, 0, "caught"); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            b.addCatch("Ljava/lang/Exception;", b.getLabel(mode.equals("protected") ? "start" : "call"), b.getLabel("end"), b.getLabel("handler"));
        }
        List<ImmutableMethodParameter> params = new ArrayList<>();
        params.add(new ImmutableMethodParameter("I", Set.of(), null));
        if (mode.equals("unknown")) params.add(new ImmutableMethodParameter("Ljava/lang/String;", Set.of(), null));
        return Fixtures.method("branchCall", params, "Ljava/lang/String;", b.getMethodImplementation());
    }
    private static String executeBranch(Method method, int value) {
        var graph = new CodeGraph(method.getImplementation());
        Constants state = new Constants(); state.put(graph.registers() - 1, value);
        for (int pc = 0, budget = 0; budget++ < 100; ) {
            var insn = graph.at(pc);
            if (insn.getOpcode() == Opcode.RETURN_OBJECT)
                return (String) state.get(((org.jf.dexlib2.iface.instruction.OneRegisterInstruction) insn).getRegisterA());
            if (insn.getOpcode() == Opcode.INVOKE_STATIC) {
                List<Object> args = new ArrayList<>();
                for (int register : ConstantEvaluator.arguments(insn)) args.add(state.get(register));
                state.result(new StringFogXorDecoder(SIGNATURE).decode(SIGNATURE, args).orElseThrow());
            } else ConstantEvaluator.step(insn, state);
            List<Integer> next = ConstantBranches.successors(graph, pc, state);
            assertEquals(1, next.size()); pc = next.get(0);
        }
        throw new AssertionError("Branch probe did not return");
    }
    @Test public void restoresCorrelatedBranchStringsAndPreservesSelectionAndCalls() throws Exception {
        for (String mode : List.of("simple", "correlated", "moves", "protected", "same")) {
            Method input = branchFixture(mode);
            var result = decryptProxies(Fixtures.dex(input));
            assertEquals(mode, 0, result.failedMethods()); assertEquals(mode, 1, result.changedMethods());
            Method output = Fixtures.first(result.dex());
            for (int flag : new int[]{0, 1, -1}) {
                assertEquals(mode, flag == 0 && !mode.equals("same") ? "❌" : "✅", executeBranch(input, flag));
                assertEquals(mode, executeBranch(input, flag), executeBranch(output, flag));
            }
            int calls = 0;
            for (var i : output.getImplementation().getInstructions()) if (i.getOpcode() == Opcode.INVOKE_STATIC) calls++;
            assertEquals(1, calls);
            assertEquals(input.getImplementation().getTryBlocks().size(), output.getImplementation().getTryBlocks().size());
            Path file = directory.newFolder().toPath().resolve("fog-branches.dex");
            DexFiles.write(file, result.dex());
            assertEquals(mode, 0, decryptProxies(DexFiles.read(file)).changedMethods());
        }
    }
    @Test public void retainsBranchesWithUnknownInvalidOrDifferentlyProtectedInputs() {
        for (String mode : List.of("unknown", "invalid", "mixed-protection", "limit")) {
            var result = decryptProxies(Fixtures.dex(branchFixture(mode)));
            assertEquals(mode, 0, result.failedMethods()); assertEquals(mode, 0, result.changedMethods());
        }
    }
    private static DexEngine.Result decryptProxies(DexFile dex) {
        return new DexEngine(List.of(new StringDecryptTransformer(List.of(new StringFogXorDecoder(SIGNATURE)))), 5).transform(dex);
    }
    private static Method proxyMethod(String owner, String name, List<String> parameters, String returns, MethodImplementation code) {
        int flags = AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue();
        if (name.startsWith("<")) flags |= AccessFlags.CONSTRUCTOR.getValue();
        return new ImmutableMethod(owner, name, parameters.stream().map(p -> new ImmutableMethodParameter(p, Set.of(), null)).toList(),
                returns, flags, Set.of(), Set.of(), code);
    }
    private static ClassDef proxyClass(String owner, List<Method> methods) {
        return new ImmutableClassDef(owner, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(), List.of(), methods);
    }
    private static DexFile proxyFixture(String mode) {
        ClassDef helper = NpSynthetic.helperClass();
        Method guard = NpSynthetic.guardMethod(
                NpSynthetic.HELPER_OWNER, NpSynthetic.GUARD_FIELD_NAME, NpSynthetic.DEFAULT_GUARD_KEY);
        var args = List.of("Ljava/lang/Object;", "Ljava/lang/Object;");
        var outer = new ImmutableMethodReference("Lsample/Outer;", "decode", args, "Ljava/lang/String;");
        var inner = new ImmutableMethodReference("Lsample/Inner;", "decode", args, "Ljava/lang/String;");
        var alias = new ImmutableMethodReference("Lsample/Outer;", "guard", List.of(), "I");
        var touch = new ImmutableMethodReference("LProxyStringProbe;", "touch", List.of(), "V");
        var init = new ImmutableMethodReference("LProxyStringProbe;", "initialize", List.of(), "V");
        var b = new MethodImplementationBuilder(1);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, mode.equals("guard-cycle") ? alias : guard));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method guardAlias = proxyMethod("Lsample/Outer;", "guard", List.of(), "I", b.getMethodImplementation());
        b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                mode.equals("unknown") ? new ImmutableMethodReference("LProxyStringProbe;", "unknownGuard", List.of(), "I")
                        : mode.equals("alias") || mode.equals("guard-cycle") ? alias : guard));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_EQZ, 0, b.getLabel("fallback")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, mode.equals("cycle") ? outer : inner));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addLabel("fallback"); Fixtures.integer(b, 0, 0); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method outerMethod = proxyMethod("Lsample/Outer;", "decode", args, "Ljava/lang/String;", b.getMethodImplementation());
        b = new MethodImplementationBuilder(3);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, touch));
        if (mode.equals("wrong-cast")) b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/StringBuilder;")));
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 1, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0,
                new ImmutableMethodReference("Lsample/Fog;", "decrypt", List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0)); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method innerMethod = proxyMethod("Lsample/Inner;", "decode", args, "Ljava/lang/String;", b.getMethodImplementation());
        b = new MethodImplementationBuilder(0);
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0, init));
        b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        List<ClassDef> classes = new ArrayList<>();
        classes.add(helper);
        classes.add(proxyClass("Lsample/Outer;", List.of(outerMethod, guardAlias, proxyMethod("Lsample/Outer;", "<clinit>", List.of(), "V", b.getMethodImplementation()))));
        classes.add(proxyClass("Lsample/Inner;", List.of(innerMethod, proxyMethod("Lsample/Inner;", "<clinit>", List.of(), "V", b.getMethodImplementation()))));
        int first = mode.equals("range") ? 16 : 0;
        b = new MethodImplementationBuilder(mode.equals("range") ? 18 : 3);
        if (mode.equals("unknown-arg")) b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, first, 2));
        else Fixtures.string(b, first, mode.equals("chain") ? "YUdWc2JHOD0=" : "aGVsbG8=");
        Fixtures.string(b, first + 1, "AA==");
        b.addLabel("start");
        b.addInstruction(mode.equals("range") ? new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, first, 2, outer)
                : new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, first, first + 1, 0, 0, 0, outer));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        if (mode.equals("chain")) {
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, outer));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        }
        b.addLabel("end"); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        if (mode.equals("protected")) {
            b.addLabel("handler"); b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            Fixtures.string(b, 0, "caught"); b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
            b.addCatch("Ljava/lang/Throwable;", b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        }
        List<Method> callers = new ArrayList<>();
        callers.add(Fixtures.method("proxyCall", mode.equals("unknown-arg") ? List.of(new ImmutableMethodParameter("Ljava/lang/Object;", Set.of(), null)) : List.of(), "Ljava/lang/String;", b.getMethodImplementation()));
        if (mode.equals("mutated")) {
            var field = ((ReferenceInstruction) new CodeGraph(guard.getImplementation()).at(1)).getReference();
            int guardKey = ((org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction) new CodeGraph(guard.getImplementation()).at(0)).getNarrowLiteral();
            b = new MethodImplementationBuilder(1); Fixtures.integer(b, 0, guardKey);
            b.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, field)); b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            callers.add(Fixtures.method("mutate", List.of(), "V", b.getMethodImplementation()));
        }
        classes.add(proxyClass("Lsample/Test;", callers));
        return new ImmutableDexFile(Opcodes.forApi(28), classes);
    }
    private static Method handlerFixture(boolean overwriteKey) {
        var b = new MethodImplementationBuilder(3);
        Fixtures.string(b, 0, "aGVsbG8="); Fixtures.string(b, 1, "AA==");
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("LStringValueProbe;", "touch", List.of(), "V")));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction10t(Opcode.GOTO, b.getLabel("join")));
        b.addLabel("handler");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 2));
        if (overwriteKey) Fixtures.string(b, 1, "AQ==");
        b.addLabel("join");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference("Lsample/Fog;", "decrypt", List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addCatch("Ljava/lang/Exception;", b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        return Fixtures.method("handlers", List.of(), "Ljava/lang/String;", b.getMethodImplementation());
    }
    private static Method castFixture(String type, boolean unknown) {
        var b = new MethodImplementationBuilder(4);
        if (unknown) b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 0, 3));
        else Fixtures.string(b, 0, "aGVsbG8=");
        Fixtures.string(b, 1, "AA==");
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 2, 0));
        b.addLabel("start");
        b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference(type)));
        if (!type.equals("Ljava/lang/String;"))
            b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 2, new ImmutableTypeReference("Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 1, 0, 0, 0,
                new ImmutableMethodReference("Lsample/Fog;", "decrypt", List.of("Ljava/lang/String;", "Ljava/lang/String;"), "Ljava/lang/String;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        b.addLabel("end");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addLabel("handler");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
        Fixtures.string(b, 0, "caught");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        b.addCatch("Ljava/lang/Exception;", b.getLabel("start"), b.getLabel("end"), b.getLabel("handler"));
        return Fixtures.method("cast", unknown ? List.of(new ImmutableMethodParameter("Ljava/lang/Object;", Set.of(), null)) : List.of(),
                "Ljava/lang/String;", b.getMethodImplementation());
    }

    @Test public void pureStringEvaluatorDecryptsBytesAndBoxedZeroAndGuardsPurityAndAliasing() {
        var xorRef = new ImmutableMethodReference("Lsample/EvalDec;", "xorBytes", List.of("[B", "[B"), "Ljava/lang/String;");
        var hexRef = new ImmutableMethodReference("Lsample/EvalDec;", "hexZero", List.of("Ljava/lang/String;"), "Ljava/lang/String;");
        var impureRef = new ImmutableMethodReference("Lsample/EvalDec;", "impure", List.of("[B", "[B"), "Ljava/lang/String;");
        var plainRef = new ImmutableMethodReference("Lsample/EvalDec;", "format", List.of("Ljava/lang/String;"), "Ljava/lang/String;");
        var sideField = new ImmutableFieldReference("Lsample/EvalDec;", "COUNTER", "I");

        // xorBytes([B[B)Ljava/lang/String; — mutates arg 0 in-place and constructs UTF-8 String
        var xb = new MethodImplementationBuilder(7);
        xb.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 0, 5));
        xb.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 1, 6));
        Fixtures.integer(xb, 2, 0);
        xb.addLabel("loop");
        xb.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 2, 0, xb.getLabel("done")));
        xb.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 3, 2, 1));
        xb.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 4, 5, 2));
        xb.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 3, 6, 3));
        xb.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 4, 3));
        xb.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_BYTE, 4, 4));
        xb.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 4, 5, 2));
        xb.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 2, 2, 1));
        Fixtures.go(xb, "loop");
        xb.addLabel("done");
        xb.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/lang/String;")));
        xb.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 1,
                new ImmutableFieldReference("Ljava/nio/charset/StandardCharsets;", "UTF_8", "Ljava/nio/charset/Charset;")));
        xb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 0, 5, 1, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[B", "Ljava/nio/charset/Charset;"), "V")));
        xb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method xorMethod = proxyMethod("Lsample/EvalDec;", "xorBytes", List.of("[B", "[B"), "Ljava/lang/String;", xb.getMethodImplementation());

        // hexZero(String) — exercises boxed Integer.valueOf("00", 16).byteValue() -> 0x00 byte
        var hb = new MethodImplementationBuilder(5);
        Fixtures.integer(hb, 0, 1);
        hb.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        Fixtures.integer(hb, 2, 16);
        hb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 4, 2, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Integer;", "valueOf", List.of("Ljava/lang/String;", "I"), "Ljava/lang/Integer;")));
        hb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        hb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Integer;", "byteValue", List.of(), "B")));
        hb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 2));
        hb.addInstruction(new BuilderInstruction22b(Opcode.XOR_INT_LIT8, 2, 2, 0x41));
        Fixtures.integer(hb, 3, 0);
        hb.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 2, 1, 3));
        hb.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/lang/String;")));
        hb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[B"), "V")));
        hb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method hexMethod = proxyMethod("Lsample/EvalDec;", "hexZero", List.of("Ljava/lang/String;"), "Ljava/lang/String;", hb.getMethodImplementation());

        // impure([B[B) — mutates static field outside <clinit>, must NOT be decrypted
        var ib = new MethodImplementationBuilder(4);
        Fixtures.integer(ib, 0, 1);
        ib.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 0, sideField));
        ib.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, xorRef));
        ib.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        ib.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method impureMethod = proxyMethod("Lsample/EvalDec;", "impure", List.of("[B", "[B"), "Ljava/lang/String;", ib.getMethodImplementation());

        // format(String) — ordinary StringBuilder helper without decoding primitives (even with XOR), must NOT be folded
        var pb = new MethodImplementationBuilder(4);
        Fixtures.integer(pb, 1, 7);
        pb.addInstruction(new BuilderInstruction22b(Opcode.XOR_INT_LIT8, 1, 1, 3));
        pb.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/lang/StringBuilder;")));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/StringBuilder;", "<init>", List.of(), "V")));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 3, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/StringBuilder;", "append", List.of("Ljava/lang/String;"), "Ljava/lang/StringBuilder;")));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/StringBuilder;", "toString", List.of(), "Ljava/lang/String;")));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        pb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method plainMethod = proxyMethod("Lsample/EvalDec;", "format", List.of("Ljava/lang/String;"), "Ljava/lang/String;", pb.getMethodImplementation());

        // <clinit> calling Object.hashCode() on a String literal must stay pure
        var clb = new MethodImplementationBuilder(2);
        Fixtures.string(clb, 0, "seed");
        clb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Object;", "hashCode", List.of(), "I")));
        clb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 1));
        clb.addInstruction(new BuilderInstruction21c(Opcode.SPUT, 1, sideField));
        clb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method clinitMethod = new ImmutableMethod("Lsample/EvalDec;", "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), clb.getMethodImplementation());

        // Caller 1: fresh dead byte[] -> decrypted AND call removed
        byte[] plain = "Hi!".getBytes(StandardCharsets.UTF_8);
        byte[] key = {0x15, 0x2a};
        byte[] enc = new byte[plain.length];
        for (int i = 0; i < plain.length; i++) enc[i] = (byte) (plain[i] ^ key[i % key.length]);
        Method freshCaller = evalCaller("fresh", xorRef, enc, key, false);
        // Caller 2: array stays live after call (returned via side read) -> decrypted, call RETAINED
        Method liveCaller = evalCaller("liveArg", xorRef, enc, key, true);
        // Caller 3: impure decryptor -> untouched
        Method impureCaller = evalCaller("impureCall", impureRef, enc, key, false);
        // Caller 4: boxed-zero hex helper -> decrypted to "A" and call removed
        var hc = new MethodImplementationBuilder(2);
        Fixtures.string(hc, 0, "00");
        hc.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, hexRef));
        hc.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        hc.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method hexCaller = proxyMethod("Lsample/Caller;", "hexCall", List.of(), "Ljava/lang/String;", hc.getMethodImplementation());
        // Caller 5: ordinary business helper -> untouched
        var pc = new MethodImplementationBuilder(2);
        Fixtures.string(pc, 0, "keep");
        pc.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, plainRef));
        pc.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        pc.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method plainCaller = proxyMethod("Lsample/Caller;", "plainCall", List.of(), "Ljava/lang/String;", pc.getMethodImplementation());

        ClassDef decCls = new ImmutableClassDef("Lsample/EvalDec;", AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, Set.of(),
                List.of(new ImmutableField("Lsample/EvalDec;", "COUNTER", "I", AccessFlags.STATIC.getValue(), null, Set.of(), Set.of())),
                List.of(clinitMethod, xorMethod, hexMethod, impureMethod, plainMethod));
        ClassDef callerCls = proxyClass("Lsample/Caller;", List.of(freshCaller, liveCaller, impureCaller, hexCaller, plainCaller));
        DexFile dex = new ImmutableDexFile(Opcodes.forApi(28), List.of(decCls, callerCls));

        var result = new DexEngine(List.of(new PureStringDecryptTransformer(true)), 5).transform(dex);
        assertEquals(0, result.failedMethods());
        DexContext out = new DexContext(result.dex());
        assertEquals(List.of("Hi!"), constStrings(out.methods().get(Signatures.of(freshCaller))));
        assertEquals(0, staticInvokeCount(out.methods().get(Signatures.of(freshCaller))));
        assertEquals(List.of("Hi!", "empty"), constStrings(out.methods().get(Signatures.of(liveCaller))));
        assertEquals(1, staticInvokeCount(out.methods().get(Signatures.of(liveCaller))));
        assertEquals(List.of(), constStrings(out.methods().get(Signatures.of(impureCaller))));
        assertEquals(1, staticInvokeCount(out.methods().get(Signatures.of(impureCaller))));
        assertEquals(List.of("A"), constStrings(out.methods().get(Signatures.of(hexCaller))));
        assertEquals(0, staticInvokeCount(out.methods().get(Signatures.of(hexCaller))));
        assertEquals(List.of("keep"), constStrings(out.methods().get(Signatures.of(plainCaller))));
        assertEquals(1, staticInvokeCount(out.methods().get(Signatures.of(plainCaller))));
        assertEquals(0, new DexEngine(List.of(new PureStringDecryptTransformer(true)), 5).transform(result.dex()).changedMethods());
    }

    @Test public void evalAliasedHighRegisterArraysDecryptsAccuratelyAndInvalidatesAllAliasesOnMutation() {
        // Pure XOR decryptor: xor(byte[] data, byte[] key) -> new String(data ^ key, UTF-8)
        var xorRef = new ImmutableMethodReference("Lsample/AliasDec;", "xor", List.of("[B", "[B"), "Ljava/lang/String;");
        var unknownRef = new ImmutableMethodReference("Lsample/Ext;", "mutate", List.of("[B"), "V");
        var xb = new MethodImplementationBuilder(8);
        Fixtures.integer(xb, 0, 0);
        xb.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 1, 6));
        xb.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 2, 7));
        xb.addLabel("loop");
        xb.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 0, 1, xb.getLabel("done")));
        xb.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 3, 6, 0));
        xb.addInstruction(new BuilderInstruction23x(Opcode.REM_INT, 4, 0, 2));
        xb.addInstruction(new BuilderInstruction23x(Opcode.AGET_BYTE, 5, 7, 4));
        xb.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 3, 5));
        xb.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 3, 6, 0));
        xb.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 0, 0, 1));
        Fixtures.go(xb, "loop");
        xb.addLabel("done");
        xb.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 3, new ImmutableTypeReference("Ljava/lang/String;")));
        xb.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 4,
                new ImmutableFieldReference("Ljava/nio/charset/StandardCharsets;", "UTF_8", "Ljava/nio/charset/Charset;")));
        xb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 3, 3, 6, 4, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[B", "Ljava/nio/charset/Charset;"), "V")));
        xb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 3));
        Method xorMethod = proxyMethod("Lsample/AliasDec;", "xor", List.of("[B", "[B"), "Ljava/lang/String;", xb.getMethodImplementation());

        byte[] key = {0x5a, 0x33};
        byte[] enc = "OK!".getBytes(StandardCharsets.UTF_8);
        for (int i = 0; i < enc.length; i++) enc[i] ^= key[i % key.length];

        // Positive case: new-array v0 -> move-object/from16 v20, v0 -> fill-array-data v20 -> invoke xor(v0, v1)
        var ok = new MethodImplementationBuilder(24);
        Fixtures.integer(ok, 0, enc.length);
        ok.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[B")));
        ok.addInstruction(new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 20, 0));
        ok.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 20, ok.getLabel("d")));
        Fixtures.integer(ok, 1, key.length);
        ok.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 1, new ImmutableTypeReference("[B")));
        ok.addInstruction(new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 21, 1));
        ok.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 21, ok.getLabel("k")));
        ok.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, xorRef));
        ok.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        ok.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        ok.addLabel("d");
        List<Number> dl = new ArrayList<>(); for (byte x : enc) dl.add(x);
        ok.addInstruction(new BuilderArrayPayload(1, dl));
        ok.addLabel("k");
        List<Number> kl = new ArrayList<>(); for (byte x : key) kl.add(x);
        ok.addInstruction(new BuilderArrayPayload(1, kl));
        Method okCaller = proxyMethod("Lsample/AliasCaller;", "ok", List.of(), "Ljava/lang/String;", ok.getMethodImplementation());

        // Negative soundness case: alias v20 passed to unknown call before xor(v0, v1) must invalidate v0 too
        var bad = new MethodImplementationBuilder(24);
        Fixtures.integer(bad, 0, enc.length);
        bad.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[B")));
        bad.addInstruction(new BuilderInstruction22x(Opcode.MOVE_OBJECT_FROM16, 20, 0));
        bad.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 20, bad.getLabel("d")));
        bad.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, 20, 1, unknownRef));
        Fixtures.integer(bad, 1, key.length);
        bad.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 1, new ImmutableTypeReference("[B")));
        bad.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 1, bad.getLabel("k")));
        bad.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, xorRef));
        bad.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        bad.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        bad.addLabel("d");
        bad.addInstruction(new BuilderArrayPayload(1, dl));
        bad.addLabel("k");
        bad.addInstruction(new BuilderArrayPayload(1, kl));
        Method badCaller = proxyMethod("Lsample/AliasCaller;", "mutated", List.of(), "Ljava/lang/String;", bad.getMethodImplementation());

        DexFile dex = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                proxyClass("Lsample/AliasDec;", List.of(xorMethod)),
                proxyClass("Lsample/AliasCaller;", List.of(okCaller, badCaller))));
        var res = new DexEngine(List.of(new PureStringDecryptTransformer(true)), 5).transform(dex);
        assertEquals(0, res.failedMethods());
        DexContext out = new DexContext(res.dex());
        Method okOut = out.methods().get(Signatures.of(okCaller));
        assertEquals(List.of("OK!"), constStrings(okOut));
        assertEquals(0, staticInvokeCount(okOut));
        for (var insn : okOut.getImplementation().getInstructions()) {
            assertNotEquals("Dead aliased byte[] allocation must be removed", Opcode.NEW_ARRAY, insn.getOpcode());
        }
        Method badOut = out.methods().get(Signatures.of(badCaller));
        assertEquals("Mutated alias must prevent unsound decryption", List.of(), constStrings(badOut));
        assertEquals(2, staticInvokeCount(badOut));
    }

    @Test public void evalLongSeedStringArrayChunkDecryptorHandlesPostR8TablesAndRejectsMutableArrays() {
        // Synthetic LSParanoid-style decryptor:
        //   static final String[] chunks = new String[2]; (initialized via new-array -> sput-object -> aput-object)
        //   getString(long id): unpacks chunk index/offset/len from 64-bit long using ushr-long/and-long/xor-long,
        //   reads chunks[chunk].charAt(pos) XORed with PRNG mask into char[], returns new String(char[]).
        String holder = "Lo/Chunks;";
        var chunksField = new ImmutableFieldReference(holder, "a", "[Ljava/lang/String;");
        var decodeRef = new ImmutableMethodReference(holder, "a", List.of("J"), "Ljava/lang/String;");

        String plain = "Hi🚀"; // 4 UTF-16 chars (includes surrogate pair) split across 2 chunks of 2
        int mask = 0x55AA;
        StringBuilder c0 = new StringBuilder();
        StringBuilder c1 = new StringBuilder();
        // Split across 2 chunks (chunkSize = 2) to exercise multi-chunk div/rem indexing.
        for (int i = 0; i < plain.length(); i++) {
            char enc = (char) (plain.charAt(i) ^ (mask + i));
            if (i < 2) c0.append(enc); else c1.append(enc);
        }

        // <clinit> also contains an impure call so ensureClinit aborts and immutableStaticArray fallback is exercised
        // on a post-R8 PUBLIC STATIC FINAL String[] table.
        var cl = new MethodImplementationBuilder(3);
        cl.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/System;", "gc", List.of(), "V")));
        Fixtures.integer(cl, 0, 2);
        cl.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[Ljava/lang/String;")));
        cl.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, chunksField));
        Fixtures.integer(cl, 1, 0);
        Fixtures.string(cl, 2, c0.toString());
        cl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        Fixtures.integer(cl, 1, 1);
        Fixtures.string(cl, 2, c1.toString());
        cl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        cl.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method clinit = new ImmutableMethod(holder, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(),
                cl.getMethodImplementation());

        // decode(long seed): len = (int)(seed & 0xffffL), key = (int)((seed >>> 32) & 0xffffL)
        // regs: locals v0..v9, param p0=(v10, v11)
        var db = new MethodImplementationBuilder(12);
        db.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 0, chunksField));
        db.addInstruction(new BuilderInstruction31i(Opcode.CONST, 1, 0xffff));
        db.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_LONG, 2, 1)); // (v2, v3) = 0xffffL
        db.addInstruction(new BuilderInstruction23x(Opcode.AND_LONG, 4, 10, 2)); // (v4, v5) = seed & 0xffffL
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 4, 4)); // v4 = len
        db.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 5, 4, new ImmutableTypeReference("[C"))); // v5 = char[len]
        Fixtures.integer(db, 6, 32);
        db.addInstruction(new BuilderInstruction23x(Opcode.USHR_LONG, 6, 10, 6)); // (v6, v7) = seed >>> 32
        db.addInstruction(new BuilderInstruction12x(Opcode.AND_LONG_2ADDR, 6, 2));
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 6, 6)); // v6 = key
        Fixtures.integer(db, 7, 0); // i = 0
        db.addLabel("loop");
        db.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 7, 4, db.getLabel("done")));
        db.addInstruction(new BuilderInstruction22b(Opcode.DIV_INT_LIT8, 8, 7, 2)); // chunkIdx = i / 2
        db.addInstruction(new BuilderInstruction23x(Opcode.AGET_OBJECT, 8, 0, 8)); // String chunk = chunks[chunkIdx]
        db.addInstruction(new BuilderInstruction22b(Opcode.REM_INT_LIT8, 9, 7, 2)); // charIdx = i % 2
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 8, 9, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "charAt", List.of("I"), "C")));
        db.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 8));
        db.addInstruction(new BuilderInstruction23x(Opcode.ADD_INT, 9, 6, 7)); // key + i
        db.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 8, 9));
        db.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_CHAR, 8, 8));
        db.addInstruction(new BuilderInstruction23x(Opcode.APUT_CHAR, 8, 5, 7));
        db.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 7, 7, 1));
        Fixtures.go(db, "loop");
        db.addLabel("done");
        db.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 8, new ImmutableTypeReference("Ljava/lang/String;")));
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 8, 5, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V")));
        db.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 8));
        Method decode = proxyMethod(holder, "a", List.of("J"), "Ljava/lang/String;", db.getMethodImplementation());

        long packedSeed = (((long) mask) << 32) | (plain.length() & 0xffffL);
        var cb = new MethodImplementationBuilder(3);
        cb.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, packedSeed));
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, decodeRef));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        cb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        Method caller = proxyMethod("Lo/App;", "run", List.of(), "Ljava/lang/String;", cb.getMethodImplementation());

        Field fieldDef = new ImmutableField(holder, "a", "[Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of());
        ClassDef holderCls = new ImmutableClassDef(holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, Set.of(), List.of(fieldDef), List.of(clinit, decode));
        DexFile dex = new ImmutableDexFile(Opcodes.forApi(28), List.of(holderCls, proxyClass("Lo/App;", List.of(caller))));

        // Because holder's <clinit> is impure, ensureClinit aborts on evalString (call site preserved if <clinit> impure)
        // — wait: ensureClinit on caller -> decode triggers ensureClinit(holder), so let's also test pure <clinit> directly!
        // First verify immutableStaticArray reads the post-R8 public static final String[] even when <clinit> is impure:
        var interp = new PureDexInterpreter(new DexContext(dex));
        var extracted = interp.staticFieldValue(chunksField);
        assertTrue("Post-R8 public static final String[] should be extracted", extracted.isPresent());
        assertArrayEquals(new String[] {c0.toString(), c1.toString()}, (String[]) extracted.get());

        // Now verify full end-to-end strings.eval decryption when <clinit> is pure:
        var pureCl = new MethodImplementationBuilder(3);
        Fixtures.integer(pureCl, 0, 2);
        pureCl.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[Ljava/lang/String;")));
        pureCl.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, chunksField));
        Fixtures.integer(pureCl, 1, 0);
        Fixtures.string(pureCl, 2, c0.toString());
        pureCl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        Fixtures.integer(pureCl, 1, 1);
        Fixtures.string(pureCl, 2, c1.toString());
        pureCl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        pureCl.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method pureClinit = new ImmutableMethod(holder, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(),
                pureCl.getMethodImplementation());
        ClassDef pureHolderCls = new ImmutableClassDef(holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;",
                List.of(), null, Set.of(), List.of(fieldDef), List.of(pureClinit, decode));
        DexFile pureDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(pureHolderCls, proxyClass("Lo/App;", List.of(caller))));

        var res = new DexEngine(List.of(new PureStringDecryptTransformer(true)), 5).transform(pureDex);
        assertEquals(0, res.failedMethods());
        Method appOut = new DexContext(res.dex()).methods().get(Signatures.of(caller));
        assertEquals(List.of(plain), constStrings(appOut));
        assertEquals(0, staticInvokeCount(appOut));
        assertEquals(0, new DexEngine(List.of(new PureStringDecryptTransformer(true)), 5).transform(res.dex()).changedMethods());

        // Counterexample: if another method mutates chunks via aput-object, immutableStaticArray must reject it.
        var mut = new MethodImplementationBuilder(3);
        mut.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 0, chunksField));
        Fixtures.integer(mut, 1, 0);
        Fixtures.string(mut, 2, "mutated");
        mut.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        mut.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method mutator = proxyMethod("Lo/Mut;", "corrupt", List.of(), "V", mut.getMethodImplementation());
        DexFile mutDex = new ImmutableDexFile(Opcodes.forApi(28),
                List.of(holderCls, proxyClass("Lo/Mut;", List.of(mutator))));
        assertTrue("Mutable static String[] must be rejected by immutableStaticArray",
                new PureDexInterpreter(new DexContext(mutDex)).staticFieldValue(chunksField).isEmpty());
    }

    @Test public void evalFinalizerPrunesUnreferencedDecryptorsAndChunkTablesSafely() {
        String holder = "Lo/Holder;";
        var chunksField = new ImmutableFieldReference(holder, "chunks", "[Ljava/lang/String;");
        var decodeRef = new ImmutableMethodReference(holder, "get", List.of("J"), "Ljava/lang/String;");
        int mask = 0x5A;
        String plain = "ChunkedSecret";
        StringBuilder enc = new StringBuilder();
        for (int i = 0; i < plain.length(); i++) enc.append((char) (plain.charAt(i) ^ mask));

        var cl = new MethodImplementationBuilder(3);
        Fixtures.integer(cl, 0, 1);
        cl.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[Ljava/lang/String;")));
        cl.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, chunksField));
        Fixtures.integer(cl, 1, 0);
        Fixtures.string(cl, 2, enc.toString());
        cl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        cl.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method pureClinit = new ImmutableMethod(holder, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(),
                cl.getMethodImplementation());

        // decode(long seed): len = (int)(seed & 0x0fff), mask = (int)(seed >>> 32), decodes chunks[0]
        var db = new MethodImplementationBuilder(10);
        Fixtures.integer(db, 2, 32);
        db.addInstruction(new BuilderInstruction23x(Opcode.USHR_LONG, 0, 8, 2));
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 2, 0));
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 3, 8));
        db.addInstruction(new BuilderInstruction22s(Opcode.AND_INT_LIT16, 3, 3, 0x0fff));
        db.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 4, 3, new ImmutableTypeReference("[C")));
        db.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 5, chunksField));
        Fixtures.integer(db, 6, 0);
        db.addInstruction(new BuilderInstruction23x(Opcode.AGET_OBJECT, 5, 5, 6));
        db.addLabel("loop");
        db.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 6, 3, bLabel(db, "done")));
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 6, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "charAt", List.of("I"), "C")));
        db.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 7));
        db.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 7, 7, 2));
        db.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_CHAR, 7, 7));
        db.addInstruction(new BuilderInstruction23x(Opcode.APUT_CHAR, 7, 4, 6));
        db.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 6, 6, 1));
        Fixtures.go(db, "loop");
        db.addLabel("done");
        db.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 7, new ImmutableTypeReference("Ljava/lang/String;")));
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 7, 4, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V")));
        db.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 7));

        long seed = (((long) mask) << 32) | plain.length();
        var cb = new MethodImplementationBuilder(3);
        cb.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, seed));
        cb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, decodeRef));
        cb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        cb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        Method caller = proxyMethod(holder, "run", List.of(), "Ljava/lang/String;", cb.getMethodImplementation());

        // 1. Public decryptor + public chunks: retained when assumeClosedWorld=false, pruned when true.
        Field pubField = new ImmutableField(holder, "chunks", "[Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of());
        var longParam = List.of(new org.jf.dexlib2.immutable.ImmutableMethodParameter("J", Set.of(), null));
        Method pubDecode = new ImmutableMethod(holder, "get", longParam, "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(),
                db.getMethodImplementation());
        DexFile pubDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(),
                List.of(pubField), List.of(pureClinit, pubDecode, caller))));

        var openRes = new DexEngine(List.of(new PureStringDecryptTransformer(true, false)), 5).transform(pubDex);
        assertEquals(0, openRes.failedMethods());
        DexContext openCtx = new DexContext(openRes.dex());
        assertEquals(List.of(plain), constStrings(openCtx.methods().get(Signatures.of(caller))));
        assertTrue(openCtx.methods().containsKey(Signatures.of(pubDecode)));
        assertTrue(openCtx.fields().containsKey(Signatures.of(pubField)));
        assertTrue(openCtx.methods().containsKey(Signatures.of(pureClinit)));

        var closedRes = new DexEngine(List.of(new PureStringDecryptTransformer(true, true)), 5).transform(pubDex);
        assertEquals(0, closedRes.failedMethods());
        DexContext closedCtx = new DexContext(closedRes.dex());
        assertEquals(List.of(plain), constStrings(closedCtx.methods().get(Signatures.of(caller))));
        assertFalse("Unreferenced public decryptor should be pruned in closed-world mode",
                closedCtx.methods().containsKey(Signatures.of(pubDecode)));
        assertFalse("Unreferenced static final chunk table should be pruned",
                closedCtx.fields().containsKey(Signatures.of(pubField)));
        assertFalse("Pure chunk-table <clinit> should be pruned",
                closedCtx.methods().containsKey(Signatures.of(pureClinit)));
        var secondPass = new DexEngine(List.of(new PureStringDecryptTransformer(true, true)), 5).transform(closedRes.dex());
        assertEquals(0, secondPass.changedMethods());
        assertEquals(0, secondPass.dexEdits());

        // 2. Private decryptor + private chunks: pruned even when assumeClosedWorld=false.
        Field privField = new ImmutableField(holder, "chunks", "[Ljava/lang/String;",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of());
        Method privDecode = new ImmutableMethod(holder, "get", longParam, "Ljava/lang/String;",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(),
                db.getMethodImplementation());
        DexFile privDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(),
                List.of(privField), List.of(pureClinit, privDecode, caller))));
        var privRes = new DexEngine(List.of(new PureStringDecryptTransformer(true, false)), 5).transform(privDex);
        DexContext privCtx = new DexContext(privRes.dex());
        assertFalse(privCtx.methods().containsKey(Signatures.of(privDecode)));
        assertFalse(privCtx.fields().containsKey(Signatures.of(privField)));
        assertFalse(privCtx.methods().containsKey(Signatures.of(pureClinit)));

        // 3. Counterexample: unknown-seed caller keeps decryptor, chunks, and <clinit> alive.
        var unk = new MethodImplementationBuilder(3);
        unk.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, decodeRef));
        unk.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        unk.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method unknownCaller = proxyMethod(holder, "dynamic", List.of("J"), "Ljava/lang/String;", unk.getMethodImplementation());
        DexFile liveDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(new ImmutableClassDef(
                holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null, Set.of(),
                List.of(pubField), List.of(pureClinit, pubDecode, caller, unknownCaller))));
        var liveRes = new DexEngine(List.of(new PureStringDecryptTransformer(true, true)), 5).transform(liveDex);
        DexContext liveCtx = new DexContext(liveRes.dex());
        assertTrue(liveCtx.methods().containsKey(Signatures.of(pubDecode)));
        assertTrue(liveCtx.fields().containsKey(Signatures.of(pubField)));
        assertTrue(liveCtx.methods().containsKey(Signatures.of(pureClinit)));

        // 4. Counterexample: a business method that merely calls a decryptor inside branches/StringBuilder
        // must NOT be folded at its own callers or deleted under assumeClosedWorld=true; only its inner
        // decryptor calls should be restored.
        var biz = new MethodImplementationBuilder(5);
        biz.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 4, biz.getLabel("other")));
        biz.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, seed));
        biz.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, decodeRef));
        biz.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        biz.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        biz.addLabel("other");
        Fixtures.string(biz, 2, "fallback");
        biz.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        Method businessMethod = proxyMethod("Lo/Biz;", "pick", List.of("I"), "Ljava/lang/String;", biz.getMethodImplementation());

        var mainB = new MethodImplementationBuilder(2);
        Fixtures.integer(mainB, 0, 0);
        mainB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0,
                new ImmutableMethodReference("Lo/Biz;", "pick", List.of("I"), "Ljava/lang/String;")));
        mainB.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        mainB.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        Method mainCaller = proxyMethod("Lo/Main;", "entry", List.of(), "Ljava/lang/String;", mainB.getMethodImplementation());

        DexFile bizDex = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                new ImmutableClassDef(holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null,
                        Set.of(), List.of(pubField), List.of(pureClinit, pubDecode)),
                proxyClass("Lo/Biz;", List.of(businessMethod)),
                proxyClass("Lo/Main;", List.of(mainCaller))));
        var bizRes = new DexEngine(List.of(new PureStringDecryptTransformer(true, true)), 5).transform(bizDex);
        assertEquals(0, bizRes.failedMethods());
        DexContext bizCtx = new DexContext(bizRes.dex());
        assertTrue("Business method must never be deleted by strings.eval",
                bizCtx.methods().containsKey(Signatures.of(businessMethod)));
        assertEquals("Caller of business method must keep its call intact",
                1, staticInvokeCount(bizCtx.methods().get(Signatures.of(mainCaller))));
        assertEquals("Inner decryptor call inside business method should still be decrypted",
                List.of(plain, "fallback"), constStrings(bizCtx.methods().get(Signatures.of(businessMethod))));
        assertFalse("Real decryptor should still be pruned once all its calls are restored",
                bizCtx.methods().containsKey(Signatures.of(pubDecode)));
    }

    @Test public void multidexClosedWorldFinalizerPreservesCrossDexReferencesAndPrunesDeadTables() throws Exception {
        String holder = "Lo/Holder;";
        var chunksField = new ImmutableFieldReference(holder, "chunks", "[Ljava/lang/String;");
        var decodeRef = new ImmutableMethodReference(holder, "get", List.of("J"), "Ljava/lang/String;");
        int mask = 0x37;
        String plain = "CrossDexSecret";
        StringBuilder enc = new StringBuilder();
        for (int i = 0; i < plain.length(); i++) enc.append((char) (plain.charAt(i) ^ mask));
        long seed = (((long) mask) << 32) | plain.length();

        var cl = new MethodImplementationBuilder(3);
        Fixtures.integer(cl, 0, 1);
        cl.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[Ljava/lang/String;")));
        cl.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, chunksField));
        Fixtures.integer(cl, 1, 0);
        Fixtures.string(cl, 2, enc.toString());
        cl.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 2, 0, 1));
        cl.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method clinit = new ImmutableMethod(holder, "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(),
                cl.getMethodImplementation());

        var db = new MethodImplementationBuilder(10);
        Fixtures.integer(db, 2, 32);
        db.addInstruction(new BuilderInstruction23x(Opcode.USHR_LONG, 0, 8, 2));
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 2, 0));
        db.addInstruction(new BuilderInstruction12x(Opcode.LONG_TO_INT, 3, 8));
        db.addInstruction(new BuilderInstruction22s(Opcode.AND_INT_LIT16, 3, 3, 0x0fff));
        db.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 4, 3, new ImmutableTypeReference("[C")));
        db.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 5, chunksField));
        Fixtures.integer(db, 6, 0);
        db.addInstruction(new BuilderInstruction23x(Opcode.AGET_OBJECT, 5, 5, 6));
        db.addLabel("loop");
        db.addInstruction(new BuilderInstruction22t(Opcode.IF_GE, 6, 3, bLabel(db, "done")));
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 5, 6, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "charAt", List.of("I"), "C")));
        db.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 7));
        db.addInstruction(new BuilderInstruction23x(Opcode.XOR_INT, 7, 7, 2));
        db.addInstruction(new BuilderInstruction12x(Opcode.INT_TO_CHAR, 7, 7));
        db.addInstruction(new BuilderInstruction23x(Opcode.APUT_CHAR, 7, 4, 6));
        db.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 6, 6, 1));
        Fixtures.go(db, "loop");
        db.addLabel("done");
        db.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 7, new ImmutableTypeReference("Ljava/lang/String;")));
        db.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 7, 4, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/String;", "<init>", List.of("[C"), "V")));
        db.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 7));
        var longParam = List.of(new ImmutableMethodParameter("J", Set.of(), null));
        Method decode = new ImmutableMethod(holder, "get", longParam, "Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue(), Set.of(), Set.of(),
                db.getMethodImplementation());
        Field chunksDef = new ImmutableField(holder, "chunks", "[Ljava/lang/String;",
                AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of());

        var constCall = new MethodImplementationBuilder(3);
        constCall.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, seed));
        constCall.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, decodeRef));
        constCall.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        constCall.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        Method primaryCaller = proxyMethod("Lo/Primary;", "read", List.of(), "Ljava/lang/String;", constCall.getMethodImplementation());
        DexFile dex1 = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                new ImmutableClassDef(holder, AccessFlags.PUBLIC.getValue(), "Ljava/lang/Object;", List.of(), null,
                        Set.of(), List.of(chunksDef), List.of(clinit, decode)),
                proxyClass("Lo/Primary;", List.of(primaryCaller))));

        var closedEval = List.of(new TransformerSpec("strings.eval",
                new TransformerOptions(Map.of("removeDecryptedCalls", true, "assumeClosedWorld", true))));
        var runner = new DeobfuscationRunner(new Deobfuscator(TransformerRegistry.discover()));

        // A. Unfolded dynamic-seed call in classes2.dex must preserve decryptor, chunks, and <clinit> in classes.dex.
        var dynB = new MethodImplementationBuilder(3);
        dynB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, decodeRef));
        dynB.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        dynB.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        DexFile dex2LiveCall = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                proxyClass("Lsec/Use;", List.of(proxyMethod("Lsec/Use;", "dyn", List.of("J"), "Ljava/lang/String;", dynB.getMethodImplementation())))));
        Path apkLive = buildMultidexApk("live-call.apk", dex1, dex2LiveCall);
        Path outLive = directory.getRoot().toPath().resolve("live-call.out.apk");
        runner.runInput(new RunConfiguration(apkLive, outLive, null, false, 10, closedEval));
        try (ApkArchive out = new ApkArchive(outLive)) {
            DexContext ctx = new DexContext(out.combined());
            assertEquals(List.of(plain), constStrings(ctx.methods().get(Signatures.of(primaryCaller))));
            assertTrue("Cross-DEX unfolded call must retain decryptor", ctx.methods().containsKey(Signatures.of(decode)));
            assertTrue("Cross-DEX unfolded call must retain chunk table", ctx.fields().containsKey(Signatures.of(chunksDef)));
            assertTrue("Cross-DEX unfolded call must retain <clinit>", ctx.methods().containsKey(Signatures.of(clinit)));
        }

        // B. Reflective field lookup on "chunks" in classes2.dex must preserve chunks and <clinit> even when get(J) is pruned.
        var reflB = new MethodImplementationBuilder(3);
        reflB.addInstruction(new BuilderInstruction21c(Opcode.CONST_CLASS, 0, new ImmutableTypeReference(holder)));
        Fixtures.string(reflB, 1, "chunks");
        reflB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 0, 1, 0, 0, 0,
                new ImmutableMethodReference("Ljava/lang/Class;", "getDeclaredField", List.of("Ljava/lang/String;"), "Ljava/lang/reflect/Field;")));
        reflB.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        reflB.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 2));
        DexFile dex2ReflField = new ImmutableDexFile(Opcodes.forApi(28), List.of(
                proxyClass("Lsec/Refl;", List.of(proxyMethod("Lsec/Refl;", "field", List.of(), "Ljava/lang/reflect/Field;", reflB.getMethodImplementation())))));
        Path apkRefl = buildMultidexApk("refl-field.apk", dex1, dex2ReflField);
        Path outRefl = directory.getRoot().toPath().resolve("refl-field.out.apk");
        runner.runInput(new RunConfiguration(apkRefl, outRefl, null, false, 10, closedEval));
        try (ApkArchive out = new ApkArchive(outRefl)) {
            DexContext ctx = new DexContext(out.combined());
            assertFalse("Unreferenced decryptor can be pruned", ctx.methods().containsKey(Signatures.of(decode)));
            assertTrue("Cross-DEX reflective getDeclaredField must retain chunk table", ctx.fields().containsKey(Signatures.of(chunksDef)));
            assertTrue("Cross-DEX reflective getDeclaredField must retain <clinit>", ctx.methods().containsKey(Signatures.of(clinit)));
        }

        // C. Cross-DEX constant call in classes2.dex is decrypted AND unreferenced decryptor/table/<clinit> are pruned.
        Method secConstCaller = proxyMethod("Lsec/Const;", "read", List.of(), "Ljava/lang/String;", constCall.getMethodImplementation());
        DexFile dex2Const = new ImmutableDexFile(Opcodes.forApi(28), List.of(proxyClass("Lsec/Const;", List.of(secConstCaller))));
        Path apkPrune = buildMultidexApk("prune-all.apk", dex1, dex2Const);
        Path outPrune = directory.getRoot().toPath().resolve("prune-all.out.apk");
        runner.runInput(new RunConfiguration(apkPrune, outPrune, null, false, 10, closedEval));
        try (ApkArchive out = new ApkArchive(outPrune)) {
            assertEquals("classes.dex", out.classOwners().get(holder));
            assertEquals("classes2.dex", out.classOwners().get("Lsec/Const;"));
            DexContext ctx = new DexContext(out.combined());
            assertEquals(List.of(plain), constStrings(ctx.methods().get(Signatures.of(primaryCaller))));
            assertEquals(List.of(plain), constStrings(ctx.methods().get(Signatures.of(secConstCaller))));
            assertFalse(ctx.methods().containsKey(Signatures.of(decode)));
            assertFalse(ctx.fields().containsKey(Signatures.of(chunksDef)));
            assertFalse(ctx.methods().containsKey(Signatures.of(clinit)));
        }
        Path outPrune2 = directory.getRoot().toPath().resolve("prune-all.pass2.apk");
        var pass2 = runner.runInput(new RunConfiguration(outPrune, outPrune2, null, false, 10, closedEval));
        assertEquals(0, pass2.result().changedMethods());
        assertEquals(0, pass2.result().dexEdits());
    }

    private Path buildMultidexApk(String name, DexFile dex1, DexFile dex2) throws IOException {
        Path d1 = directory.newFolder().toPath().resolve("classes.dex");
        Path d2 = directory.newFolder().toPath().resolve("classes2.dex");
        DexFiles.write(d1, dex1);
        DexFiles.write(d2, dex2);
        Path apk = directory.getRoot().toPath().resolve(name);
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(apk))) {
            zip.putNextEntry(new ZipEntry("AndroidManifest.xml"));
            zip.write(new byte[] {3, 0, 8, 0});
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("classes.dex"));
            zip.write(Files.readAllBytes(d1));
            zip.closeEntry();
            zip.putNextEntry(new ZipEntry("classes2.dex"));
            zip.write(Files.readAllBytes(d2));
            zip.closeEntry();
        }
        return apk;
    }

    private static org.jf.dexlib2.builder.Label bLabel(MethodImplementationBuilder b, String name) {
        return b.getLabel(name);
    }

    private static Method evalCaller(String name, MethodReference target, byte[] data, byte[] key, boolean keepArgLive) {
        var b = new MethodImplementationBuilder(5);
        Fixtures.integer(b, 0, data.length);
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 1, 0, new ImmutableTypeReference("[B")));
        b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 1, b.getLabel("d")));
        Fixtures.integer(b, 0, key.length);
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 0, new ImmutableTypeReference("[B")));
        b.addInstruction(new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 2, b.getLabel("k")));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 1, 2, 0, 0, 0, target));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 3));
        if (keepArgLive) {
            b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 4, 1));
            b.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 4, b.getLabel("ret")));
            Fixtures.string(b, 3, "empty");
            b.addLabel("ret");
        }
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 3));
        b.addLabel("d");
        List<Number> dl = new ArrayList<>(); for (byte x : data) dl.add(x);
        b.addInstruction(new BuilderArrayPayload(1, dl));
        b.addLabel("k");
        List<Number> kl = new ArrayList<>(); for (byte x : key) kl.add(x);
        b.addInstruction(new BuilderArrayPayload(1, kl));
        return proxyMethod("Lsample/Caller;", name, List.of(), "Ljava/lang/String;", b.getMethodImplementation());
    }

    private static List<String> constStrings(Method method) {
        List<String> out = new ArrayList<>();
        for (var i : method.getImplementation().getInstructions()) {
            if ((i.getOpcode() == Opcode.CONST_STRING || i.getOpcode() == Opcode.CONST_STRING_JUMBO)
                    && i instanceof ReferenceInstruction r && r.getReference() instanceof StringReference s) {
                out.add(s.getString());
            }
        }
        return out;
    }

    private static int staticInvokeCount(Method method) {
        int count = 0;
        for (var i : method.getImplementation().getInstructions()) {
            if (CodeGraph.isStaticInvoke(i.getOpcode())) count++;
        }
        return count;
    }
}
