package me.naptila.deobfuscator.transformers.np.reflection;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.DexEngine;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.Edits;
import me.naptila.deobfuscator.dex.LibraryTypes;
import me.naptila.deobfuscator.dex.MemberResolver;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.dex.Signatures;
import org.jf.dexlib2.AccessFlags;
import org.jf.dexlib2.AnnotationVisibility;
import org.jf.dexlib2.MethodHandleType;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.Opcodes;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.SwitchLabelElement;
import org.jf.dexlib2.builder.instruction.BuilderInstruction10x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11n;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21s;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction23x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction30t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction32x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction3rc;
import org.jf.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import org.jf.dexlib2.iface.Annotation;
import org.jf.dexlib2.iface.ClassDef;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Field;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.iface.instruction.NarrowLiteralInstruction;
import org.jf.dexlib2.iface.instruction.OneRegisterInstruction;
import org.jf.dexlib2.iface.instruction.ReferenceInstruction;
import org.jf.dexlib2.iface.instruction.RegisterRangeInstruction;
import org.jf.dexlib2.iface.instruction.ThreeRegisterInstruction;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;
import org.jf.dexlib2.iface.reference.StringReference;
import org.jf.dexlib2.immutable.ImmutableAnnotation;
import org.jf.dexlib2.immutable.ImmutableAnnotationElement;
import org.jf.dexlib2.immutable.ImmutableClassDef;
import org.jf.dexlib2.immutable.ImmutableDexFile;
import org.jf.dexlib2.immutable.ImmutableField;
import org.jf.dexlib2.immutable.ImmutableMethod;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.reference.ImmutableFieldReference;
import org.jf.dexlib2.immutable.reference.ImmutableMethodHandleReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.jf.dexlib2.immutable.value.ImmutableFieldEncodedValue;
import org.junit.Before;
import org.junit.Test;

import static org.junit.Assert.*;

/** In-memory unit tests for NP reflection model, direct call/field lowering, string content analysis, private string fields, and reachability. */
public class NpReflectionTest {
    private static final String OBJ = ReflectionModel.OBJECT;
    private static final String STR = ReflectionModel.STRING;
    private static final String CACHE_OWNER = "Lprobe/ReflectCache;";
    private static final String TARGET_OWNER = "Lprobe/Targets;";
    private static final int PUBLIC_STATIC = AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue();
    private static final int PRIVATE_STATIC = AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue();
    private static final int MASK = 0x1234;
    private static final int ALLOC_STRING_ID = 101;
    private static final int INTERNED_STRING_ID = 102;
    private static final int METHOD_ID = 201;
    private static final int FIELD_ID = 301;

    private DexFile input;
    private DexContext dex;
    private ReflectionModel model;
    private MemberResolver resolver;

    private static Method staticMethod(String owner, String name, List<String> params, String ret, MethodImplementationBuilder b) {
        return new ImmutableMethod(
                owner, name,
                params.stream().map(t -> new ImmutableMethodParameter(t, Set.of(), null)).toList(),
                ret, PUBLIC_STATIC, Set.of(), Set.of(), b.getMethodImplementation());
    }

    private static DexFile buildSyntheticReflectionDex() {
        var cacheFieldRef = new ImmutableFieldReference(CACHE_OWNER, "cacheMap", "Ljava/util/Map;");
        var getRef = ReflectionCode.ref(CACHE_OWNER, "cache", List.of("I"), OBJ);
        var putRef = ReflectionCode.ref(CACHE_OWNER, "cache", List.of("I", OBJ), "V");
        var resolveMethodRef = ReflectionCode.ref(CACHE_OWNER, "resolveMethod", List.of(STR, STR, STR, "[Ljava/lang/String;"), OBJ);
        var resolveFieldRef = ReflectionCode.ref(CACHE_OWNER, "resolveField", List.of(STR, STR, STR), OBJ);
        var tailStrRef = ReflectionCode.ref(CACHE_OWNER, "tailStr", List.of(OBJ), OBJ);
        var tailMethodRef = ReflectionCode.ref(CACHE_OWNER, "tailMethod", List.of(OBJ, OBJ, "[Ljava/lang/Object;"), OBJ);
        var tailFieldRef = ReflectionCode.ref(CACHE_OWNER, "tailField", List.of(OBJ, OBJ), OBJ);

        // <clinit>: cacheMap = new HashMap<>()
        var clinit = new MethodImplementationBuilder(1);
        clinit.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference("Ljava/util/HashMap;")));
        clinit.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 0, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/util/HashMap;", "<init>", List.of(), "V")));
        clinit.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, cacheFieldRef));
        clinit.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));

        // cache(int id) -> Object
        var cacheGet = new MethodImplementationBuilder(3); // locals r0, r1; param r2=id
        cacheGet.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 0, cacheFieldRef));
        cacheGet.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Integer;", "valueOf", List.of("I"), "Ljava/lang/Integer;")));
        cacheGet.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        cacheGet.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_INTERFACE, 2, 0, 1, 0, 0, 0,
                ReflectionCode.ref("Ljava/util/Map;", "get", List.of(OBJ), OBJ)));
        cacheGet.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        cacheGet.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));

        // cache(int id, Object val) -> void
        var cachePut = new MethodImplementationBuilder(4); // locals r0, r1; params r2=id, r3=val
        cachePut.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 0, cacheFieldRef));
        cachePut.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Integer;", "valueOf", List.of("I"), "Ljava/lang/Integer;")));
        cachePut.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        cachePut.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_INTERFACE, 3, 0, 1, 3, 0, 0,
                ReflectionCode.ref("Ljava/util/Map;", "put", List.of(OBJ, OBJ), OBJ)));
        cachePut.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));

        // Stub runtime helpers (resolveMethod, resolveField, tailStr, tailMethod, tailField)
        var stubRet = new MethodImplementationBuilder(4);
        stubRet.addInstruction(new BuilderInstruction11n(Opcode.CONST_4, 0, 0));
        stubRet.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));

        var stubFieldTail = new MethodImplementationBuilder(3);
        stubFieldTail.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 2, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/reflect/Field;", "get", List.of(OBJ), OBJ)));
        stubFieldTail.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        stubFieldTail.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));

        var stubMethodTail = new MethodImplementationBuilder(4);
        stubMethodTail.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 3, 1, 2, 3, 0, 0,
                ReflectionCode.ref("Ljava/lang/reflect/Method;", "invoke", List.of(OBJ, "[Ljava/lang/Object;"), OBJ)));
        stubMethodTail.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        stubMethodTail.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));

        var stubStrTail = new MethodImplementationBuilder(2);
        stubStrTail.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));

        // 1. String dispatcher: dispatchString(I)Ljava/lang/Object;
        // locals r0..r4, param r5=id
        var ds = new MethodImplementationBuilder(6);
        ds.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 5, 0, 0, 0, 0, getRef));
        ds.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        ds.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 0, ds.getLabel("tail")));
        ds.addInstruction(Edits.constant(1, MASK));
        ds.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 1, 5));
        ds.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 1, ds.getLabel("payload")));
        ds.addLabel("put");
        ds.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 5, 0, 0, 0, 0, putRef));
        ds.addLabel("tail");
        ds.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, tailStrRef));
        ds.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        ds.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        // Case ALLOC_STRING_ID: new String(new byte[]{'h','i'})
        ds.addLabel("caseAlloc");
        byte[] hi = "hi".getBytes(StandardCharsets.UTF_8);
        ds.addInstruction(Edits.constant(2, hi.length));
        ds.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 2, new ImmutableTypeReference("[B")));
        for (int i = 0; i < hi.length; i++) {
            ds.addInstruction(Edits.constant(3, i));
            ds.addInstruction(Edits.constant(4, (int) hi[i]));
            ds.addInstruction(new BuilderInstruction23x(Opcode.APUT_BYTE, 4, 2, 3));
        }
        ds.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 0, new ImmutableTypeReference(STR)));
        ds.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 2, 0, 2, 0, 0, 0,
                ReflectionCode.ref(STR, "<init>", List.of("[B"), "V")));
        ds.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, ds.getLabel("put")));
        // Case INTERNED_STRING_ID: "interned"
        ds.addLabel("caseIntern");
        ds.addInstruction(Edits.constant(0, "interned"));
        ds.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, ds.getLabel("put")));
        ds.addLabel("payload");
        List<SwitchLabelElement> strCases = new ArrayList<>(List.of(
                new SwitchLabelElement(ALLOC_STRING_ID ^ MASK, ds.getLabel("caseAlloc")),
                new SwitchLabelElement(INTERNED_STRING_ID ^ MASK, ds.getLabel("caseIntern"))));
        strCases.sort((a, b) -> Integer.compare(a.key, b.key));
        ds.addInstruction(new BuilderSparseSwitchPayload(strCases));

        // 2. Method dispatcher: dispatchMethod(ILjava/lang/Object;[Ljava/lang/Object;)Ljava/lang/Object;
        // locals r0..r5; params r6=id, r7=recv, r8=args
        var dm = new MethodImplementationBuilder(9);
        dm.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 6, 0, 0, 0, 0, getRef));
        dm.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        dm.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 0, dm.getLabel("tail")));
        dm.addInstruction(Edits.constant(1, MASK));
        dm.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 1, 6));
        dm.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 1, dm.getLabel("payload")));
        dm.addLabel("put");
        dm.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 6, 0, 0, 0, 0, putRef));
        dm.addLabel("tail");
        dm.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 0, 7, 8, 0, 0, tailMethodRef));
        dm.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        dm.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        dm.addLabel("caseMethod");
        dm.addInstruction(Edits.constant(2, "probe.Targets"));
        dm.addInstruction(Edits.constant(3, "shiftLong"));
        dm.addInstruction(Edits.constant(4, "long"));
        dm.addInstruction(Edits.constant(5, 2));
        dm.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 5, 5, new ImmutableTypeReference("[Ljava/lang/String;")));
        dm.addInstruction(Edits.constant(0, 0));
        dm.addInstruction(Edits.constant(1, "long"));
        dm.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 1, 5, 0));
        dm.addInstruction(Edits.constant(0, 1));
        dm.addInstruction(Edits.constant(1, "int"));
        dm.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 1, 5, 0));
        dm.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 4, 2, 3, 4, 5, 0, resolveMethodRef));
        dm.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        dm.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, dm.getLabel("put")));
        dm.addLabel("payload");
        dm.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement(METHOD_ID ^ MASK, dm.getLabel("caseMethod")))));

        // 3. Field dispatcher: dispatchField(ILjava/lang/Object;)Ljava/lang/Object;
        // locals r0..r4; params r5=id, r6=recv
        var df = new MethodImplementationBuilder(7);
        df.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 5, 0, 0, 0, 0, getRef));
        df.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        df.addInstruction(new BuilderInstruction21t(Opcode.IF_NEZ, 0, df.getLabel("tail")));
        df.addInstruction(Edits.constant(1, MASK));
        df.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 1, 5));
        df.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 1, df.getLabel("payload")));
        df.addLabel("put");
        df.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 5, 0, 0, 0, 0, putRef));
        df.addLabel("tail");
        df.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 6, 0, 0, 0, tailFieldRef));
        df.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        df.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        df.addLabel("caseField");
        df.addInstruction(Edits.constant(2, "probe.Targets"));
        df.addInstruction(Edits.constant(3, "tag"));
        df.addInstruction(Edits.constant(4, "java.lang.String"));
        df.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 2, 3, 4, 0, 0, resolveFieldRef));
        df.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        df.addInstruction(new BuilderInstruction30t(Opcode.GOTO_32, df.getLabel("put")));
        df.addLabel("payload");
        df.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement(FIELD_ID ^ MASK, df.getLabel("caseField")))));

        // Target class Lprobe/Targets;
        var shift = new MethodImplementationBuilder(3); // params r0-r1=long, r2=int
        shift.addInstruction(new BuilderInstruction23x(Opcode.SHL_LONG, 0, 0, 2));
        shift.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        ClassDef targetCls = new ImmutableClassDef(
                TARGET_OWNER, AccessFlags.PUBLIC.getValue(), OBJ, List.of(), null, Set.of(),
                List.of(new ImmutableField(TARGET_OWNER, "tag", STR, PUBLIC_STATIC, null, Set.of(), Set.of())),
                List.of(staticMethod(TARGET_OWNER, "shiftLong", List.of("J", "I"), "J", shift)));

        Field cacheField = new ImmutableField(CACHE_OWNER, "cacheMap", "Ljava/util/Map;", PRIVATE_STATIC, null, Set.of(), Set.of());
        ClassDef cacheCls = new ImmutableClassDef(
                CACHE_OWNER, AccessFlags.PUBLIC.getValue(), OBJ, List.of(), null, Set.of(),
                List.of(cacheField),
                List.of(
                        new ImmutableMethod(CACHE_OWNER, "<clinit>", List.of(), "V",
                                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(),
                                Set.of(), Set.of(), clinit.getMethodImplementation()),
                        staticMethod(CACHE_OWNER, "cache", List.of("I"), OBJ, cacheGet),
                        staticMethod(CACHE_OWNER, "cache", List.of("I", OBJ), "V", cachePut),
                        staticMethod(CACHE_OWNER, "resolveMethod", List.of(STR, STR, STR, "[Ljava/lang/String;"), OBJ, stubRet),
                        staticMethod(CACHE_OWNER, "resolveField", List.of(STR, STR, STR), OBJ, stubRet),
                        staticMethod(CACHE_OWNER, "tailStr", List.of(OBJ), OBJ, stubStrTail),
                        staticMethod(CACHE_OWNER, "tailMethod", List.of(OBJ, OBJ, "[Ljava/lang/Object;"), OBJ, stubMethodTail),
                        staticMethod(CACHE_OWNER, "tailField", List.of(OBJ, OBJ), OBJ, stubFieldTail),
                        staticMethod(CACHE_OWNER, "dispatchString", List.of("I"), OBJ, ds),
                        staticMethod(CACHE_OWNER, "dispatchMethod", List.of("I", OBJ, "[Ljava/lang/Object;"), OBJ, dm),
                        staticMethod(CACHE_OWNER, "dispatchField", List.of("I", OBJ), OBJ, df)));

        return new ImmutableDexFile(Opcodes.forApi(28), List.of(cacheCls, targetCls));
    }

    @Before
    public void setUp() {
        input = buildSyntheticReflectionDex();
        dex = new DexContext(input);
        model = new ReflectionModel(dex);
        resolver = new MemberResolver(dex, new LibraryTypes(List.of()));
    }

    private ReflectionModel.Entry allocStringEntry() {
        return model.dispatchers.values().stream().flatMap(m -> m.values().stream())
                .filter(e -> e.target().text() != null && !e.target().interned()).findFirst().orElseThrow();
    }

    private ReflectionModel.Entry methodEntry() {
        return model.dispatchers.values().stream().flatMap(m -> m.values().stream())
                .filter(e -> e.target().member() instanceof MethodReference).findFirst().orElseThrow();
    }

    // --- ReflectionModel, ReflectionCode, Reachability & Linking ---

    @Test
    public void mapsAllThreeDispatcherShapesAndRequiresExplicitOptIn() {
        assertEquals(3, model.dispatchers.size());
        var entries = model.dispatchers.values().stream().flatMap(m -> m.values().stream()).toList();
        assertEquals(4, entries.size());
        assertEquals(2, entries.stream().filter(e -> e.target().text() != null).count());
        assertEquals(1, entries.stream().filter(e -> e.target().member() instanceof MethodReference).count());
        assertEquals(1, entries.stream().filter(e -> e.target().member() instanceof FieldReference).count());

        // Disabled by default without assumeStandardRuntime=true
        var result = new DexEngine(List.of(new ReflectionTransformer()), 3).transform(input);
        assertEquals(0, result.changedMethods());
        assertEquals(0, result.dexEdits());
    }

    @Test
    public void allocatedStringsRetainCacheHighRegistersLinkAndEscapedCacheDisablesOwner() {
        var entry = allocStringEntry();
        var method = ReflectionCode.string("probe", entry);
        var g = new CodeGraph(method.getImplementation());
        assertEquals(entry.id(), ((NarrowLiteralInstruction) g.at(0)).getNarrowLiteral());
        assertEquals(Signatures.of(entry.get()), Signatures.of(ReflectionModel.methodRef(g.at(1))));
        assertEquals(Opcode.IF_NEZ, g.at(3).getOpcode());
        assertEquals(Opcode.NEW_INSTANCE, g.at(5).getOpcode());
        assertEquals(Signatures.of(entry.put()), Signatures.of(ReflectionModel.methodRef(g.at(8))));

        // High-register caller
        var b = new MethodImplementationBuilder(342);
        b.addInstruction(Edits.constant(0, entry.id()));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, entry.dispatcher()));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method caller = new ImmutableMethod("Lprobe/Caller;", "large", List.of(), OBJ, 9, Set.of(), Set.of(), b.getMethodImplementation());
        var transformer = new ReflectionTransformer(List.of(), true);
        transformer.prepare(dex);
        var context = new MethodContext(dex, caller);
        transformer.run(context);
        assertEquals(342, context.code().getRegisterCount());
        boolean literal = false, cache = false;
        for (var insn : context.code().getInstructions()) {
            if (insn instanceof ReferenceInstruction r) {
                if (r.getReference() instanceof StringReference text && text.getString().equals("hi")) literal = true;
                if (r.getReference() instanceof MethodReference m && m.getName().equals("np$resolved$string")) cache = true;
            }
        }
        assertTrue(literal);
        assertTrue(cache);

        // Escaped cache disables every dispatcher in its owner
        Method getter = dex.methods().get(Signatures.of(entry.get()));
        FieldReference cacheField = (FieldReference) ((ReferenceInstruction) getter.getImplementation().getInstructions().iterator().next()).getReference();
        var lb = new MethodImplementationBuilder(1);
        lb.addInstruction(new BuilderInstruction21c(Opcode.SGET_OBJECT, 0, cacheField));
        lb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method leak = staticMethod(CACHE_OWNER, "leak", List.of(), "Ljava/util/Map;", lb);
        List<ClassDef> mutated = new ArrayList<>();
        for (ClassDef cls : input.getClasses()) {
            if (!cls.getType().equals(CACHE_OWNER)) { mutated.add(cls); continue; }
            List<Method> methods = new ArrayList<>();
            cls.getMethods().forEach(methods::add);
            methods.add(leak);
            mutated.add(new ImmutableClassDef(CACHE_OWNER, cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(),
                    cls.getSourceFile(), cls.getAnnotations(), cls.getFields(), methods));
        }
        assertTrue(new ReflectionModel(new DexContext(new ImmutableDexFile(input.getOpcodes(), mutated))).dispatchers.isEmpty());
    }

    @Test
    public void typedAdapterFallbackDormantReachabilityAndRollbackIsolation() {
        var mEntry = methodEntry();
        var resolved = resolver.resolve(mEntry.target().member());
        var adapter = ReflectionCode.member("Lprobe/Calls;", "shift", mEntry, resolved);
        var g = new CodeGraph(adapter.getImplementation());
        boolean target = false, fallback = false;
        for (int i = 0; i < g.size(); i++) {
            if (g.at(i) instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
                if (Signatures.of(m).equals(Signatures.of((MethodReference) mEntry.target().member()))) {
                    target = true;
                    assertTrue(g.protection(i).isEmpty());
                    assertEquals(3, ((RegisterRangeInstruction) g.at(i)).getRegisterCount());
                }
                if (Signatures.of(m).equals(Signatures.of(mEntry.dispatcher()))) fallback = true;
            }
        }
        assertTrue(target);
        assertTrue(fallback);

        // Dormant sibling becomes active when called or runtime-annotated
        Method template = dex.methods().get(CACHE_OWNER + "->tailField(" + OBJ + OBJ + ")" + OBJ);
        Method dormant = new ImmutableMethod(CACHE_OWNER, "unusedSibling", template.getParameters(), template.getReturnType(),
                template.getAccessFlags(), Set.of(), Set.of(), template.getImplementation());
        List<ClassDef> withDormant = new ArrayList<>();
        for (ClassDef cls : input.getClasses()) {
            List<Method> ms = new ArrayList<>();
            cls.getMethods().forEach(ms::add);
            if (cls.getType().equals(CACHE_OWNER)) ms.add(dormant);
            withDormant.add(new ImmutableClassDef(cls.getType(), cls.getAccessFlags(), cls.getSuperclass(), cls.getInterfaces(),
                    cls.getSourceFile(), cls.getAnnotations(), cls.getFields(), ms));
        }
        DexContext scenario = new DexContext(new ImmutableDexFile(input.getOpcodes(), withDormant));
        assertTrue(ReflectionReachability.dormant(scenario, scenario, model).contains(Signatures.of(dormant)));

        var callB = new MethodImplementationBuilder(2);
        callB.addInstruction(Edits.constant(0, 0));
        callB.addInstruction(Edits.constant(1, 0));
        callB.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 1, 0, 0, 0, dormant));
        callB.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method caller = staticMethod("Lprobe/RuntimeCaller;", "observe", List.of(), "V", callB);
        List<ClassDef> withCaller = new ArrayList<>(withDormant);
        withCaller.add(new ImmutableClassDef(caller.getDefiningClass(), 1, OBJ, List.of(), null, Set.of(), List.of(), List.of(caller)));
        assertFalse(ReflectionReachability.dormant(scenario, new DexContext(new ImmutableDexFile(input.getOpcodes(), withCaller)), model)
                .contains(Signatures.of(dormant)));

        // Unknown IDs retained & known strings linked despite unrelated rollback
        var sEntry = allocStringEntry();
        var kb = new MethodImplementationBuilder(1);
        kb.addInstruction(Edits.constant(0, sEntry.id()));
        kb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, sEntry.dispatcher()));
        kb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        kb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method known = staticMethod("Lprobe/Caller;", "known", List.of(), OBJ, kb);
        var bb = new MethodImplementationBuilder(1);
        bb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method broken = staticMethod("Lprobe/Caller;", "broken", List.of(), "V", bb);
        var ub = new MethodImplementationBuilder(1);
        ub.addInstruction(Edits.constant(0, Integer.MIN_VALUE));
        ub.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 0, 0, 0, 0, 0, sEntry.dispatcher()));
        ub.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method unknown = staticMethod("Lprobe/Caller;", "unknown", List.of(), "V", ub);
        List<ClassDef> linkClasses = new ArrayList<>(input.getClasses());
        linkClasses.add(new ImmutableClassDef("Lprobe/Caller;", 1, OBJ, List.of(), null, Set.of(), List.of(), List.of(known, broken, unknown)));
        DexPass fail = new DexPass() {
            @Override public String id() { return "test.fail"; }
            @Override public PassResult run(MethodContext m) {
                if (m.original().getName().equals("broken")) throw new IllegalStateException("test");
                return PassResult.unchanged();
            }
        };
        var out = new DexEngine(List.of(new ReflectionTransformer(List.of(), true), fail), 4)
                .transform(new ImmutableDexFile(input.getOpcodes(), linkClasses));
        assertEquals(1, out.failedMethods());
        DexContext resDex = new DexContext(out.dex());
        MethodReference linked = null;
        for (var insn : resDex.methods().get(Signatures.of(known)).getImplementation().getInstructions()) {
            if (insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m && m.getName().startsWith("np$resolved$")) {
                linked = m;
            }
        }
        assertNotNull(linked);
        assertNotNull(resDex.methods().get(Signatures.of(linked)));
        var second = new DexEngine(List.of(new ReflectionTransformer(List.of(), true)), 4).transform(out.dex());
        assertEquals(0, second.changedMethods());
        assertEquals(0, second.dexEdits());

        // Linked synthetic np$resolved$ adapters must also stay untouched by np.cleanup on a second run.
        List<ClassDef> withNpHelper = new ArrayList<>(out.dex().getClasses());
        withNpHelper.add(me.naptila.deobfuscator.NpSynthetic.helperClass());
        var secondWithCleanup = new DexEngine(
                List.of(new ReflectionTransformer(List.of(), true), new me.naptila.deobfuscator.transformers.np.NpCleanup()), 4)
                .transform(new ImmutableDexFile(input.getOpcodes(), withNpHelper));
        assertEquals(0, secondWithCleanup.changedMethods());
        assertEquals(0, secondWithCleanup.dexEdits());
    }

    // --- DirectReflectionCalls (methods & fields) ---

    private MethodContext directCaller(boolean escape, boolean handler, boolean wrongWrapper, boolean boxedResult, boolean discarded) {
        var entry = methodEntry();
        var b = new MethodImplementationBuilder(8);
        b.addInstruction(Edits.constant(3, 2));
        b.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 2, 3, new ImmutableTypeReference("[Ljava/lang/Object;")));
        b.addLabel("try");
        b.addInstruction(new BuilderInstruction21s(Opcode.CONST_WIDE_16, 4, -32));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, wrongWrapper ? 1 : 2, 4, 5, 0, 0, 0,
                ReflectionCode.ref(wrongWrapper ? "Ljava/lang/Integer;" : "Ljava/lang/Long;", "valueOf",
                        List.of(wrongWrapper ? "I" : "J"), wrongWrapper ? "Ljava/lang/Integer;" : "Ljava/lang/Long;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 6));
        b.addInstruction(Edits.constant(3, 0));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 6, 2, 3));
        b.addInstruction(Edits.constant(4, 5));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 4, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Integer;", "valueOf", List.of("I"), "Ljava/lang/Integer;")));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 6));
        b.addInstruction(Edits.constant(3, 1));
        b.addInstruction(new BuilderInstruction23x(Opcode.APUT_OBJECT, 6, 2, 3));
        b.addLabel("end");
        if (escape) {
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0,
                    ReflectionCode.ref("Lprobe/Calls;", "consume", List.of("[Ljava/lang/Object;"), "V")));
        }
        b.addInstruction(Edits.constant(0, entry.id()));
        b.addInstruction(Edits.constant(1, 0));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 0, 1, 2, 0, 0, entry.dispatcher()));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        if (boxedResult) {
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        } else {
            b.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 0, new ImmutableTypeReference("Ljava/lang/Long;")));
            b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                    ReflectionCode.ref("Ljava/lang/Long;", "longValue", List.of(), "J")));
            if (discarded) b.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
            else {
                b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
                b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            }
        }
        if (handler) {
            b.addLabel("handler");
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 0));
            b.addInstruction(new BuilderInstruction12x(Opcode.ARRAY_LENGTH, 0, 2));
            b.addInstruction(new BuilderInstruction21s(Opcode.CONST_WIDE_16, 0, 0));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
            b.addCatch("Ljava/lang/Exception;", b.getLabel("try"), b.getLabel("end"), b.getLabel("handler"));
        }
        Method m = new ImmutableMethod(TARGET_OWNER, "testDirect", List.of(), boxedResult ? OBJ : discarded ? "V" : "J", 9, Set.of(), Set.of(), b.getMethodImplementation());
        return new MethodContext(dex, m);
    }

    @Test
    public void directMethodCallsCapturesWideArgsAliasesAndEnforcesSafetyGuards() {
        var direct = new DirectReflectionCalls(model, resolver, (m, r, c) -> null);
        var ctx = directCaller(false, false, false, false, false);
        assertEquals(1, direct.run(ctx));
        ReflectionTransformer.cleanScaffolding(ctx);
        boolean target = false;
        for (var i : ctx.code().getInstructions()) {
            assertNotEquals(Opcode.NEW_ARRAY, i.getOpcode());
            assertNotEquals(Opcode.APUT_OBJECT, i.getOpcode());
            if (i instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
                assertNotEquals("valueOf", m.getName());
                assertNotEquals("longValue", m.getName());
                if (m.getName().equals("shiftLong")) {
                    target = true;
                    assertEquals(3, ((RegisterRangeInstruction) i).getRegisterCount());
                }
            }
        }
        assertTrue(target);

        // Array alias move before invoke & allocation moved out of low register
        var aliasCtx = directCaller(false, false, false, false, false);
        var entry = methodEntry();
        for (int n = 0; n < aliasCtx.code().getInstructions().size(); n++) {
            var insn = aliasCtx.code().getInstructions().get(n);
            if (insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m
                    && Signatures.of(m).equals(Signatures.of(entry.dispatcher()))) {
                aliasCtx.code().replaceInstruction(n, new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 0, 1, 7, 0, 0, entry.dispatcher()));
                aliasCtx.code().addInstruction(n, new BuilderInstruction32x(Opcode.MOVE_OBJECT_16, 7, 2));
                break;
            }
        }
        assertEquals(1, direct.run(aliasCtx));
        ReflectionTransformer.cleanScaffolding(aliasCtx);
        for (var i : aliasCtx.code().getInstructions()) assertNotEquals(Opcode.NEW_ARRAY, i.getOpcode());

        // Guards: escape, handler, numeric widening, boxed return retain dispatcher; unused unbox allowed
        assertEquals(0, direct.run(directCaller(true, false, false, false, false)));
        assertEquals(0, direct.run(directCaller(false, true, false, false, false)));
        assertEquals(0, direct.run(directCaller(false, false, true, false, false)));
        assertEquals(0, direct.run(directCaller(false, false, false, true, false)));
        assertEquals(1, direct.run(directCaller(false, false, false, false, true)));

        // Array assignability
        assertTrue(resolver.assignable("[Ljava/lang/String;", "[Ljava/lang/Object;"));
        assertTrue(resolver.assignable("[[I", "[Ljava/lang/Object;"));
        assertTrue(resolver.assignable("[I", "Ljava/lang/Cloneable;"));
        assertFalse(resolver.assignable("[I", "[J"));
        assertFalse(resolver.assignable("I", OBJ));
    }

    @Test
    public void directFieldAccessHandlesPrivateVolatileHighRegistersAndCrossClassBoundary() {
        FieldReference field = new ImmutableFieldReference("LOwner;", "value", "J");
        MethodReference getter = ReflectionCode.ref("LOwner;", "generated", List.of("LOwner;"), "J");
        Field f = new ImmutableField("LOwner;", "value", "J", AccessFlags.PRIVATE.getValue() | AccessFlags.VOLATILE.getValue(), null, Set.of(), Set.of());
        DexContext fDex = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(
                new ImmutableClassDef("LOwner;", 1, OBJ, List.of(), null, Set.of(), List.of(f), List.of()))));
        var fRes = new MemberResolver(fDex, new LibraryTypes(List.of()));

        for (boolean high : new boolean[] {false, true}) {
            var b = new MethodImplementationBuilder(high ? 22 : 3);
            b.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, high ? 21 : 2, 1, getter));
            b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, high ? 18 : 0));
            b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, high ? 18 : 0));
            var same = new MethodContext(fDex, staticMethod("LOwner;", "read", List.of("LOwner;"), "J", b));
            assertEquals(1, DirectReflectionCalls.fields(same, fRes, Map.of(Signatures.of(getter), field)));
            if (high) {
                assertEquals(Opcode.MOVE_OBJECT_16, same.graph().at(0).getOpcode());
                assertEquals(Opcode.IGET_WIDE, same.graph().at(1).getOpcode());
                assertEquals(18, ((OneRegisterInstruction) same.graph().at(2)).getRegisterA());
            } else {
                assertEquals(Opcode.IGET_WIDE, same.graph().at(0).getOpcode());
            }
            var other = new MethodContext(fDex, staticMethod("LOther;", "read", List.of("LOwner;"), "J", b));
            assertEquals(0, DirectReflectionCalls.fields(other, fRes, Map.of(Signatures.of(getter), field)));
            assertEquals(0, DirectReflectionCalls.fields(new MethodContext(fDex, staticMethod("LOwner;", "read", List.of("LOwner;"), "J", b)), fRes, Map.of()));
        }
    }

    // --- StringContentUses & PrivateStringFields ---

    private MethodImplementationBuilder cachedStringStart(MethodReference cacheRef) {
        var b = new MethodImplementationBuilder(6);
        b.addInstruction(Edits.constant(2, 1));
        b.addInstruction(Edits.constant(3, "abc"));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, cacheRef));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        return b;
    }

    @Test
    public void stringContentUsesAllowsPureContentAndRejectsIdentityEscapes() {
        MethodReference cacheRef = ReflectionCode.ref("LTest;", "cache", List.of("I", STR), STR);
        // Alias -> hashCode
        var b = cachedStringStart(cacheRef);
        b.addInstruction(new BuilderInstruction12x(Opcode.MOVE_OBJECT, 4, 0));
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 4, 0, 0, 0, 0, ReflectionCode.ref(STR, "hashCode", List.of(), "I")));
        b.addInstruction(Edits.constant(1, 0));
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        var ctx = new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, b));
        assertTrue(StringContentUses.onlyContent(ctx.graph(), new ReflectionTypes(ctx.original(), ctx.graph()), 3));
        assertEquals(1, ReflectionTransformer.cleanStrings(ctx, Map.of(Signatures.of(cacheRef), false)));
        // Helper provenance required
        assertEquals(0, ReflectionTransformer.cleanStrings(new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, b)), Map.of()));

        // StringBuilder.append and Log.e are content-only; TextView.setText, ==, monitor, return, sput, aput retain cache
        var sb = cachedStringStart(cacheRef);
        sb.addInstruction(new BuilderInstruction21c(Opcode.NEW_INSTANCE, 1, new ImmutableTypeReference("Ljava/lang/StringBuilder;")));
        sb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_DIRECT, 1, 1, 0, 0, 0, 0, ReflectionCode.ref("Ljava/lang/StringBuilder;", "<init>", List.of(), "V")));
        sb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 1, 0, 0, 0, 0, ReflectionCode.ref("Ljava/lang/StringBuilder;", "append", List.of(STR), "Ljava/lang/StringBuilder;")));
        sb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 1));
        sb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        var sbCtx = new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, sb));
        assertTrue(StringContentUses.onlyContent(sbCtx.graph(), new ReflectionTypes(sbCtx.original(), sbCtx.graph()), 3));

        var log = cachedStringStart(cacheRef);
        log.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 0, 3, 0, 0, 0, ReflectionCode.ref("Landroid/util/Log;", "e", List.of(STR, STR), "I")));
        log.addInstruction(Edits.constant(1, 0));
        log.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        var logCtx = new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, log));
        assertTrue(StringContentUses.onlyContent(logCtx.graph(), new ReflectionTypes(logCtx.original(), logCtx.graph()), 3));

        var tv = cachedStringStart(cacheRef);
        tv.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 2, 4, 0, 0, 0, 0, ReflectionCode.ref("Landroid/widget/TextView;", "setText", List.of("Ljava/lang/CharSequence;"), "V")));
        tv.addInstruction(Edits.constant(1, 0));
        tv.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 1));
        var tvCtx = new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, tv));
        assertFalse(StringContentUses.onlyContent(tvCtx.graph(), new ReflectionTypes(tvCtx.original(), tvCtx.graph()), 3));

        // Interned return vs allocated return
        var ret = cachedStringStart(cacheRef);
        ret.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        assertEquals(0, ReflectionTransformer.cleanStrings(new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, ret)), Map.of(Signatures.of(cacheRef), false)));
        assertEquals(1, ReflectionTransformer.cleanStrings(new MethodContext(staticMethod("LTest;", "caller", List.of(), OBJ, ret)), Map.of(Signatures.of(cacheRef), true)));
    }

    @Test
    public void privateStringFieldsFollowsSyntheticGettersAndBlocksEscapesAndReflection() {
        String owner = "LExample;";
        var field = new ImmutableFieldReference(owner, "status", STR);
        var gb = new MethodImplementationBuilder(4);
        gb.addInstruction(new BuilderInstruction32x(Opcode.MOVE_OBJECT_16, 1, 3));
        gb.addInstruction(new BuilderInstruction22c(Opcode.IGET_OBJECT, 0, 1, field));
        gb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method getter = new ImmutableMethod(owner, "access$100", List.of(new ImmutableMethodParameter(owner, Set.of(), null)),
                STR, AccessFlags.STATIC.getValue() | AccessFlags.SYNTHETIC.getValue(), Set.of(), Set.of(), gb.getMethodImplementation());

        var rb = new MethodImplementationBuilder(3);
        rb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 2, 0, 0, 0, 0, getter));
        rb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        rb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, ReflectionCode.ref(STR, "length", List.of(), "I")));
        rb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        rb.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        Method reader = staticMethod(owner, "read", List.of(owner), "I", rb);

        Field f = new ImmutableField(owner, "status", STR, AccessFlags.PRIVATE.getValue() | AccessFlags.VOLATILE.getValue(), null, Set.of(), Set.of());
        DexContext d = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(
                new ImmutableClassDef(owner, 1, OBJ, List.of(), null, Set.of(), List.of(f), List.of(getter, reader)))));
        assertEquals(Set.of(Signatures.of(field)), new PrivateStringFields(d, Set.of()).provenFields());

        // Encoded field annotation blocks proof
        Annotation ann = new ImmutableAnnotation(1, "LMetadata;", Set.of(new ImmutableAnnotationElement("field", new ImmutableFieldEncodedValue(field))));
        DexContext annotated = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(
                new ImmutableClassDef(owner, 1, OBJ, List.of(), null, Set.of(ann), List.of(f), List.of(getter, reader)))));
        assertTrue(new PrivateStringFields(annotated, Set.of()).provenFields().isEmpty());

        // MethodHandle on getter blocks proof
        var hb = new MethodImplementationBuilder(1);
        hb.addInstruction(new BuilderInstruction21c(Opcode.CONST_METHOD_HANDLE, 0, new ImmutableMethodHandleReference(MethodHandleType.INVOKE_STATIC, getter)));
        hb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method handle = staticMethod(owner, "handle", List.of(), "Ljava/lang/invoke/MethodHandle;", hb);
        DexContext handled = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(
                new ImmutableClassDef(owner, 1, OBJ, List.of(), null, Set.of(), List.of(f), List.of(getter, reader, handle)))));
        assertTrue(new PrivateStringFields(handled, Set.of()).provenFields().isEmpty());

        // Whole-DEX cleanup restores initializer while keeping field flags
        var ib = new MethodImplementationBuilder(6);
        ib.addInstruction(Edits.constant(2, 1));
        ib.addInstruction(Edits.constant(3, "starting"));
        var helper = ReflectionCode.ref("LCache;", "known", List.of("I", STR), STR);
        ib.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0, helper));
        ib.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        ib.addInstruction(new BuilderInstruction22c(Opcode.IPUT_OBJECT, 0, 5, field));
        ib.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method init = staticMethod(owner, "init", List.of(owner), "V", ib);
        DexContext cleanDex = new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(
                new ImmutableClassDef(owner, 1, OBJ, List.of(), null, Set.of(), List.of(f), List.of(init, getter, reader)))));
        var cleanRes = PrivateStringFields.clean(cleanDex.original(), cleanDex, new ReflectionModel(cleanDex), Map.of(Signatures.of(helper), false));
        assertEquals(1, cleanRes.edits());
        var outDex = new DexContext(cleanRes.dex());
        assertEquals(cleanDex.fields().get(Signatures.of(field)).getAccessFlags(), outDex.fields().get(Signatures.of(field)).getAccessFlags());
        for (var insn : outDex.methods().get(Signatures.of(init)).getImplementation().getInstructions()) {
            assertNotEquals(Opcode.INVOKE_STATIC, insn.getOpcode());
        }
    }

    @Test
    public void filledNewArrayDirectReflectionElidesAdaptersGuardsAmbiguousTypesAndEnablesStringEval() {
        var entry = methodEntry();
        // 1. Type-proven filled-new-array call (Long.valueOf + Integer.valueOf) -> scalarized directly, zero adapter
        var pb = new MethodImplementationBuilder(7);
        pb.addInstruction(new BuilderInstruction21s(Opcode.CONST_WIDE_16, 2, -32));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 2, 2, 3, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Long;", "valueOf", List.of("J"), "Ljava/lang/Long;")));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4));
        pb.addInstruction(Edits.constant(5, 5));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 1, 5, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Integer;", "valueOf", List.of("I"), "Ljava/lang/Integer;")));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 5));
        pb.addInstruction(new BuilderInstruction35c(Opcode.FILLED_NEW_ARRAY, 2, 4, 5, 0, 0, 0,
                new ImmutableTypeReference("[Ljava/lang/Object;")));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 4));
        pb.addInstruction(Edits.constant(0, entry.id()));
        pb.addInstruction(Edits.constant(1, 0));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 0, 1, 4, 0, 0, entry.dispatcher()));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        pb.addInstruction(new BuilderInstruction21c(Opcode.CHECK_CAST, 0, new ImmutableTypeReference("Ljava/lang/Long;")));
        pb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0,
                ReflectionCode.ref("Ljava/lang/Long;", "longValue", List.of(), "J")));
        pb.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_WIDE, 0));
        pb.addInstruction(new BuilderInstruction11x(Opcode.RETURN_WIDE, 0));
        Method directFilled = new ImmutableMethod(TARGET_OWNER, "directFilled", List.of(), "J", 9, Set.of(), Set.of(), pb.getMethodImplementation());

        // 2. Counterexample: filled-new-array with unboxed/ambiguous Object param -> retains guarded np$resolved$ adapter
        var ab = new MethodImplementationBuilder(5);
        ab.addInstruction(new BuilderInstruction35c(Opcode.FILLED_NEW_ARRAY, 2, 3, 4, 0, 0, 0,
                new ImmutableTypeReference("[Ljava/lang/Object;")));
        ab.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 2));
        ab.addInstruction(Edits.constant(0, entry.id()));
        ab.addInstruction(Edits.constant(1, 0));
        ab.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 3, 0, 1, 2, 0, 0, entry.dispatcher()));
        ab.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT_OBJECT, 0));
        ab.addInstruction(new BuilderInstruction11x(Opcode.RETURN_OBJECT, 0));
        Method ambigFilled = staticMethod(TARGET_OWNER, "ambigFilled", List.of(OBJ, OBJ), OBJ, ab);

        List<ClassDef> classes = new ArrayList<>();
        for (ClassDef c : input.getClasses()) {
            if (c.getType().equals(TARGET_OWNER)) {
                List<Method> ms = new ArrayList<>();
                c.getMethods().forEach(ms::add);
                ms.add(directFilled);
                ms.add(ambigFilled);
                classes.add(new ImmutableClassDef(c.getType(), c.getAccessFlags(), c.getSuperclass(), c.getInterfaces(),
                        c.getSourceFile(), c.getAnnotations(), c.getFields(), ms));
            } else {
                classes.add(c);
            }
        }
        DexFile testDex = new ImmutableDexFile(input.getOpcodes(), classes);
        var out = new DexEngine(List.of(new ReflectionTransformer(List.of(), true)), 5).transform(testDex);
        assertEquals(0, out.failedMethods());
        DexContext outCtx = new DexContext(out.dex());

        Method outDirect = outCtx.methods().get(Signatures.of(directFilled));
        boolean sawDirectTarget = false;
        for (var insn : outDirect.getImplementation().getInstructions()) {
            assertNotEquals(Opcode.FILLED_NEW_ARRAY, insn.getOpcode());
            if (insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m) {
                assertFalse("Direct call must not use fallback adapter", m.getName().startsWith("np$resolved$"));
                if (Signatures.of(m).equals(Signatures.of((MethodReference) entry.target().member()))) sawDirectTarget = true;
            }
        }
        assertTrue(sawDirectTarget);

        Method outAmbig = outCtx.methods().get(Signatures.of(ambigFilled));
        boolean sawAdapter = false;
        for (var insn : outAmbig.getImplementation().getInstructions()) {
            if (insn instanceof ReferenceInstruction r && r.getReference() instanceof MethodReference m
                    && m.getName().startsWith("np$resolved$")) {
                sawAdapter = true;
            }
        }
        assertTrue("Ambiguous Object arguments must retain guarded fallback adapter", sawAdapter);

        // 3. PureDexInterpreter extracts private static final primitive array even when <clinit> has impure reflection
        var tblField = new ImmutableFieldReference("Lprobe/TableHolder;", "tbl", "[S");
        var clb = new MethodImplementationBuilder(3);
        clb.addInstruction(Edits.constant(0, 2));
        clb.addInstruction(new BuilderInstruction22c(Opcode.NEW_ARRAY, 0, 0, new ImmutableTypeReference("[S")));
        clb.addInstruction(Edits.constant(1, 'O' ^ 7));
        clb.addInstruction(Edits.constant(2, 0));
        clb.addInstruction(new BuilderInstruction23x(Opcode.APUT_SHORT, 1, 0, 2));
        clb.addInstruction(Edits.constant(1, 'K' ^ 7));
        clb.addInstruction(Edits.constant(2, 1));
        clb.addInstruction(new BuilderInstruction23x(Opcode.APUT_SHORT, 1, 0, 2));
        clb.addInstruction(new BuilderInstruction21c(Opcode.SPUT_OBJECT, 0, tblField));
        // Unrelated impure call in same <clinit>
        clb.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_STATIC, 0, 0, 0, 0, 0, 0,
                ReflectionCode.ref("Lprobe/SideEffect;", "ping", List.of(), "V")));
        clb.addInstruction(new BuilderInstruction10x(Opcode.RETURN_VOID));
        Method impureClinit = new ImmutableMethod("Lprobe/TableHolder;", "<clinit>", List.of(), "V",
                AccessFlags.STATIC.getValue() | AccessFlags.CONSTRUCTOR.getValue(), Set.of(), Set.of(), clb.getMethodImplementation());
        Field privFinalTbl = new ImmutableField("Lprobe/TableHolder;", "tbl", "[S",
                AccessFlags.PRIVATE.getValue() | AccessFlags.STATIC.getValue() | AccessFlags.FINAL.getValue(),
                null, Set.of(), Set.of());
        ClassDef holder = new ImmutableClassDef("Lprobe/TableHolder;", 1, OBJ, List.of(), null, Set.of(),
                List.of(privFinalTbl), List.of(impureClinit));
        var interp = new me.naptila.deobfuscator.dex.PureDexInterpreter(
                new DexContext(new ImmutableDexFile(Opcodes.getDefault(), List.of(holder))));
        short[] extracted = (short[]) interp.staticFieldValue(tblField).orElseThrow();
        assertArrayEquals(new short[] {'O' ^ 7, 'K' ^ 7}, extracted);
    }
}
