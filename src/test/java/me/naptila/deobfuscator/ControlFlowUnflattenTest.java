package me.naptila.deobfuscator;

import java.util.Comparator;
import java.util.List;
import me.naptila.deobfuscator.app.Deobfuscator;
import me.naptila.deobfuscator.config.TransformerSpec;
import me.naptila.deobfuscator.dex.CodeGraph;
import me.naptila.deobfuscator.dex.DexContext;
import me.naptila.deobfuscator.dex.Signatures;
import me.naptila.deobfuscator.transform.TransformerRegistry;
import org.jf.dexlib2.Opcode;
import org.jf.dexlib2.builder.MethodImplementationBuilder;
import org.jf.dexlib2.builder.SwitchLabelElement;
import org.jf.dexlib2.builder.instruction.BuilderInstruction11x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction12x;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21c;
import org.jf.dexlib2.builder.instruction.BuilderInstruction21t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction22b;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31i;
import org.jf.dexlib2.builder.instruction.BuilderInstruction31t;
import org.jf.dexlib2.builder.instruction.BuilderInstruction35c;
import org.jf.dexlib2.builder.instruction.BuilderSparseSwitchPayload;
import org.jf.dexlib2.iface.DexFile;
import org.jf.dexlib2.iface.Method;
import org.jf.dexlib2.immutable.ImmutableMethodParameter;
import org.jf.dexlib2.immutable.reference.ImmutableMethodReference;
import org.jf.dexlib2.immutable.reference.ImmutableStringReference;
import org.jf.dexlib2.immutable.reference.ImmutableTypeReference;
import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ControlFlowUnflattenTest {
    private static final ImmutableMethodReference STRING_HASH =
            new ImmutableMethodReference("Ljava/lang/String;", "hashCode", List.of(), "I");

    @Test
    public void unflattensSingleAndNestedBlackObfuscatorStringHashDispatchers() {
        // Outer FlowObfuscator loop with nested IfObfuscator loop and multi-XOR selector (depth-2/3 shape):
        // returns (p0 > 0) ? (p0 + 10) : (p0 - 5)
        int outerK1 = 0x397;
        int outerK2 = 0x347f5f5b;
        int innerK = -111459538;
        String sInit = "bo_init";
        String sIf = "bo_if";
        String sThen = "bo_then";
        String sElse = "bo_else";
        String sRet = "bo_ret";
        String iInit = "in_init";
        String iGoThen = "in_then";
        String iGoElse = "in_else";

        var b = new MethodImplementationBuilder(9);
        // p0 is v8
        Fixtures.integer(b, 1, 0);
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sInit)));
        b.addLabel("outerLoop");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, STRING_HASH));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 2));
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 3, outerK1));
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 4, outerK2));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 2, 3));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 2, 4));
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 2, b.getLabel("outerPay")));
        Fixtures.go(b, "outerLoop");

        b.addLabel("cInit");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sIf)));
        Fixtures.go(b, "outerLoop");

        b.addLabel("cIf");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 5, new ImmutableStringReference(iInit)));
        b.addLabel("innerLoop");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 5, 0, 0, 0, 0, STRING_HASH));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 6));
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 7, innerK));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 6, 7));
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 6, b.getLabel("innerPay")));
        Fixtures.go(b, "innerLoop");

        b.addLabel("iCaseInit");
        b.addInstruction(new BuilderInstruction21t(Opcode.IF_LEZ, 8, b.getLabel("iBranchElse")));
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 5, new ImmutableStringReference(iGoThen)));
        Fixtures.go(b, "innerLoop");
        b.addLabel("iBranchElse");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 5, new ImmutableStringReference(iGoElse)));
        Fixtures.go(b, "innerLoop");

        b.addLabel("iCaseThen");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sThen)));
        Fixtures.go(b, "outerLoop");

        b.addLabel("iCaseElse");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sElse)));
        Fixtures.go(b, "outerLoop");

        b.addLabel("cThen");
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 8, 10));
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sRet)));
        Fixtures.go(b, "outerLoop");

        b.addLabel("cElse");
        b.addInstruction(new BuilderInstruction22b(Opcode.ADD_INT_LIT8, 1, 8, -5));
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sRet)));
        Fixtures.go(b, "outerLoop");

        b.addLabel("cRet");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        b.addLabel("outerPay");
        b.addInstruction(new BuilderSparseSwitchPayload(sortedCases(
                new SwitchLabelElement(sInit.hashCode() ^ outerK1 ^ outerK2, b.getLabel("cInit")),
                new SwitchLabelElement(sIf.hashCode() ^ outerK1 ^ outerK2, b.getLabel("cIf")),
                new SwitchLabelElement(sThen.hashCode() ^ outerK1 ^ outerK2, b.getLabel("cThen")),
                new SwitchLabelElement(sElse.hashCode() ^ outerK1 ^ outerK2, b.getLabel("cElse")),
                new SwitchLabelElement(sRet.hashCode() ^ outerK1 ^ outerK2, b.getLabel("cRet")))));
        b.addLabel("innerPay");
        b.addInstruction(new BuilderSparseSwitchPayload(sortedCases(
                new SwitchLabelElement(iInit.hashCode() ^ innerK, b.getLabel("iCaseInit")),
                new SwitchLabelElement(iGoThen.hashCode() ^ innerK, b.getLabel("iCaseThen")),
                new SwitchLabelElement(iGoElse.hashCode() ^ innerK, b.getLabel("iCaseElse")))));

        Method method = Fixtures.method("nestedBlackObf",
                List.of(new ImmutableMethodParameter("I", null, null)), "I", b.getMethodImplementation());
        DexFile input = Fixtures.dex(method);
        var deobf = new Deobfuscator(TransformerRegistry.discover());
        var res = deobf.transform(input, List.of(new TransformerSpec("dex.unflatten")), 15);
        assertEquals(0, res.failedMethods());
        assertEquals(1, res.changedMethods());

        Method out = new DexContext(res.dex()).findMethod(Signatures.of(method)).orElseThrow();
        assertEquals("All outer and inner switches must be eliminated", 0, countOp(out, Opcode.SPARSE_SWITCH));
        assertEquals("All String.hashCode dispatcher calls must be eliminated", 0, countOp(out, Opcode.INVOKE_VIRTUAL));
        var eval = new NpNumericInterpreter(res.dex());
        assertEquals(17, eval.run(Signatures.of(method), 7));
        assertEquals(-5, eval.run(Signatures.of(method), 0));
        assertEquals(-8, eval.run(Signatures.of(method), -3));

        // Second pass must be strictly idempotent.
        var pass2 = deobf.transform(res.dex(), List.of(new TransformerSpec("dex.unflatten")), 15);
        assertEquals(0, pass2.changedMethods());
        assertEquals(0, pass2.failedMethods());
    }

    @Test
    public void preservesTryCatchHandlersAcrossFlattenedRegionsAndLeavesPlainSwitchesUntouched() {
        int key = 0x13572468;
        String sDiv = "try_div";
        String sRet = "try_ret";

        // Flattened method with try-catch around division and dispatcher outside try.
        var b = new MethodImplementationBuilder(7);
        // p0 = v5, p1 = v6
        Fixtures.integer(b, 1, 0);
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sDiv)));
        b.addLabel("loop");
        b.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 0, 0, 0, 0, 0, STRING_HASH));
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 2));
        b.addInstruction(new BuilderInstruction31i(Opcode.CONST, 3, key));
        b.addInstruction(new BuilderInstruction12x(Opcode.XOR_INT_2ADDR, 2, 3));
        b.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 2, b.getLabel("pay")));
        Fixtures.go(b, "loop");

        b.addLabel("tryStart");
        b.addInstruction(new BuilderInstruction22b(Opcode.DIV_INT_LIT8, 1, 5, 0)); // throws if executed, wait use reg div
        b.addLabel("tryEnd");
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sRet)));
        Fixtures.go(b, "loop");

        b.addLabel("catchArith");
        b.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 4));
        Fixtures.integer(b, 1, -1);
        b.addInstruction(new BuilderInstruction21c(Opcode.CONST_STRING, 0, new ImmutableStringReference(sRet)));
        Fixtures.go(b, "loop");

        b.addLabel("cRet");
        b.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));

        b.addLabel("pay");
        b.addInstruction(new BuilderSparseSwitchPayload(sortedCases(
                new SwitchLabelElement(sDiv.hashCode() ^ key, b.getLabel("tryStart")),
                new SwitchLabelElement(sRet.hashCode() ^ key, b.getLabel("cRet")))));
        b.addCatch(new ImmutableTypeReference("Ljava/lang/ArithmeticException;"),
                b.getLabel("tryStart"), b.getLabel("tryEnd"), b.getLabel("catchArith"));

        // Plain non-flattened switch must remain untouched.
        var plain = new MethodImplementationBuilder(3);
        plain.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 2, plain.getLabel("ppay")));
        Fixtures.integer(plain, 0, 0);
        plain.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        plain.addLabel("p1");
        Fixtures.integer(plain, 0, 10);
        plain.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        plain.addLabel("ppay");
        plain.addInstruction(new BuilderSparseSwitchPayload(List.of(new SwitchLabelElement(1, plain.getLabel("p1")))));

        Method tryMethod = Fixtures.method("tryFlattened",
                List.of(new ImmutableMethodParameter("I", null, null), new ImmutableMethodParameter("I", null, null)),
                "I", b.getMethodImplementation());
        Method plainMethod = Fixtures.method("plainSwitch",
                List.of(new ImmutableMethodParameter("I", null, null)), "I", plain.getMethodImplementation());

        DexFile input = Fixtures.dex(tryMethod, plainMethod);
        var deobf = new Deobfuscator(TransformerRegistry.discover());
        var res = deobf.transform(input, List.of(new TransformerSpec("dex.unflatten")), 10);
        assertEquals(0, res.failedMethods());
        assertEquals(1, res.changedMethods());

        Method tryOut = new DexContext(res.dex()).findMethod(Signatures.of(tryMethod)).orElseThrow();
        assertEquals(0, countOp(tryOut, Opcode.SPARSE_SWITCH));
        assertTrue("Try block protecting division must be preserved",
                !tryOut.getImplementation().getTryBlocks().isEmpty());
        CodeGraph tryGraph = new CodeGraph(tryOut.getImplementation());
        boolean divProtected = false;
        for (int i = 0; i < tryGraph.size(); i++) {
            if (tryGraph.at(i).getOpcode() == Opcode.DIV_INT_LIT8) {
                divProtected = !tryGraph.protection(i).isEmpty();
            }
        }
        assertTrue("Division must remain protected by ArithmeticException handler", divProtected);

        Method plainOut = new DexContext(res.dex()).findMethod(Signatures.of(plainMethod)).orElseThrow();
        assertEquals("Ordinary switch must not be modified", 1, countOp(plainOut, Opcode.SPARSE_SWITCH));

        // Plain javac/kotlinc switch (String) uses raw String.hashCode() -> sparse-switch without XOR or loop backedge.
        var strSw = new MethodImplementationBuilder(3);
        // p0 = v2 (String)
        strSw.addInstruction(new BuilderInstruction35c(Opcode.INVOKE_VIRTUAL, 1, 2, 0, 0, 0, 0, STRING_HASH));
        strSw.addInstruction(new BuilderInstruction11x(Opcode.MOVE_RESULT, 0));
        strSw.addInstruction(new BuilderInstruction31t(Opcode.SPARSE_SWITCH, 0, strSw.getLabel("spay")));
        Fixtures.integer(strSw, 1, 0);
        strSw.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        strSw.addLabel("cA");
        Fixtures.integer(strSw, 1, 1);
        strSw.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 1));
        strSw.addLabel("spay");
        strSw.addInstruction(new BuilderSparseSwitchPayload(List.of(
                new SwitchLabelElement("alpha".hashCode(), strSw.getLabel("cA")))));
        Method strSwitchMethod = Fixtures.method("javaStringSwitch",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", null, null)), "I", strSw.getMethodImplementation());
        var strRes = deobf.transform(Fixtures.dex(strSwitchMethod), List.of(new TransformerSpec("dex.unflatten")), 10);
        assertEquals("Plain Java/Kotlin string switch must not be treated as flattened", 0, strRes.changedMethods());
    }

    private static List<SwitchLabelElement> sortedCases(SwitchLabelElement... elements) {
        return List.of(elements).stream()
                .sorted(Comparator.comparingInt(e -> e.key))
                .toList();
    }

    private static int countOp(Method method, Opcode opcode) {
        int count = 0;
        for (var insn : method.getImplementation().getInstructions()) {
            if (insn.getOpcode() == opcode) count++;
        }
        return count;
    }
}
