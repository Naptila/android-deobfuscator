package me.naptila.deobfuscator.dex;

import java.util.regex.Pattern;
import org.jf.dexlib2.iface.reference.FieldReference;
import org.jf.dexlib2.iface.reference.MethodReference;

public final class Signatures {
    private static final Pattern SHORT_ARRAY_FIELD = Pattern.compile("L[^;\\s]+;->[^:\\s]+:\\[S");

    private Signatures() {}

    public static String of(FieldReference field) {
        return field.getDefiningClass() + "->" + field.getName() + ":" + field.getType();
    }

    public static String of(MethodReference method) {
        StringBuilder out = new StringBuilder(method.getDefiningClass())
                .append("->").append(method.getName()).append('(');
        method.getParameterTypes().forEach(out::append);
        return out.append(')').append(method.getReturnType()).toString();
    }

    public static String proto(MethodReference method) {
        StringBuilder out = new StringBuilder("(");
        method.getParameterTypes().forEach(out::append);
        return out.append(')').append(method.getReturnType()).toString();
    }

    public static String owner(String memberSignature) {
        int arrow = memberSignature.indexOf("->");
        if (arrow <= 0) throw new IllegalArgumentException("Invalid DEX member signature: " + memberSignature);
        return memberSignature.substring(0, arrow);
    }

    public static boolean isShortArrayField(String signature) {
        return SHORT_ARRAY_FIELD.matcher(signature).matches();
    }

    public static boolean hasMethodDescriptor(String signature, String expectedProto) {
        int arrow = signature.indexOf("->");
        if (arrow < 3 || !signature.startsWith("L") || signature.charAt(arrow - 1) != ';') return false;
        String ownerBody = signature.substring(1, arrow - 1);
        if (ownerBody.indexOf(';') >= 0 || ownerBody.indexOf(' ') >= 0) return false;
        if (!signature.endsWith(expectedProto)) return false;
        String name = signature.substring(arrow + 2, signature.length() - expectedProto.length());
        return !name.isEmpty() && name.indexOf('(') < 0 && name.indexOf(')') < 0
                && name.indexOf(';') < 0 && name.indexOf(' ') < 0 && !name.contains("->");
    }
}
