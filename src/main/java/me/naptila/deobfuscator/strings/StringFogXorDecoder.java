package me.naptila.deobfuscator.strings;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;
import me.naptila.deobfuscator.dex.Signatures;

public final class StringFogXorDecoder implements StringDecoder {
    private static final String PROTO = "(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;";
    private static final Pattern ASCII_WHITESPACE = Pattern.compile("[\\t\\n\\r ]+");

    private final String signature;

    public StringFogXorDecoder(String signature) {
        if (!Signatures.hasMethodDescriptor(signature, PROTO)) {
            throw new IllegalArgumentException("Expected owner->method(String,String):String DEX signature");
        }
        this.signature = signature;
    }

    @Override
    public String id() {
        return "stringfog-base64-xor:" + signature;
    }

    @Override
    public boolean supports(String methodSignature) {
        return signature.equals(methodSignature);
    }

    @Override
    public Optional<String> decode(String methodSignature, List<Object> arguments) {
        if (!supports(methodSignature) || arguments.size() != 2
                || !(arguments.get(0) instanceof String cipher) || !(arguments.get(1) instanceof String key)) {
            return Optional.empty();
        }
        try {
            byte[] bytes = Base64.getDecoder().decode(ASCII_WHITESPACE.matcher(cipher).replaceAll(""));
            byte[] secret = Base64.getDecoder().decode(ASCII_WHITESPACE.matcher(key).replaceAll(""));
            if (bytes.length != 0 && secret.length == 0) return Optional.empty();
            for (int i = 0; i < bytes.length; i++) {
                bytes[i] ^= secret[i % secret.length];
            }
            return Optional.of(new String(bytes, StandardCharsets.UTF_8));
        } catch (IllegalArgumentException invalidBase64) {
            return Optional.empty();
        }
    }
}
