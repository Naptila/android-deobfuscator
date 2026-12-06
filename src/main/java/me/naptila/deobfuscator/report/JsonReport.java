package me.naptila.deobfuscator.report;

import java.util.Collection;
import java.util.HexFormat;
import java.util.Map;
import java.util.stream.Collectors;
import me.naptila.deobfuscator.app.FileRunResult;
import me.naptila.deobfuscator.dex.DexEngine;

public final class JsonReport {
    private static final HexFormat HEX = HexFormat.of();

    private JsonReport() {}

    public static String write(FileRunResult result, boolean dryRun) {
        if (!result.apk()) return write(result.result(), dryRun);
        String owners = result.classOwners().entrySet().stream()
                .sorted(Map.Entry.comparingByKey())
                .map(entry -> quote(entry.getKey()) + ":" + quote(entry.getValue()))
                .collect(Collectors.joining(","));
        StringBuilder out = new StringBuilder("{\n  \"inputFormat\": \"apk\",\n  \"outputSigning\": ")
                .append(quote(dryRun ? "not-written" : "unsigned"))
                .append(",\n  \"dexEntries\": [").append(joinQuoted(result.dexEntries()))
                .append("],\n  \"signatureEntriesToRemove\": [").append(joinQuoted(result.removedSignatureEntries()))
                .append("],\n  \"classDexOwners\": {").append(owners).append("},");
        appendEngineFields(out, result.result(), dryRun);
        return out.toString();
    }

    public static String write(DexEngine.Result result, boolean dryRun) {
        StringBuilder out = new StringBuilder("{");
        appendEngineFields(out, result, dryRun);
        return out.toString();
    }

    private static void appendEngineFields(StringBuilder out, DexEngine.Result result, boolean dryRun) {
        out.append("\n  \"dryRun\": ").append(dryRun)
                .append(",\n  \"changedMethods\": ").append(result.changedMethods())
                .append(",\n  \"failedMethods\": ").append(result.failedMethods())
                .append(",\n  \"methods\": [");
        appendJoined(out, result.methods(), "\n    ", method -> {
            StringBuilder m = new StringBuilder("{\"method\": ").append(quote(method.method()))
                    .append(", \"edits\": ").append(method.edits())
                    .append(", \"converged\": ").append(method.converged())
                    .append(", \"rolledBack\": ").append(method.rolledBack())
                    .append(", \"error\": ").append(quote(method.error()))
                    .append(", \"steps\": [");
            var nonEmptySteps = method.steps().stream()
                    .filter(step -> step.result().edits() != 0 || !step.result().notes().isEmpty())
                    .toList();
            appendJoined(m, nonEmptySteps, "", step -> "{\"round\": " + step.round()
                    + ", \"pass\": " + quote(step.pass())
                    + ", \"edits\": " + step.result().edits()
                    + ", \"notes\": [" + joinQuoted(step.result().notes()) + "]}");
            return m.append("]}").toString();
        });
        out.append("\n  ],\n  \"dexEdits\": ").append(result.dexEdits()).append(",\n  \"dexSteps\": [");
        appendJoined(out, result.dexSteps(), "\n    ", step -> "{\"pass\": " + quote(step.pass())
                + ", \"edits\": " + step.result().edits()
                + ", \"notes\": [" + joinQuoted(step.result().notes()) + "]}");
        out.append("\n  ],\n  \"methodEvidence\": {\n    \"candidates\": [");
        appendJoined(out, result.evidence().candidates(), "\n      ", candidate -> "{\"method\": " + quote(candidate.method())
                + ", \"producer\": " + quote(candidate.producer())
                + ", \"rule\": " + quote(candidate.rule())
                + ", \"originalSha256\": " + quote(candidate.originalSha256())
                + ", \"facts\": [" + joinQuoted(candidate.facts()) + "]}");
        out.append("\n    ],\n    \"committedReplacements\": [");
        appendJoined(out, result.evidence().replacements(), "\n      ", replacement -> "{\"producer\": " + quote(replacement.producer())
                + ", \"target\": " + quote(replacement.target())
                + ", \"caller\": " + quote(replacement.caller())
                + ", \"invocation\": " + replacement.invocation()
                + ", \"instructionIndex\": " + replacement.instructionIndex()
                + ", \"codeAddress\": " + replacement.codeAddress() + "}");
        out.append("\n    ],\n    \"decisions\": [");
        appendJoined(out, result.evidence().decisions(), "\n      ", decision -> "{\"method\": " + quote(decision.method())
                + ", \"action\": " + quote(decision.action())
                + ", \"outputSha256\": " + quote(decision.outputSha256())
                + ", \"reasons\": [" + joinQuoted(decision.reasons())
                + "], \"references\": [" + joinQuoted(decision.references()) + "]}");
        out.append("\n    ],\n    \"incompleteMethods\": [")
                .append(joinQuoted(result.evidence().incompleteMethods()))
                .append("]\n  }\n}\n");
    }

    private static <T> void appendJoined(StringBuilder out, Collection<T> items, String itemPrefix,
                                         java.util.function.Function<T, String> formatter) {
        boolean first = true;
        for (T item : items) {
            if (!first) out.append(',');
            first = false;
            out.append(itemPrefix).append(formatter.apply(item));
        }
    }

    private static String joinQuoted(Collection<String> values) {
        return values.stream().map(JsonReport::quote).collect(Collectors.joining(","));
    }

    static String quote(String text) {
        if (text == null) return "null";
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            switch (c) {
                case '"' -> out.append("\\\"");
                case '\\' -> out.append("\\\\");
                case '\n' -> out.append("\\n");
                case '\r' -> out.append("\\r");
                case '\t' -> out.append("\\t");
                default -> {
                    if (c < 32 || Character.isSurrogate(c)) out.append("\\u").append(HEX.toHexDigits(c));
                    else out.append(c);
                }
            }
        }
        return out.append('"').toString();
    }
}
