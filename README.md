# Android Deobfuscator

English | [简体中文](README.zh-CN.md)

Command-line deobfuscation tool for Android APKs and standalone DEX files. Built on `dexlib2`, it analyzes and rewrites Dalvik bytecode statically across all DEX files in an APK without executing untrusted application code. Transformations are independently selectable, verified by control-flow and data-flow proofs, and paired with automatic per-method cleanup and cross-method finalization.

## Build and Quick Start

Requires JDK 17 or newer. Use the checked-in Gradle Wrapper:

```bash
./gradlew test installDist
build/install/deobfuscator/bin/deobfuscator --list-transformers
build/install/deobfuscator/bin/deobfuscator \
  --input sample.apk --output sample.cleaned.apk --report report.json
```

On Windows, use `gradlew.bat` and `build\install\deobfuscator\bin\deobfuscator.bat`. `./gradlew distZip` packages a standalone ZIP archive (`build/distributions/deobfuscator-*.zip`) containing the CLI launchers, dependencies, configuration example, and documentation.

- **Inputs and outputs**: Accepts standalone `.dex` files or `.apk` archives. Output and report paths must not already exist.
- **APK preservation**: All root-level `classes*.dex` entries are analyzed jointly and written back preserving each class's original DEX assignment, resources, manifest, assets, and native libraries. Invalidated APK signatures are stripped, so output APKs must be re-signed before installation.

## Supported Transformers

| Transformer ID | Default | Purpose |
| --- | :---: | --- |
| `np.method-hiding` | Yes | Inline verified NP guarded proxies, structural class proxies, literals, and member operations |
| `np.numbers` | Yes | Recover proven 32-bit integer constants and 64-bit XOR constants |
| `np.instructions` | Yes | Fold expanded `int`/`long` bitwise and arithmetic sequences, normalize constructor aliases, and optionally simplify `float`/`double` expressions |
| `np.strings` | Yes | Recognize `short[]` XOR string decryptors by bytecode shape, inline plaintext, and collect dead string tables |
| `dex.inline-trampolines` | Yes | Inline pure static forwarding trampolines (e.g., Obfuscapk `CallIndirection`) and prune unreferenced inlined definitions |
| `strings.decrypt` | Yes | Evaluate configured UTF-16 XOR (`xorMethods`) and StringFog (`stringFogXorMethods`) decryptor signatures |
| `strings.eval` | Yes | Evaluate pure static string decryptors (e.g., LSParanoid, StringFog v4/v5, Obfuscapk AES/Base64/XOR) in a bounded Dalvik micro-interpreter and clean up dead arrays/tables |
| `np.opaque-predicates` | Yes | Fold verified string-hash and `GuardInt` predicates and eliminate dead branches |
| `np.dispatcher` | Yes | Unflatten NP `switch` state-machine dispatchers and shared integer state updates |
| `np.flower` | Yes | Recover junk-code XOR/hash `switch` dispatchers and equality comparison chains |
| `dex.unflatten` | Yes | Unflatten generic `switch` and comparison-tree control-flow state dispatchers (e.g., BlackObfuscator / OLLVM) |
| `dex.cfg-simplify` | Yes | Fold proven constant branches/switches, thread redundant `goto` chains, prune unreachable/dead code, and restore flattened CFG layouts |
| `np.reflection` | No | Replace NP reflection-cache dispatchers using `classpath` metadata and explicit runtime assumptions |

When `transformers` is omitted, the default pipeline runs the twelve enabled transformers above in table order. In each method, shared cleanup (`dex.constant-switch`, `dex.unreachable`, `np.cleanup`) runs after the selected features and repeats until reaching a fixed point or `maxRounds` (default `20`). Cross-method finalization then runs in four ordered phases: adapter linking, member/string rewrites, definition cleanup, and string-table collection.

Helper classes and methods are matched by bytecode semantics and structure rather than random identifiers. Validated inputs include NP Manager 3.1.54+ / 3.5.x obfuscation presets, BlackObfuscator 2.x (depths `-d 1`..`-d 3`), LSParanoid 0.6.x (plain, R8-shrunk, and combined with CFF), Obfuscapk (`ConstStringEncryption`, `ArithmeticBranch`, `Goto`, `CallIndirection`), StringFog (byte-array and Base64 XOR), and combined multi-pass samples. Unrecognized or insufficiently proven code paths are left intact and recorded in the JSON report. NP resource-ID encryption is not implemented.

## CLI and Configuration

Run with a YAML configuration file, CLI flags, or both (CLI flags override top-level YAML settings):

```bash
build/install/deobfuscator/bin/deobfuscator --config config.example.yml
```

Common CLI options:

- `--input <path>` / `--output <path>`: Input DEX/APK and destination file path (required unless `--dry-run` omits `--output`).
- `--config <path>`: Load settings and per-transformer options from YAML. Top-level file paths in YAML resolve relative to the YAML file's directory; CLI paths and `classpath` entries resolve relative to the working directory.
- `--report <path>`: Write per-method edit counts, skip diagnostics, convergence status, and finalization evidence as JSON.
- `--dry-run`: Run all passes in memory (and optionally write `--report`) without writing an output DEX or APK.
- `--transformers <id,id,...>` (alias `--passes`): Override the active transformer list. Passing `""` or `transformers: []` runs zero transformers.
- `--max-rounds <n>`: Set the maximum fixed-point iterations per method.
- `--xor-method <sig>`: Shortcut to append a UTF-16 XOR method signature (`Lpkg/Cls;->decode(Ljava/lang/String;I)Ljava/lang/String;`) to `strings.decrypt`.
- `--list-transformers` (alias `--list-passes`) / `--version` / `--help`: Print available transformer IDs, tool version, or CLI usage.

Exit codes:
- `0`: Processing completed cleanly.
- `1`: Invalid arguments, configuration error, I/O error, or fatal engine failure.
- `2`: Completed with at least one per-method rollback or `maxRounds` non-convergence warning.

See [docs/configuration.md](docs/configuration.md) for all per-transformer options (`classpath`, `inlineProtected`, `assumeClosedWorld`, `keepMethods`, `assumeImmutableTables`, `removeProtectedStringCalls`, `restoreFloatingPoint`, `assumeStandardRuntime`, `removeDecryptedCalls`) and safety contracts.

## Architecture and Development

Production code lives under `src/main/java/me/naptila/deobfuscator`:

- `core`: Format-independent pass and fixed-point pipeline abstractions.
- `dex`: Immutable original-input index (`DexContext`), transactional method container (`MethodContext`), CFG (`CodeGraph`), data-flow/liveness analyses, label-safe instruction editing (`Edits`, `ExceptionEdits`, `BranchRelaxation`), and cross-method `DexFinalizer` phases.
- `transform` & `config`: `TransformerProvider` SPI discovery, cleanup deduplication, YAML parsing, and typed option validation.
- `transformers/np`, `transformers/strings`, `transformers/cleanup`: Feature passes and `StringDecoder` implementations.
- `app`, `cli`, `io`, `report`: CLI entry point, DEX/APK archive handling, and JSON report writer.

Transformers register via `META-INF/services/me.naptila.deobfuscator.transform.TransformerProvider`. See [docs/extending.md](docs/extending.md) for the SPI contract, data-flow invariants, and instructions for adding new passes.

## Testing

```bash
./gradlew clean test installDist distZip
```

The JUnit 4 suite validates transformations with fast, self-contained in-memory `dexlib2` instruction builders and counterexamples covering exception handlers, class initialization order, wide register pairs, array/field escapes, DEX serialization round trips, and idempotence. Local binary benchmark corpora and scratch outputs belong in git-ignored `.bench/` and `tmp/`.
