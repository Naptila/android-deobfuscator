# Extending Android Deobfuscator

English | [简体中文](extending.zh-CN.md)

Android Deobfuscator is a single-module Java 17 Gradle project. Per-method bytecode passes implement `DexPass` and register via a nested `TransformerProvider` SPI entry. Concrete deobfuscation logic stays inside `transformers.*` and `dex`, decoupled from the CLI and archive I/O layers.

## Package Layout

| Package | Responsibility |
| --- | --- |
| `core` | Format-independent `Pass`, fixed-point `Pipeline`, and `PassResult` |
| `dex` | Immutable input index (`DexContext`), transactional `MethodContext`, CFG (`CodeGraph`), constant/liveness data flow, shared dispatcher detection/recovery (`SwitchDispatchers`, `ComparisonDispatchers`, `DispatcherRecovery`), instruction editing (`Edits`, `ExceptionEdits`, `BranchRelaxation`), and cross-method `DexFinalizer` |
| `transform` | `TransformerProvider` SPI discovery, cleanup scheduling/deduplication, and fresh pass instantiation |
| `config` | YAML configuration reader (`YamlConfiguration`), `RunConfiguration`, and typed `TransformerOptions` |
| `app` | Programmatic `Deobfuscator` facade and file-level `DeobfuscationRunner` workflow |
| `io` / `report` | Standalone DEX and multi-DEX APK I/O (`DexFiles`, `ApkArchive`, `OutputFiles`) and `JsonReport` |
| `cli` | `CliArguments` parser, help/listing output, and `Main` exit-code mapping |
| `strings` | Stateless string-decryption algorithms and the `StringDecoder` SPI |
| `transformers.strings` / `transformers.cleanup` | Signature-configured string decryption (`StringDecryptTransformer`) and general CFG cleanup passes |

NP Manager support under `transformers.np` is split by domain:

| Subpackage | Contents |
| --- | --- |
| `np` (root) | `NpTransformer` base class and shared end-of-round `NpCleanup` |
| `np.analysis` | Cached `NpAnalysis`, `NpModel`, normalized helper-shape matchers, integer expression solver, and `NpArrays` table/escape analysis |
| `np.controlflow` | Thin NP wrappers for flattened `switch` recovery, junk-code `switch`/comparison chains, opaque predicates, and `NpDispatcherStrategy` delegating to shared `dex.DispatcherRecovery` |
| `np.strings` | `short[]` XOR call-site decryption, `NpStringCalls` bounds/removability proofs, and `StringTables` dead-table collection |
| `np.numbers` | Integer constant folding and 64-bit XOR constant recovery |
| `np.instructions` | Expanded `int`/`long` bitwise and arithmetic folding, additive offset cancellation, constructor alias normalization, and opt-in `float`/`double` recovery |
| `np.methodhiding` | Guarded proxies, structural class proxies, `short[]` table getters, proxy inlining, and proxy-definition finalizer |
| `np.reflection` | Reflection-cache schema reader, must-type data flow, direct member inlining, fallback adapter generation, and string-identity analysis |
| `np.support` | Member visibility/initialization proofs (`ProxyAccess`) and register re-encoding (`ProxyInstructions`) |

## Execution Lifecycle

1. **Scheduling (`TransformerRegistry`)**: Resolves requested feature IDs in order, appends deduplicated `cleanup(options)` providers at the end of the per-method pipeline, and constructs fresh `DexPass` instances for the run. Explicit legacy cleanup entries in YAML take precedence over automatic cleanup.
2. **Original-input indexing (`DexContext`)**: Indexes all original classes, methods, fields, and cross-references across every DEX in the input. `DexContext` never mutates during method rewriting, preventing traversal-order sensitivity and stale analysis caches after rollbacks.
3. **Preparation (`DexPass.prepare`)**: Runs once per input before method iteration. NP passes share `NpAnalysis.of(dex)`, which may normalize helper copies in temporary memory to verify bytecode shapes without committing output or evidence.
4. **Per-method transactions (`MethodContext`)**: Wraps a mutable copy of each method (`code()`) alongside its immutable original definition (`original()`) and lazily cached original CFG (`originalGraph()`). Passes iterate until a full round produces zero edits or hits `maxRounds`.
5. **Validation and rollback**: Branch and payload targets are validated before committing a method. Uncaught runtime exceptions roll back all edits to that method and record `rolledBack` in the report. Non-converged methods keep completed valid rewrites, but only converged, non-rolled-back methods commit `TransformationEvidence`.
6. **Cross-method finalization (`DexFinalizer`)**: Runs across the output DEX snapshot in four ordered phases:
   - `LINKING`: Inject required synthetic helpers/adapters (can opt out of requiring global convergence so unrelated rollbacks never leave broken calls).
   - `REWRITE`: Cross-method member and constant-string rewrites.
   - `PROXY_CLEANUP`: Delete unreferenced proxy definitions proven by committed `TransformationEvidence`.
   - `RESOURCE_CLEANUP`: Remove verified dead `short[]` fields and `<clinit>` table initializers.

## Adding a Transformer

Create a `DexPass` implementation with a nested `public static final class Provider` in the appropriate package under `transformers`:

```java
package me.naptila.deobfuscator.transformers.cleanup;

import me.naptila.deobfuscator.config.TransformerOptions;
import me.naptila.deobfuscator.core.PassResult;
import me.naptila.deobfuscator.dex.DexPass;
import me.naptila.deobfuscator.dex.MethodContext;
import me.naptila.deobfuscator.transform.TransformerProvider;

public final class ExampleTransformer implements DexPass {
    @Override
    public String id() {
        return "example.cleanup";
    }

    @Override
    public PassResult run(MethodContext context) {
        // Inspect context.graph(), prove rewrite safety, and apply Edits / ExceptionEdits.
        return PassResult.unchanged();
    }

    public static final class Provider implements TransformerProvider {
        @Override
        public String id() {
            return "example.cleanup";
        }

        @Override
        public String description() {
            return "Example bytecode cleanup pass.";
        }

        @Override
        public DexPass create(TransformerOptions options) {
            options.requireOnly();
            return new ExampleTransformer();
        }
    }
}
```

Registration checklist:

1. Add the binary provider name (`me.naptila.deobfuscator.transformers.cleanup.ExampleTransformer$Provider`) to `src/main/resources/META-INF/services/me.naptila.deobfuscator.transform.TransformerProvider`.
2. Validate options in `Provider.create` using `options.requireOnly(...)`, `options.bool(key)` (defaults to `false`), and `options.strings(key)` (defaults to `List.of()`). Perform signature syntax and domain checks in the provider.
3. For NP features, extend `NpTransformer.Provider` so `dex.constant-switch`, `dex.unreachable`, and `np.cleanup` are scheduled automatically, overriding `cleanup(options)` when feature-specific cleanup or finalizers are needed. Override `internal()` to return `true` for hidden compatibility/cleanup passes.
4. Only add new IDs to `RunConfiguration.defaults()` and `config.example.yml` when the feature belongs in the default pipeline.

Note that constructing `new DexEngine(...)` directly runs only the passes explicitly passed to it; use `Deobfuscator` or `TransformerRegistry.scheduled(...)` when testing automatic cleanup scheduling. Custom string-decryption algorithms can also implement `me.naptila.deobfuscator.strings.StringDecoder` and register via `META-INF/services/me.naptila.deobfuscator.strings.StringDecoder`.

## Bytecode Safety Invariants

- **Never execute target bytecode**: Extract constants and simulate helpers strictly through bounded static evaluators. Proving a call's return value does *not* prove the call itself is side-effect-free or removable.
- **Preserve class initialization and exceptions**: Static calls and static field accesses may trigger `<clinit>`. Use `ProxyAccess.initializedBefore` (which intersects incoming normal edges and propagates pre-throw state to exception handlers) or `ProxyAccess.hasHarmlessInitializer` before deleting or inlining the first static access on a path. Note that `const-class` does not initialize its target class.
- **Check normal and exceptional register liveness**: Query `RegisterLiveness` across both normal successors and active exception handlers before clobbering or deleting register assignments. Treat 64-bit (`J`/`D`) values as adjacent register pairs—overwriting either half invalidates the wide value—and respect 4-bit/8-bit instruction register encoding limits (`appendScratchRegisters` grows total registers, not low-register addressability).
- **Preserve handler ordering and try ranges**: Only move or duplicate throwing instructions across sites with identical ordered `CodeGraph.Handler` lists. Use `Edits` (which runs `BranchRelaxation` automatically) and `ExceptionEdits` rather than mutating raw instruction lists with stale indices.
- **Rebuild graphs after mutation**: After applying edits to `context.code()`, call `context.graph()` to build a fresh `CodeGraph` before running subsequent analyses in the same pass. Never reuse pre-mutation instruction offsets.
- **Respect numeric semantics**: Integer and long simplifications must preserve 32-bit and 64-bit two's-complement wraparound. Algebraic `float`/`double` rewrites are non-exact and must remain gated behind explicit opt-in configuration.
- **Evidence-backed definition removal**: Cross-method proxy deletion must rely on committed `TransformationEvidence` from the current run plus final `MethodReferences` and entry-point checks—never delete methods solely because their bodies look small or unused after simplification.

## Verification

Run targeted tests while iterating and the full build + distribution verification before finishing:

```bash
./gradlew test --tests me.naptila.deobfuscator.DispatcherArithmeticTest
./gradlew clean test installDist distZip
```

Every rule change should cover both positive rewrites and negative counterexamples (unknown inputs, side effects, exception edges, wide registers, array/field escapes), verify DEX write/read round-trip validity (`CodeGraph.validateAll`), and confirm second-run idempotence (`0` edits on re-run). Keep committed regression fixtures minimal and documented in `src/test/resources/`, and place local scratch APKs, scripts, and logs in git-ignored `tmp/`.
