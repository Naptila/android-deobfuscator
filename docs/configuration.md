# Configuration Reference

English | [简体中文](configuration.zh-CN.md)

Use [config.example.yml](../config.example.yml) as a starting point. Every transformer validates its own option schema strictly: unknown keys, duplicate transformer IDs, and mismatched value types fail fast before processing begins.

## Top-Level Settings and Precedence

| Key | Type | Default | Description |
| --- | --- | --- | --- |
| `input` | String | *(required)* | Input `.apk` or `.dex` path |
| `output` | String | *(required unless `dryRun: true`)* | New destination path; output APKs are unsigned |
| `report` | String | *(none)* | Optional path for the JSON processing report |
| `dryRun` | Boolean | `false` | Run transformations in memory without writing `output`; `report` is still written if configured |
| `maxRounds` | Integer | `20` | Maximum fixed-point iteration rounds per method (must be `>= 1`) |
| `transformers` | List | Default pipeline | Ordered list of transformer IDs or `{ id, options }` maps; `[]` disables all transformers |

```yaml
input: input.apk
output: output.cleaned.apk
report: report.json
maxRounds: 20
transformers:
  - np.strings
  - np.opaque-predicates
  - np.dispatcher
```

Path and CLI precedence rules:

- **Path resolution**: Top-level `input`, `output`, and `report` paths in YAML resolve relative to the directory containing the YAML file. CLI arguments (`--input`, `--output`, `--report`) and transformer `classpath` entries resolve relative to the process working directory; prefer absolute paths for `classpath`.
- **CLI overrides**: `--input`, `--output`, `--report`, `--dry-run`, and `--max-rounds` override the corresponding YAML values. `--transformers` (or `--passes`) replaces the entire `transformers` list and resets per-transformer options unless `--xor-method` is also supplied.
- **Overwrite protection**: Existing files at `output` or `report` are never overwritten.

## Transformer Options

All boolean options default to `false` except `inlineProtected` and `strings.eval`'s `removeDecryptedCalls`, which default to `true`. All list options default to `[]`.

| Transformer | Option | Type | Default | Description |
| --- | --- | --- | --- | --- |
| `np.method-hiding` | `classpath` | List of paths | `[]` | JARs (for example `android.jar`) supplying external class/member metadata |
| | `inlineProtected` | Boolean | `true` | Inline verified proxies inside `try` blocks while preserving target exception handlers |
| | `assumeClosedWorld` | Boolean | `false` | Remove unreferenced public proxy method definitions during finalization |
| | `keepMethods` | List of signatures | `[]` | Exact DEX method signatures excluded from proxy-definition removal |
| `np.reflection` | `classpath` | List of paths | `[]` | JARs supplying external class/member metadata |
| | `assumeStandardRuntime` | Boolean | `false` | Required opt-in enabling NP reflection-cache recovery |
| | `assumeClosedWorld` | Boolean | `false` | Inline content-only private string fields/accessors and prune dormant static helpers |
| `np.strings` | `assumeClosedWorld` | Boolean | `false` | Verify private `short[]` tables exposed only through guarded public getters |
| | `assumeImmutableTables` | List of signatures | `[]` | Exact `short[]` field signatures (`Lpkg/Cls;->f:[S`) treated as immutable when no writes exist in DEX |
| | `removeProtectedStringCalls` | Boolean | `false` | Remove unused verified decryptor calls and helper reads inside `try` blocks |
| `np.instructions` | `restoreFloatingPoint` | Boolean | `false` | Algebraically simplify expanded `float`/`double` negations and addition/subtraction chains |
| `dex.inline-trampolines` | `assumeClosedWorld` | Boolean | `false` | Remove unreferenced public static forwarding trampolines during finalization |
| `strings.decrypt` | `xorMethods` | List of signatures | `[]` | Exact `(Ljava/lang/String;I)Ljava/lang/String;` UTF-16 `char` XOR decryptors |
| | `stringFogXorMethods` | List of signatures | `[]` | Exact `(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;` Base64 + repeating byte-XOR UTF-8 decryptors |
| | `removeDecryptedCalls` | Boolean | `false` | Remove decoded calls once purity and class-initialization conditions hold |
| `strings.eval` | `removeDecryptedCalls` | Boolean | `true` | Remove evaluated calls when purity, pure `<clinit>`, and dead mutated-argument checks pass |
| | `assumeClosedWorld` | Boolean | `false` | Remove unreferenced public pure decryptor methods and their dead `static final` array tables/`<clinit>` during finalization |

`np.numbers`, `np.opaque-predicates`, `np.dispatcher`, `np.flower`, `dex.unflatten`, and `dex.cfg-simplify` take no options.

### Legacy Explicit Cleanup IDs

Selecting any NP transformer automatically appends shared cleanup once (`dex.constant-switch`, `dex.unreachable`, `np.cleanup`), and `np.method-hiding` schedules `np.method-hiding.cleanup`. Existing configurations that list cleanup IDs explicitly remain supported and take precedence without duplicate execution:

- `np.cleanup`: Accepts `assumeClosedWorld`, `assumeImmutableTables`, and `removeProtectedStringCalls`.
- `np.method-hiding.cleanup`: Accepts `assumeClosedWorld` and `keepMethods`.
- `dex.constant-switch` and `dex.unreachable`: Accept no options.

## NP Transformer Behavior and Assumptions

### Method Hiding (`np.method-hiding`)

```yaml
- id: np.method-hiding
  options:
    classpath: [/absolute/path/to/android.jar]
    inlineProtected: true
    assumeClosedWorld: false
    keepMethods: []
```

- **Proxy recognition**: Matches both guarded static proxy methods and structural NP proxy classes (public `Object` subclasses with no interfaces, a single public static `int` guard field, an optional private final `short[]` table, verified hash/guard/decryptor helpers, and public static forwarding methods, reported under `np.class-proxy.trace.v1`). Multi-layer integer-guard wrappers are evaluated up to 8 local fixed-point rounds to resolve outer proxy branches while keeping wrapper calls intact.
- **Register and access safety**: Searches registers `0..255` for contiguous scratch space live in neither normal successors nor exception handlers (using `/range` invokes when needed). Target member visibility and hierarchy resolution are verified against DEX definitions and `classpath` JAR metadata without loading classes into the JVM.
- **Static initialization**: If a proxy's defining class has an empty `<clinit>` or only initializes its own private final `short[]` table, even the first proxy call can be inlined (`proxyInitialization=verified`). Otherwise, the first static operation on each path is retained to preserve `<clinit>` order, and only subsequent dominated calls are inlined.
- **Diagnostics and definition cleanup**: Skipped calls report their specific blocker (`NP proxy calls retained (...)`: unproven body, disabled `inlineProtected`, static initialization, missing metadata/access, or register encoding limits). When `assumeClosedWorld: true` is set and all methods converge without rollback, finalization deletes proxy methods backed by committed same-run `TransformationEvidence` that have no remaining references or external entry points.

### Reflection Recovery (`np.reflection`)

```yaml
- id: np.reflection
  options:
    classpath: [/absolute/path/to/android.jar]
    assumeStandardRuntime: true
    assumeClosedWorld: false
```

- **Runtime contract**: `assumeStandardRuntime: true` asserts that resolved members exist at runtime, NP's reflection helper layer has no custom business side effects, and its private `HashMap` caches are not mutated via JNI, reflection, or instrumentation.
- **Direct calls vs. fallback adapters**: When receiver types, argument boxing, and member access are statically proven, dispatcher calls are replaced directly with native DEX field/method instructions. When argument arrays escape or types cannot be proven statically, `np.reflection` links synthetic `np$reflect$*` adapters that type-check arguments at runtime and fall back to the original dispatcher on mismatch while letting target business exceptions propagate naturally.
- **String identity**: Resolved cache strings initially route through synthetic `np$resolved$string` helpers to preserve reference identity (`==`, field/array storage, or consumers like `TextView.setText`). Calls proven to observe only character contents (`equals`, `length`, `hashCode`, `StringBuilder.append`, etc.) are simplified directly to `const-string` literals. Enabling `assumeClosedWorld: true` extends content-only analysis across private `String` fields and prunes unreachable NP helper methods.

### Strings and Short-Array Tables (`np.strings`)

```yaml
- id: np.strings
  options:
    assumeClosedWorld: false
    assumeImmutableTables:
      - 'Lexample/Strings;->table:[S'
    removeProtectedStringCalls: false
```

- **Decryption and forwarding**: Identifies `short[]` XOR helpers by normalized bytecode structure, tracks table aliases across verified `(short[])` casts and `<clinit>` publications, and propagates constant returns through no-argument getters and parameterized static string wrappers (up to 8 call levels and 4,096 evaluation steps).
- **Table immutability**: Private `short[]` fields with no escaping references or element writes are proven constant automatically. Set `assumeClosedWorld: true` to verify private tables exposed solely via guarded public getters, or list specific public fields in `assumeImmutableTables` after confirming they are never mutated at runtime (any write instruction present in DEX still rejects the table).
- **Call and table cleanup**: Unused decryptor calls outside `try` blocks (and inside `try` blocks when `removeProtectedStringCalls: true` is set) are removed once class initialization is proven safe or already completed on all incoming paths. During finalization, verified `short[]` fields and `<clinit>` initializers with zero remaining references are removed.

### Numbers, Instructions, and Control Flow

- **`np.numbers` and `np.instructions`**: Fold proven 32-bit integer expressions, 64-bit `xor-long` constants, bitwise identities such as `(~x & k) | (x & ~k)` -> `x ^ k` and `(~x) & x` -> `0`, and additive offset/negation cancellations across single-entry `goto` chains while preserving 32/64-bit modular overflow. Constructor `new-instance` and `this` register aliases are normalized so decompilers do not see uninitialized SSA merges.
- **Floating-point opt-in (`restoreFloatingPoint`)**: Simplifies `0.0 - x`, nested `float`/`double` additions/subtractions, and canceling constants within a basic block. Keep this `false` when exact IEEE 754 behavior matters: algebraic reassociation can alter rounding, `-0.0`, `NaN`, and infinity results.
- **`np.opaque-predicates`, `np.dispatcher`, and `np.flower`**: Fold verified string-hash and static `GuardInt` conditions; recover flattened `switch` dispatchers (including bounded selector-preserving copy loops and shared predecessor state updates); and collapse junk-code XOR/hash `switch` blocks and D8 equality comparison chains (up to 128 instructions per chain) while preserving live state assignments and exception handlers.
- **Automatic per-round cleanup**: Eliminates dead assignments and redundant/round-trip moves; prunes unused verified hash calls and initialized/harmless `GuardInt` reads; splits shared boolean, null-check, array-init, and constant-specialized terminal blocks (within size and `try`-free bounds); restores trailing single-entry conditionals and `switch` default edges; delays single-branch moves/constants; and reorders basic blocks in reverse postorder when NP evidence is present.

## Signature-Configured String Decryption (`strings.decrypt`)

```yaml
- id: strings.decrypt
  options:
    xorMethods:
      - 'Lexample/Crypto;->decode(Ljava/lang/String;I)Ljava/lang/String;'
    stringFogXorMethods:
      - 'Lexample/Fog;->decrypt(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;'
    removeDecryptedCalls: false
```

- **Supported models**: `xorMethods` decodes `(String, int) -> String` methods that XOR each UTF-16 `char` with the integer key. `stringFogXorMethods` decodes `(String, String) -> String` methods that Base64-decode both arguments, XOR bytes cyclically, and decode UTF-8. Only methods confirmed to implement these exact algorithms should be listed.
- **Forwarding and branch joins**: Evaluates static string-forwarding wrappers (up to 8 call levels, 512 instructions per method, and 4,096 steps) including `Object` casts and verified NP integer guards. When incoming edges at a join pass different constant ciphertexts/keys to the same call (up to 8 edges and 32 shared instructions under identical `try` protection), plaintext is materialized on each incoming edge via a scratch register (`branch string results restored`).
- **Call removal (`removeDecryptedCalls`)**: By default (`false`), `strings.decrypt` replaces `move-result-object` with `const-string` and keeps the original call. Setting `removeDecryptedCalls: true` removes decoded calls (and verified pure forwarding proxies) once class initialization is satisfied: either a prior valid call already completed on every incoming path, or static dependency inspection (up to 64 methods / 8,192 instructions) proves all reachable `<clinit>` methods only allocate private final primitive arrays or stateless objects.

## Generic Deobfuscation Passes

- **Pure string evaluation (`strings.eval`)**: Evaluates eligible DEX-defined static `String`-returning helpers (including 64-bit `long` PRNG seeds and immutable `static final String[]` or primitive array tables such as LSParanoid, post-R8 renamed decryptors, StringFog, and Obfuscapk) in a bounded pure Dalvik micro-interpreter (`PureDexInterpreter`) without executing untrusted I/O, reflection, or non-`<clinit>` static writes. A call is restored only when execution uses a string-decoding primitive (such as `new String(byte[]/char[])`, `Base64.decode`, `Cipher.doFinal`, or `MessageDigest.digest`) and all touched `<clinit>` methods are proven pure. When `removeDecryptedCalls: true` (default), the call is removed whenever any in-place-mutated array argument is a fresh, non-escaping local array that is dead after the call, followed by dead primitive-array allocation (`new-array` / `fill-array-data` / in-bounds `aput-*`) and dead-assignment elimination. During finalization, unreferenced private pure decryptors (and public decryptors when `assumeClosedWorld: true` and no live dynamic lookup can target them) are pruned along with their unreferenced `static final` array tables and pure table-only `<clinit>` initializers.
- **Forwarding trampoline inlining (`dex.inline-trampolines`)**: Recognizes pure static 1-call forwarding trampolines (including trampolines wrapped in trivial constant branches or `goto` bounces), inlines direct/virtual/interface/static targets when `<clinit>` order and member visibility are preserved, and deletes unreferenced inlined private trampolines (plus public trampolines when `assumeClosedWorld: true` and no live dynamic lookup can target them).
- **Control-flow unflattening (`dex.unflatten`)**: Unflattens generic OLLVM / BlackObfuscator `switch` and comparison-chain state machines powered by constant state keys, `String.hashCode()`, or integer arithmetic/XOR transitions. Evaluates proven `String.hashCode()` calls on constant string literals directly into constants (safely crossing `try-catch` boundaries without cloning throwing instructions), peels nested multi-depth dispatchers iteratively across rounds, and automatically schedules `dex.constant-switch`, `dex.unreachable`, and `dex.cfg-simplify`.
- **Control-flow simplification (`dex.cfg-simplify`)**: Folds proven constant conditional branches and switches, threads redundant `goto` chains, prunes unreachable blocks and payloads, and removes dead pure assignments (including proven non-null constant `String.hashCode()` calls and integer `div`/`rem` with proven non-zero constant divisors) and dead non-escaping primitive arrays (across local `move-object*` aliases). For methods with control-flow flattening evidence, also runs post-unflattening cleanup (`BranchThreading`, switch-default normalization, split-handler reconnection, shared conditional region specialization, conditional copy motion, and reverse-postorder `BlockLayout`).

## Multi-DEX APKs and JSON Reports

- **APK rewriting**: All root `classes*.dex` files are indexed together so cross-DEX helpers, proxies, and references resolve accurately, then serialized back to their original DEX slots. Duplicate class definitions across DEX files, unsupported mixed DEX versions, and split-APK/AAB bundles are rejected.
- **JSON report fields**:
  - `methods`: Per-method pass edits, diagnostic notes, `rolledBack`, and `converged` flags.
  - `dexSteps` and `dexEdits`: Cross-method finalizer notes and total DEX-level edit count.
  - `methodEvidence`: Recorded proxy candidates, committed call-site replacements, and finalizer removal/retention reasons.
  - `rolledBack` and `nonConverged`: Summary counts that trigger CLI exit code `2` when non-zero.
