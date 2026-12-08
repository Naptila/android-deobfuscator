# Development instructions

These instructions apply to AI agents developing Android Deobfuscator, including
adding deobfuscation rules, fixing transformations, and extending the engine.

## Project constraints

- Keep the project name **Android Deobfuscator** and the CLI executable name
  `deobfuscator`.
- Keep the product CLI-only unless the user explicitly requests otherwise.
- Keep CLI messages, help, errors, transformer metadata, test fixture guides, and
  this file in English.
- Use Java 17 source compatibility, the existing single Gradle module, and the
  checked-in Gradle Wrapper. Follow the surrounding 4-space Java style.
- Read the relevant implementation and [English extension guide](docs/extending.md)
  before changing architecture. Consult the [English configuration reference](docs/configuration.md)
  when changing options or defaults.
- Preserve existing transformer IDs, CLI aliases, and configuration compatibility
  unless the requested change requires otherwise.

## Code organization

Production packages are under `src/main/java/me/naptila/deobfuscator`.

- Put feature implementations in `transformers/np`, `transformers/strings`, or
  `transformers/cleanup`, according to their purpose.
- Keep reusable control-flow, data-flow, register, and instruction-editing logic
  in `dex`. Keep format-independent scheduling in `core`.
- Use `transform` for provider discovery and scheduling, `config` for typed
  configuration, and `app` for processing workflows.
- Keep concrete deobfuscation algorithms out of `cli`, `io`, and `report`.
- Reuse existing analysis and editing helpers before adding parallel machinery.
  Keep feature-specific helpers with their owning feature.
- Prefer generic passes over narrow vendor-specific hacks: put general
  bytecode transformations (constant/branch/switch folding, generic
  control-flow unflattening via `SwitchDispatchers`/`ComparisonDispatchers`/
  `DispatcherRecovery` and `dex.unflatten`, jump threading, bounded pure
  micro-interpretation, dead non-escaping array elimination,
  forwarding-trampoline inlining, CFG cleanup) in `dex` and generic
  transformers (`transformers/cleanup`, `transformers/strings`). Keep vendor
  passes (`transformers/np`, etc.) thin to peel proprietary structural wrappers
  so generic passes finish the cleanup.

## Code quality standards

- Favor simple, idiomatic, modular Java 17 code over verbose boilerplate,
  decompiler-style deeply nested conditionals, or speculative abstractions.
- Prefer typed enums (`Opcode`), records, and shared `CodeGraph`/`Signatures`
  helpers over repeated string prefix checks or ad-hoc substring slicing.
- Keep classes focused, remove dead code rather than leaving unused hooks, and
  avoid single-line statement chains that obscure control flow.
- Always run the full build and test suite before concluding a task.

## Adding or changing a deobfuscation rule

1. Reproduce the behavior with a known input and explicit configuration. Inspect
   the actual instructions and report before changing the rule.
2. Identify a general instruction or data-flow pattern. Do not hardcode a sample's
   random class names, method names, offsets, or dispatcher keys.
3. Implement method transformations as `DexPass` classes. Keep features
   independently selectable and give new features stable, descriptive IDs.
4. Declare a `public static final class Provider` in the transformer file and
   register it in
   `src/main/resources/META-INF/services/me.naptila.deobfuscator.transform.TransformerProvider`.
   Create fresh transformer instances for each run.
5. Validate options through `TransformerOptions.requireOnly`, `bool`, and
   `strings`. Perform signature and other domain-specific checks in the provider.
6. Declare automatic cleanup through `TransformerProvider.cleanup(options)`.
   Reuse cleanup deduplication and explicit-configuration precedence. Put
   cross-method cleanup in the appropriate `DexFinalizer` phase.
7. Add a regression for the new behavior and relevant counterexamples. Update
   configuration examples and documentation when the public interface changes.
   Change the default pipeline only when the task calls for it.

## Transformation requirements

- Prove rewrite conditions from instruction semantics and data flow. Preserve
  unproven paths and provide useful diagnostics when a recognized case is skipped.
- Preserve business effects, class initialization, synchronization, and exception
  behavior. A known return value alone does not justify removing a call.
- Check register liveness on normal and exceptional successors. Handle both words
  of wide values and respect instruction register encoding limits.
- Preserve operation order, branch targets, try ranges, and ordered exception
  handlers. Use `Edits`, `ExceptionEdits`, and existing branch-relaxation helpers.
- Preserve integer overflow and floating-point semantics unless an explicit
  feature contract permits a behavior change.
- Treat `DexContext` and `MethodContext.originalGraph()` as original-input facts.
  Rebuild current-code graphs and data-flow analyses after mutation. Do not reuse
  stale instruction indexes.
- Preserve method transactions and rollback. Use committed
  `TransformationEvidence` and final references for definition removal; do not
  infer deletion eligibility from simplified code alone.
- Preserve APK resources and original class-to-DEX ownership when rewriting APKs.

## Smoke test and fixture policy

- Never commit binary `.dex` or `.apk` files anywhere in the repository,
  including under `src/test/resources/`. Keep `src/test/` strictly on fast,
  self-contained in-memory `dexlib2` instruction builders (using JUnit `@Rule
  public TemporaryFolder` when a test exercises DEX/APK file I/O round trips).
- Never commit disposable smoke tests, one-off verification scripts, standalone
  `public static void main` exporter hooks, unreferenced dummy fixtures, or
  temporary debug outputs.
- Keep all real binary corpora, multi-obfuscator variants, verification scripts,
  `jadx` outputs, and benchmark reports inside git-ignored `.bench/` (or `tmp/`
  for short-lived scratch files) and clean up disposable debug artifacts before
  finishing a task.
- All committed tests must be deterministic, maintainable JUnit 4 unit or
  integration tests placed in the standard test suite under `src/test/java`.
  Use JUnit `@Rule public TemporaryFolder` for temporary files instead of writing
  directly to `/tmp`.

## Documentation standards

- Keep documentation direct, accurate, grounded strictly in current code behavior,
  and free of AI filler, append-only task logs, or vague marketing phrasing.
- Write English docs in crisp technical English and `.zh-CN.md` docs in natural,
  idiomatic technical Simplified Chinese.
- Remove noisy inline comments that merely restate obvious code; keep comments
  only where they explain non-obvious invariants, DEX/ART edge cases, or safety
  constraints.
- Update `README.md`, `README.zh-CN.md`, `config.example.yml`, and `docs/`
  whenever transformer behavior, configuration options, or CLI flags change.

## Verification

Tests use JUnit 4. Run the relevant test class while developing, for example:

```bash
./gradlew test --tests me.naptila.deobfuscator.DispatcherArithmeticTest
```

- For transformation changes, test both successful rewrites and cases that must
  remain unchanged. Cover relevant unknown values, side effects, exception paths,
  and register edge cases.
- Check DEX write/read round trips and idempotence where relevant. Use actual
  bytecode behavior to assess correctness; decompiled appearance is supporting
  evidence only.
- Always run `./gradlew test` before handing off bytecode or engine changes.
- For CLI, dependency, or packaging changes, also run
  `./gradlew installDist distZip` and exercise the installed launcher at
  `build/install/deobfuscator/bin/deobfuscator`.
- When a change affects real obfuscated DEX/APK behavior, run the three-gate
  benchmark oracle in `.bench/` across NP and non-NP variants:
  1. **On-device ART equivalence**: push `<variant>.deobf.dex` to
     `/data/local/tmp/`, run `chmod 444` (required by Android 14+ read-only DCL
     enforcement), and execute `dalvikvm64 -cp /data/local/tmp/<variant>.deobf.dex SelfCheckMain`
     with zero `VerifyError`s or output mismatches.
  2. **Decompilation cleanliness**: run `jadx --show-bad-code` and diff against
     `.bench/clean-jadx/` for JADX errors, leftover arrays, extra switches,
     unresolved reflection/strings, and line-count ratio.
  3. **Fixed-point idempotence**: run `deobfuscator` a second time on the output
     and verify zero further method or DEX edits.
- For documentation edits, review the content and run `git diff --check`.

## Workspace, commit cadence, and handoff

- Commit early and frequently with small, atomic Conventional Commits (`feat:`,
  `fix:`, `refactor:`, `test:`, `chore:`, `docs:`) after every self-contained
  milestone, individual pass/bugfix, or test batch as soon as `./gradlew test`
  passes and `git status` has no leaked temporary files. Do not accumulate
  large multi-phase uncommitted diffs, and do not `git push` unless explicitly
  requested.
- Preserve original samples and unrelated working-tree changes.
- Keep local corpora, obfuscated variants, benchmark scripts, APKs, generated
  DEX files, reports, and device logs in ignored `.bench/` or `tmp/`. Keep
  local `samples/` inputs, build products, and caches out of source commits and
  distributions.
- Inspect `git status` and `git diff` and stage only files belonging to the
  requested change.
- At handoff, explain the behavior changed, the checks actually performed, and
  any unresolved development issues.
