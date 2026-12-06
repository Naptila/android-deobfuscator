# NP method-hiding and reflection fixtures

Frozen original `classes.dex` files extracted from the project's 220-case `fixture-v2` APKs obfuscated with NP Manager.

- `hide-methods.dex` (`7212c2b10d369dd40c5cf80e304f4e0ffaaf6e92e1e6a003e4a53132d899bc33`): method hiding enabled (`MethodHidingTest`, `NpStringTableCleanupTest`, `StringFogXorTest`).
- `reflect.dex` (`cb611718dcef5f5e2210899242bbead436d11822a7969c65f7491a70e6de5890`): reflection-cache obfuscation enabled (`ReflectionTest`, `DirectReflectionTest`). Note that NP's reflection preprocessor replaces isolated UTF-16 surrogates with `?` in the input itself.
