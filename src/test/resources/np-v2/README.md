# NP Manager Batch 2 Regression Fixtures

Frozen `classes.dex` files extracted verbatim from the 220-case `fixture-v2` synthetic test APKs (`original.dex` is the unobfuscated baseline; the remaining files were obfuscated with NP Manager). Exercised offline by `Batch2IntegrationTest` and `ResidualCleanupTest`.

| File | Obfuscation Profile | SHA-256 |
| --- | --- | --- |
| `original.dex` | Unobfuscated 220-case baseline | `78ae4339eedde8eef86a55c00288f8a64c298937565293ab87dd6ff3035e7718` |
| `opt.dex` | Optimization | `a681fd6979af5960dfa050661b9b226bdea32542d7970ea337a371b67cb38860` |
| `instruction.dex` | Arithmetic/bitwise/floating instruction expansion | `bf9c483b76d4ae617160d0db1bdfa0cdf75025811a54dbc7511a6da94cc95ccf` |
| `flower.dex` | Junk-code (`flower`) XOR/hash dispatchers | `e53c94e9af95b60cc30e59dbea58095fd598357ab16c0588e543881b433c3edd` |
| `string.dex` | String encryption | `92a07066e361bfe26c21a1ac5a760685de999e71d86ff7c5bde1d0dc1506f849` |
| `string-antidecrypt.dex` | String encryption with anti-one-click-decrypt wrappers | `87947bdf17b3b3c59747ae150463017375cfa9523989ab546ff6af454f301721` |
