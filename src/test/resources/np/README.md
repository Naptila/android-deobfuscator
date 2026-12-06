# NP Manager Batch 1 Regression Fixtures

Frozen `classes.dex` inputs built from this repository's synthetic test APK and obfuscated with NP Manager 3.1.54 (Control Flow Obfuscation 8.0). Tests consume these DEX files directly without external tools or device connections.

| File | Obfuscation Profile | SHA-256 |
| --- | --- | --- |
| `original.dex` | Unobfuscated baseline | `ee806c94218bbe23f1545e2aa16d6164b420a816c8c332b5524640b0b49e2652` |
| `opt.dex` | Optimization | `0db6f45b76dca355d34e264e51356024055879a8e6253de4d835af730357e30a` |
| `number.dex` | Number obfuscation (32-bit XOR) | `aef1ca747f600957e11b489e6a9bef0d0f594233d1a89e1a16bb6eca15b8823c` |
| `strings.dex` | String encryption (`short[]` UTF-16 XOR) | `0cda75e40914320afca9eba73ec812f777cd136d5855b3e191944886d5b6d651` |
| `planar.dex` | Optimization + control-flow flattening | `5a70652ba66717f7b409e87c947726c03322951c1402359e78d8b6087ae05a4d` |

Validated on ART (53/53 oracle checks passing before and after deobfuscation) by `IntegrationTest` and feature unit tests.
