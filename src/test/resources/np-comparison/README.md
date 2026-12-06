# XOR Comparison-Chain Dispatcher Fixtures

`debug.dex` and `release.dex` contain `FlowTest.synchronizedBlock(I)I` and its `base` field extracted verbatim from `flow2.0.jar` (`e3c5d577e888384d967e5a18784fe89a6c62b64bee5e33ed684be88e6093c360`) and compiled with D8 8.6.2-dev (`--min-api 26 --no-desugaring`).

- `debug.dex` (`c24d6ed00e3db04b7b51e88efc3c5cb9727cc90fdf68299c00e227e2bfc89540`): Compiled with `--debug`; retains three XOR/switch dispatcher loops.
- `release.dex` (`2bf2db4b46d86896b5871061160149bc3ba1ccc4ffa5c5aecbdc0b18eb85285b`): Compiled with `--release`; lowers all three loops to equality comparison chains with interleaved live constants and an exception-handler loop.
