# Android Deobfuscator

[English](README.md) | 简体中文

面向 Android APK 与独立 DEX 文件的命令行反混淆工具。基于 `dexlib2` 直接对 Dalvik 字节码进行静态分析与重写，支持 APK 内多 DEX 联合分析，全程不加载或执行目标应用代码。各项反混淆规则可独立启用，依赖控制流与数据流证明保证改写安全，并自动调度方法内清理与跨方法收尾。

## 构建与快速开始

需要 JDK 17 及以上版本，直接使用仓库自带的 Gradle Wrapper 构建：

```bash
./gradlew test installDist
build/install/deobfuscator/bin/deobfuscator --list-transformers
build/install/deobfuscator/bin/deobfuscator \
  --input sample.apk --output sample.cleaned.apk --report report.json
```

Windows 环境请使用 `gradlew.bat` 与 `build\install\deobfuscator\bin\deobfuscator.bat`。执行 `./gradlew distZip` 可打包独立分发压缩包（`build/distributions/deobfuscator-*.zip`），内含启动脚本、依赖库、配置示例与文档。

- **输入与输出**：支持独立 `.dex` 或 `.apk` 文件。输出文件与报告路径不能覆盖已有文件。
- **APK 写回机制**：根目录下的所有 `classes*.dex` 会联合建索引并按每个类原本所属的 DEX 写回；资源、Manifest、`assets` 与原生库原样保留。由于重写 DEX 后原有签名失效，工具会自动剔除旧签名文件，输出 APK 安装前需重新签名。

## 支持的规则与默认流水线

| 规则 ID | 默认启用 | 作用 |
| --- | :---: | --- |
| `np.method-hiding` | 是 | 内联通过验证的 NP 守卫代理、结构化代理类、字面量及成员访问 |
| `np.numbers` | 是 | 还原可证明的 32 位整数常量与 64 位 XOR 常量 |
| `np.instructions` | 是 | 化简展开的 `int`/`long` 算术与位运算，规范化构造器对象别名，可选化简 `float`/`double` 加减展开 |
| `np.strings` | 是 | 按字节码形态识别 `short[]` XOR 字符串解密器，内联明文并回收无引用的加密表 |
| `dex.inline-trampolines` | 是 | 内联纯静态转发跳板方法（如 Obfuscapk `CallIndirection`）并在收尾阶段清理无引用的跳板定义 |
| `strings.decrypt` | 是 | 按精确方法签名求解 UTF-16 XOR（`xorMethods`）与 StringFog（`stringFogXorMethods`）解密调用 |
| `strings.eval` | 是 | 在有界纯净 Dalvik 微解释器中求解通用静态字符串解密器（如 LSParanoid、StringFog v4/v5、Obfuscapk AES/Base64/XOR），并清理死数组与无引用密文表 |
| `np.opaque-predicates` | 是 | 计算已验证的字符串哈希与 `GuardInt` 辅助函数，折叠不透明条件分支 |
| `np.dispatcher` | 是 | 还原 NP 控制流平坦化的 `switch` 状态机分发路径与共享整数状态更新 |
| `np.flower` | 是 | 还原花指令使用的 XOR/哈希 `switch` 分发器及等值比较链 |
| `dex.unflatten` | 是 | 通用还原 `switch` 与比较树控制流平坦化状态机分发器（如 BlackObfuscator / OLLVM） |
| `dex.cfg-simplify` | 是 | 通用折叠可证明的常量分支/开关、合并冗余 `goto` 链、清理不可达代码与死赋值，并恢复平坦化控制流布局 |
| `np.reflection` | 否 | 结合 `classpath` 元数据与显式运行时假设，还原 NP 反射缓存分发调用 |

未显式指定 `transformers` 时，默认按上表顺序运行前 12 条规则。单个方法在每轮规则执行后会自动运行公共清理（`dex.constant-switch`、`dex.unreachable`、`np.cleanup`），循环迭代直至字节码不再变化或达到 `maxRounds`（默认 `20` 轮）。全部方法处理完成后，跨方法收尾按“适配方法链接 → 成员与字符串改写 → 无用定义清理 → 字符串表回收”四个阶段依次执行。

所有辅助类与方法均按字节码结构与语义识别，不依赖固定的类名或方法名。目前已验证覆盖 NP 管理器 3.1.54+ / 3.5.x 常见混淆预设、BlackObfuscator 2.x（深度 `-d 1`～`-d 3`）、LSParanoid 0.6.x（原样、R8 重命名及与控制流平坦化叠加）、Obfuscapk（`ConstStringEncryption`、`ArithmeticBranch`、`Goto`、`CallIndirection`）、StringFog（字节数组与 Base64 XOR）以及多选项叠加样本。遇到未知模板或证明条件不足的路径时，原指令会原样保留并在 JSON 报告中记录原因。当前未实现 NP 资源 ID 解密。

## 命令行与配置文件

可通过 YAML 配置文件、命令行参数或两者组合运行（同名顶层项以命令行参数为准）：

```bash
build/install/deobfuscator/bin/deobfuscator --config config.example.yml
```

常用命令行选项：

- `--input <path>` / `--output <path>`：输入 DEX/APK 与输出路径（`--dry-run` 模式下可省略 `--output`）。
- `--config <path>`：加载 YAML 配置。YAML 顶层文件路径相对于配置文件所在目录解析；命令行路径及规则内的 `classpath` 相对于当前工作目录解析。
- `--report <path>`：输出 JSON 诊断报告，包含各方法的改写步数、跳过原因、收敛状态及跨方法收尾记录。
- `--dry-run`：仅在内存中执行分析与变换（可配合 `--report` 输出报告），不写出 DEX 或 APK。
- `--transformers <id,id,...>`（别名 `--passes`）：覆盖启用的规则列表；传入 `""` 或配置 `transformers: []` 将禁用全部规则。
- `--max-rounds <n>`：设置单个方法的最大不动点迭代轮数。
- `--xor-method <sig>`：快捷向 `strings.decrypt` 追加一条 UTF-16 XOR 解密方法签名（如 `Lpkg/Cls;->decode(Ljava/lang/String;I)Ljava/lang/String;`）。
- `--list-transformers`（别名 `--list-passes`）/ `--version` / `--help`：列出所有已注册规则、打印工具版本或帮助信息。

进程退出码：
- `0`：全部流程正常完成。
- `1`：命令行参数、YAML 配置、文件读写或引擎初始化错误。
- `2`：流程已完成，但至少有一个方法发生异常回滚或达到 `maxRounds` 仍未收敛。

各规则完整参数说明（`classpath`、`inlineProtected`、`assumeClosedWorld`、`keepMethods`、`assumeImmutableTables`、`removeProtectedStringCalls`、`restoreFloatingPoint`、`assumeStandardRuntime`、`removeDecryptedCalls`）及安全边界请查阅 [docs/configuration.zh-CN.md](docs/configuration.zh-CN.md)。

## 代码结构与扩展

核心源码位于 `src/main/java/me/naptila/deobfuscator`：

- `core`：与字节码格式无关的 Pass 抽象与不动点流水线调度。
- `dex`：原始输入只读索引（`DexContext`）、方法级事务上下文（`MethodContext`）、控制流图（`CodeGraph`）、常量与活跃性分析、安全指令编辑（`Edits`、`ExceptionEdits`、`BranchRelaxation`）以及跨方法 `DexFinalizer`。
- `transform` 与 `config`：`TransformerProvider` SPI 加载、清理规则去重、YAML 解析与强类型参数校验。
- `transformers/np`、`transformers/strings`、`transformers/cleanup`：NP 系列反混淆实现、通用字符串解密器与公共清理规则。
- `app`、`cli`、`io`、`report`：命令行入口、DEX/APK 归档读写与 JSON 报告生成。

所有规则统一通过 `META-INF/services/me.naptila.deobfuscator.transform.TransformerProvider` 注册。扩展新规则与编写字节码证明的约束详见 [docs/extending.zh-CN.md](docs/extending.zh-CN.md)。

## 测试与验证

```bash
./gradlew clean test installDist distZip
```

JUnit 4 测试集全部采用轻量级内存 `dexlib2` 构造器与安全反例，覆盖异常处理器、类初始化顺序、64 位宽寄存器对、数组/字段逃逸、DEX 写出重读及二次运行幂等性（仓库不提交二进制 `.dex`/`.apk` 样本）。本地二进制基准测试与临时输出请放在已被 Git 忽略的 `.bench/` 与 `tmp/` 目录中。
