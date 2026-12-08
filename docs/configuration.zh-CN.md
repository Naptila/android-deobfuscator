# 配置参考

[English](configuration.md) | 简体中文

建议以仓库根目录的 [config.example.yml](../config.example.yml) 为模板修改。每条规则都会严格校验自身声明的参数键与值类型：出现未知参数、重复规则 ID 或类型不匹配时会在处理开始前直接报错退出。

## 顶层配置与优先级

| 键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `input` | 字符串 | *（必填）* | 输入 `.apk` 或 `.dex` 文件路径 |
| `output` | 字符串 | *（非 `dryRun` 时必填）* | 新输出文件路径；输出的 APK 未签名 |
| `report` | 字符串 | *（无）* | 可选的 JSON 诊断报告输出路径 |
| `dryRun` | 布尔值 | `false` | 仅在内存中执行分析与改写，不生成 `output`；若配置了 `report` 仍会写出报告 |
| `maxRounds` | 整数 | `20` | 单个方法的最大不动点迭代轮数（必须 `>= 1`） |
| `transformers` | 列表 | 默认流水线 | 有序规则 ID 或 `{ id, options }` 列表；设为空列表 `[]` 则不运行任何规则 |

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

路径解析与覆盖规则：

- **路径基准**：YAML 顶层的 `input`、`output`、`report` 相对于该 YAML 文件所在目录解析；命令行参数（`--input`、`--output`、`--report`）及规则内的 `classpath` 相对于当前进程工作目录解析，`classpath` 建议使用绝对路径。
- **命令行覆盖**：`--input`、`--output`、`--report`、`--dry-run`、`--max-rounds` 会覆盖 YAML 同名顶层项。`--transformers`（或 `--passes`）会整体替换 `transformers` 列表并重置规则级参数（除非同时传入 `--xor-method`）。
- **防覆盖保护**：`output` 与 `report` 指向已存在的文件时会直接报错，绝不覆盖既有文件。

## 规则参数一览

除 `inlineProtected` 与 `strings.eval` 的 `removeDecryptedCalls` 默认为 `true` 外，所有布尔参数均默认为 `false`，所有列表参数均默认为空列表 `[]`。

| 规则 ID | 参数键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `np.method-hiding` | `classpath` | 路径列表 | `[]` | 提供外部类与成员元数据的 JAR 路径（如 `android.jar`） |
| | `inlineProtected` | 布尔值 | `true` | 允许在 `try` 块内内联已验证代理，同时保留目标成员原有的异常处理链 |
| | `assumeClosedWorld` | 布尔值 | `false` | 允许在跨方法收尾阶段删除无剩余引用且无外部入口的公开代理方法定义 |
| | `keepMethods` | 签名列表 | `[]` | 代理定义清理时强制保留的完整 DEX 方法签名列表 |
| `np.reflection` | `classpath` | 路径列表 | `[]` | 提供外部类与成员元数据的 JAR 路径 |
| | `assumeStandardRuntime` | 布尔值 | `false` | 启用 NP 反射缓存还原时必须显式开启的运行时假设开关 |
| | `assumeClosedWorld` | 布尔值 | `false` | 允许内联仅观察字符内容的私有字符串字段/访问器，并清理休眠的静态辅助方法 |
| `np.strings` | `assumeClosedWorld` | 布尔值 | `false` | 允许验证仅通过公开守卫 getter 暴露的私有 `short[]` 加密表 |
| | `assumeImmutableTables` | 签名列表 | `[]` | 确认运行时不会被修改的精确 `short[]` 字段签名（`Lpkg/Cls;->f:[S`） |
| | `removeProtectedStringCalls` | 布尔值 | `false` | 允许删除 `try` 块内结果未被使用且已通过验证的解密调用与辅助读取 |
| `np.instructions` | `restoreFloatingPoint` | 布尔值 | `false` | 按代数恒等式化简展开的 `float`/`double` 取负与加减运算链 |
| `dex.inline-trampolines` | `assumeClosedWorld` | 布尔值 | `false` | 允许在收尾阶段删除已完成内联且无剩余引用的公开静态转发跳板方法 |
| `strings.decrypt` | `xorMethods` | 签名列表 | `[]` | 精确的 `(Ljava/lang/String;I)Ljava/lang/String;` UTF-16 `char` XOR 解密方法签名 |
| | `stringFogXorMethods` | 签名列表 | `[]` | 精确的 `(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;` Base64 + 循环字节 XOR 解密方法签名 |
| | `removeDecryptedCalls` | 布尔值 | `false` | 在满足无副作用与类初始化条件时删除已解密的原方法调用 |
| `strings.eval` | `removeDecryptedCalls` | 布尔值 | `true` | 在证明求值纯净、`<clinit>` 无副作用且被原地修改的数组参数在调用后已死时删除原调用 |
| | `assumeClosedWorld` | 布尔值 | `false` | 允许在收尾阶段删除无剩余引用的公开静态纯解密方法及其无引用的 `static final` 数组密文表与纯净 `<clinit>` |

`np.numbers`、`np.opaque-predicates`、`np.dispatcher`、`np.flower`、`dex.unflatten` 与 `dex.cfg-simplify` 不接受任何参数。

### 兼容的显式清理规则 ID

启用任意 NP 规则都会自动在方法末尾调度一次公共清理（`dex.constant-switch`、`dex.unreachable`、`np.cleanup`），启用 `np.method-hiding` 还会自动附加 `np.method-hiding.cleanup`。旧配置文件中显式列出的清理 ID 仍完全兼容，且优先采用显式配置而不会重复执行：

- `np.cleanup`：接受 `assumeClosedWorld`、`assumeImmutableTables`、`removeProtectedStringCalls`。
- `np.method-hiding.cleanup`：接受 `assumeClosedWorld`、`keepMethods`。
- `dex.constant-switch` 与 `dex.unreachable`：不接受参数。

## NP 规则行为与安全假设

### 方法隐藏还原（`np.method-hiding`）

```yaml
- id: np.method-hiding
  options:
    classpath: [/absolute/path/to/android.jar]
    inlineProtected: true
    assumeClosedWorld: false
    keepMethods: []
```

- **代理识别范围**：同时识别带整数守卫的静态代理方法与结构化 NP 代理类（直接继承 `Object`、无接口、含唯一公共静态 `int` 守卫字段及可选私有 `final short[]` 表、且核心哈希/守卫/解密辅助方法均通过字节码语义验证的类，报告中记为 `np.class-proxy.trace.v1`）。当守卫自身被多层代理包装时，最多经 8 轮局部不动点推导外层分支，同时保留内层包装调用以维持初始化与异常语义。
- **寄存器与访问校验**：在前 256 个寄存器中搜索正常后继与异常处理器均不活跃的连续工作区（必要时自动切换为 `/range` 调用）。目标成员的可见性与继承解析基于输入 DEX 与 `classpath` JAR 字节码常量池静态完成，不在 JVM 中加载目标类。
- **类初始化顺序**：若代理所属类没有 `<clinit>`、仅有空 `<clinit>` 或仅初始化本类私有 `final short[]` 表，首次调用即可直接内联（报告记为 `proxyInitialization=verified`）；否则保留每条路径上的首次静态访问以维持 `<clinit>` 触发时机，仅内联后续受支配的调用。
- **跳过诊断与定义清理**：未内联的代理会在报告中按原因分类记录（`NP proxy calls retained (...)`：正文未证明、`inlineProtected` 关闭、静态初始化受限、缺少元数据/权限或寄存器编码受限）。开启 `assumeClosedWorld: true` 且全量方法无回滚、全部收敛时，收尾阶段仅根据同次运行提交的 `TransformationEvidence` 删除已无任何引用与外部入口的代理方法定义。

### 反射缓存还原（`np.reflection`）

```yaml
- id: np.reflection
  options:
    classpath: [/absolute/path/to/android.jar]
    assumeStandardRuntime: true
    assumeClosedWorld: false
```

- **运行时契约**：`assumeStandardRuntime: true` 声明目标成员在运行期可正常解析、NP 反射辅助层不含自定义业务副作用，且其私有 `HashMap` 缓存未被 JNI、反射或插桩篡改。
- **直接内联与回退适配器**：当接收者类型、基本类型装箱来源及成员访问权限可静态证明时，反射分发调用会直接替换为原生 DEX 字段读写或方法调用指令；若参数数组发生逃逸或静态类型不足以证明，则会链接合成的 `np$reflect$*` 适配方法，在运行期校验参数类型并在不匹配时回退至原分发器，同时原样透传目标方法抛出的业务异常。
- **字符串引用身份**：反射缓存中的字符串默认通过合成的 `np$resolved$string` 访问器读取，以保护 `==` 比较、字段/数组存储及 `TextView.setText` 等可能依赖对象身份的场景。只有证明调用点仅读取字符内容（如 `equals`、`length`、`hashCode`、`StringBuilder.append`）时，才会直接替换为 `const-string` 字面量。开启 `assumeClosedWorld: true` 后会进一步分析私有 `String` 字段并清理不可达的静态辅助方法。

### 字符串解密与加密表回收（`np.strings`）

```yaml
- id: np.strings
  options:
    assumeClosedWorld: false
    assumeImmutableTables:
      - 'Lexample/Strings;->table:[S'
    removeProtectedStringCalls: false
```

- **解密与包装传播**：按规范化后的字节码形态识别 `short[]` XOR 解密器，跨已验证的 `(short[])` 强转与 `<clinit>` 赋值追踪数组身份，并沿无参公开 getter 与带参静态字符串代理向调用方传播明文（最多 8 层调用、单次最多 4096 步）。
- **加密表不可变性**：未发生引用逃逸且无元素写入的私有 `short[]` 字段会自动判定为不可变。若私有表仅通过公开守卫 getter 暴露，可开启 `assumeClosedWorld: true`；若公开表已人工确认在运行期绝不修改，可将其精确字段签名填入 `assumeImmutableTables`（若 DEX 中本身存在数组元素写入指令，仍会被拒绝）。
- **无用调用与表回收**：当类初始化已证明无副作用或在所有入边均已完成时，`try` 块外的无用解密调用会被自动清除（开启 `removeProtectedStringCalls: true` 时同样清除 `try` 块内的无用解密调用与辅助读取）。收尾阶段会自动删除零引用的已验证 `short[]` 字段及其 `<clinit>` 初始化代码。

### 数字常量、指令展开与控制流恢复

- **`np.numbers` 与 `np.instructions`**：还原可证明的 32 位整数常量与 64 位 `xor-long` 常量；在严格保持 32/64 位模溢出语义的前提下化简 `(~x & k) | (x & ~k)` → `x ^ k`、`(~x) & x` → `0` 等位运算展开，以及跨单入口 `goto` 链的加减偏移与成对取负抵消；规范化构造器内的 `new-instance` 与 `this` 别名拷贝，避免反编译器产生未初始化的 SSA 合并引用。
- **浮点代数化简（`restoreFloatingPoint`）**：化简同一基本块内的 `0.0 - x`、嵌套 `float`/`double` 加减与常量抵消。由于代数重结合可能改变 IEEE 754 舍入误差、正负零、`NaN` 与无穷大结果，对浮点逐位结果敏感的应用请保持默认 `false`。
- **`np.opaque-predicates`、`np.dispatcher` 与 `np.flower`**：折叠已验证的字符串哈希与 `GuardInt` 条件；还原控制流平坦化的 `switch` 分发路径（支持不改变 selector 的有界常量/搬运回边以及前驱共享的整数状态更新）；消解花指令的 XOR/哈希 `switch` 块与 D8 降级生成的等值比较链（单链最多跟踪 128 条指令），完整保留沿途存活赋值与异常保护范围。
- **每轮公共清理**：自动清除死赋值与往返冗余 `move`；在满足类初始化证明时清理无用的哈希调用与 `GuardInt` 字段读取；在体积与无 `try` 约束下拆分共享布尔块、空值检查前缀、数组初始化前缀及局部常量特化尾部；复位方法尾部的单入口条件跳转与 `switch` 默认边；将仅单侧分支存活的寄存器拷贝或 32 位整数常量下推至对应分支；并对存在直接 NP 混淆证据的方法按逆后序重排基本块。

## 通用签名字符串解密（`strings.decrypt`）

```yaml
- id: strings.decrypt
  options:
    xorMethods:
      - 'Lexample/Crypto;->decode(Ljava/lang/String;I)Ljava/lang/String;'
    stringFogXorMethods:
      - 'Lexample/Fog;->decrypt(Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;'
    removeDecryptedCalls: false
```

- **支持的算法模型**：`xorMethods` 对应 `(String, int) -> String` 的 UTF-16 `char` 逐字符异或；`stringFogXorMethods` 对应 `(String, String) -> String` 的 Base64 解码 + 循环字节异或 + UTF-8 解码。配置前必须人工核实目标方法确实实现上述算法。
- **静态转发与分支合流**：自动追踪能到达已配置解密签名的公开静态转发链（单个方法最多 512 条指令、最多 8 层调用、单次求值 4096 步），支持 `Object` 参数强转与已验证的 NP 整数守卫。当分支合流点（最多 8 条入边、32 条公共前缀指令且异常保护一致）各入边的密文或密钥各不相同但均可独立解密时，会借助临时寄存器在各入边分别写入对应明文（报告记为 `branch string results restored`）。
- **删除原调用（`removeDecryptedCalls`）**：默认（`false`）仅将 `move-result-object` 替换为 `const-string` 并保留原调用。设为 `true` 后，若所有入边此前均已成功执行过同一叶子解密器，或静态依赖闭包检查（最多 64 个方法、8192 条指令）证明相关类的 `<clinit>` 仅初始化私有 `final` 基本类型常量表或无状态空构造对象，则会一并删除原解密调用与纯转发代理调用。

## 通用反混淆规则

- **通用静态字符串求值（`strings.eval`）**：在有界纯净 Dalvik 微解释器（`PureDexInterpreter`）中执行 DEX 内定义的静态字符串辅助方法（支持 64 位 `long` 种子 PRNG 及不可变 `static final String[]`/基本类型常量表，覆盖 LSParanoid 原样与 R8 重命名变体、StringFog、Obfuscapk 等），严禁 I/O、反射与 `<clinit>` 之外的静态字段写入。仅当求值路径实际执行了字符串解码原语（如 `new String(byte[]/char[])`、`Base64.decode`、`Cipher.doFinal`、`MessageDigest.digest`）且涉及的所有 `<clinit>` 均纯净时才恢复明文。默认开启 `removeDecryptedCalls: true`，在所有被原地修改的数组实参均为调用后即死的非逃逸本地数组时删除原调用，并级联清理死基本类型数组分配（`new-array`、`fill-array-data` 与边界内 `aput-*`）及死赋值。跨方法收尾阶段会自动清理无剩余引用的私有纯解密方法（开启 `assumeClosedWorld: true` 且无活跃动态查询命中时同步清理公开纯解密方法），以及仅由已删解密器读取且无其他引用的 `static final` 数组密文表与纯净 `<clinit>` 初始化方法。
- **转发跳板内联（`dex.inline-trampolines`）**：识别纯静态单调用转发跳板（包含被常量分支或冗余 `goto` 包装的跳板），在保持 `<clinit>` 初始化顺序与成员可见性的前提下内联 `static`/`virtual`/`direct`/`interface` 目标调用，并在收尾阶段清理无剩余引用的已内联私有跳板（开启 `assumeClosedWorld: true` 且无活跃动态反射查询可命中时同步清理公开跳板）。
- **通用控制流反平坦化（`dex.unflatten`）**：还原通用的 OLLVM / BlackObfuscator `switch` 与比较链状态机分发器，支持常量状态键、`String.hashCode()` 以及整数算术/XOR 转移；对常量字符串上的 `String.hashCode()` 直接折叠为非抛异常常量（可安全跨越 `try-catch` 边界），通过多轮迭代逐层剥离嵌套多深度（如 `-d 2`、`-d 3`）平坦化结构，并自动调度 `dex.constant-switch`、`dex.unreachable` 与 `dex.cfg-simplify`。
- **通用控制流化简（`dex.cfg-simplify`）**：折叠已证明的常量条件分支与常量 `switch`，合并冗余 `goto` 链，移除不可达代码块与无引用数据载荷，并清理死纯赋值（含常量非空 `String.hashCode()` 调用与除数已证明为非零常量的整数除法/取余）及死非逃逸基本类型数组（支持本地 `move-object*` 别名）。对于包含控制流平坦化证据的方法，同步执行反平坦化后置清理（分支穿线、`switch` 默认边规范化、拆分异常处理重连、共享条件区域特化、条件拷贝下推与逆后序 `BlockLayout` 重排）。

## 多 DEX APK 处理与 JSON 报告

- **APK 多 DEX 处理**：根目录所有 `classes*.dex` 会合并建立全局分析上下文，使跨 DEX 的代理、加密表与引用关系能够完整解析，写回时严格保持每个类原本所在的 DEX 编号。存在跨 DEX 重复类定义、不兼容的混合 DEX 版本，或输入为 AAB / split APK 集合时会直接报错拒绝。
- **JSON 报告主要字段**：
  - `methods`：各方法的改写计数、跳过与保留诊断、`rolledBack` 及 `converged` 状态。
  - `dexSteps` 与 `dexEdits`：跨方法收尾阶段的诊断记录与总改写数。
  - `methodEvidence`：记录到的候选代理、已提交的调用点替换以及收尾阶段的删除/保留依据。
  - `rolledBack` 与 `nonConverged`：发生回滚或达到轮数上限的方法总数；任一项非零时命令行返回退出码 `2`。
