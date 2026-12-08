# 架构与扩展指南

[English](extending.md) | 简体中文

Android Deobfuscator 采用单 Gradle 模块、Java 17 构建。方法级字节码变换统一实现 `DexPass` 接口，并通过同文件内的嵌套类 `TransformerProvider` 完成 SPI 注册与实例化；具体反混淆算法集中于 `transformers.*` 与 `dex` 包内，与命令行和文件读写层解耦。

## 包结构与职责

| 包名 | 核心职责 |
| --- | --- |
| `core` | 与字节码格式无关的 `Pass`、不动点 `Pipeline` 调度与 `PassResult` |
| `dex` | 原始输入只读索引（`DexContext`）、方法级事务上下文（`MethodContext`）、控制流图（`CodeGraph`）、常量与寄存器活跃性数据流、共用分发器识别与恢复引擎（`SwitchDispatchers`、`ComparisonDispatchers`、`DispatcherRecovery`）、安全指令编辑（`Edits`、`ExceptionEdits`、`BranchRelaxation`）及跨方法 `DexFinalizer` |
| `transform` | `TransformerProvider` SPI 发现、自动清理调度去重及每次运行独立实例构造 |
| `config` | YAML 配置读取（`YamlConfiguration`）、`RunConfiguration` 与强类型 `TransformerOptions` |
| `app` | 内存级 `Deobfuscator` 门面与文件级 `DeobfuscationRunner` 执行流程 |
| `io` / `report` | 独立 DEX 与多 DEX APK 读写（`DexFiles`、`ApkArchive`、`OutputFiles`）及 `JsonReport` |
| `cli` | `CliArguments` 参数解析、帮助与列表打印及 `Main` 退出码映射 |
| `strings` | 无状态离线字符串解密算法与 `StringDecoder` 扩展接口 |
| `transformers.strings` / `transformers.cleanup` | 按签名配置的字符串解密（`StringDecryptTransformer`）与通用控制流清理规则 |

`transformers.np` 下按子领域拆分 NP 管理器反混淆实现：

| 子包 | 内容 |
| --- | --- |
| `np`（根包） | `NpTransformer` 公共基类与每轮末尾执行的内部 `NpCleanup` |
| `np.analysis` | 按输入缓存的 `NpAnalysis`、`NpModel`、规范化辅助函数形态匹配、整数表达式求解及 `NpArrays` 加密表初始化与逃逸分析 |
| `np.controlflow` | 轻量化 NP 控制流适配层（平坦化 `switch`、花指令 `switch`/比较链、不透明谓词及复用 `dex.DispatcherRecovery` 的 `NpDispatcherStrategy`） |
| `np.strings` | `short[]` XOR 调用点解密、`NpStringCalls` 边界与可删除性证明及 `StringTables` 无引用加密表回收 |
| `np.numbers` | 32 位整数常量还原与 64 位 XOR 常量还原 |
| `np.instructions` | `int`/`long` 算术与位运算展开化简、加减偏移抵消、构造器别名规范化及可选 `float`/`double` 代数恢复 |
| `np.methodhiding` | 守卫代理、结构化代理类、`short[]` 表 getter、代理调用内联及代理定义清理收尾 |
| `np.reflection` | 反射缓存模型解析、必达类型数据流、直接成员调用生成、回退适配器链接及字符串对象身份分析 |
| `np.support` | 成员可见性与类初始化证明（`ProxyAccess`）及代理指令寄存器重编码（`ProxyInstructions`） |

## 运行生命周期

1. **流水线编排（`TransformerRegistry`）**：按用户指定顺序解析规则 ID，将各 Provider 声明的 `cleanup(options)` 去重后追加到方法流水线末尾，并为本次运行创建全新的 `DexPass` 实例。若旧配置显式声明了清理 ID，则优先保留显式配置且不重复调度。
2. **原始输入建索引（`DexContext`）**：一次性建立所有 DEX 的原始类、方法、字段及引用只读索引。方法改写过程中 `DexContext` 始终保持不变，避免遍历顺序影响分析结论，也避免方法回滚后残留脏缓存。
3. **全局预处理（`DexPass.prepare`）**：每份输入在遍历方法前执行一次。NP 系列规则共享 `NpAnalysis.of(dex)`，内部可在有界临时方法副本上执行规范化后再校验字节码形态，临时副本不会写入输出或提交清理证据。
4. **方法级事务迭代（`MethodContext`）**：为每个方法封装可变指令副本（`code()`）、原始方法定义（`original()`）及按需缓存的原始不可变控制流图（`originalGraph()`）。规则按序循环执行，直至整轮零改动或达到 `maxRounds`。
5. **指令校验与回滚**：提交方法前校验全部分支与载荷目标。运行期若抛出异常，将自动回滚该方法的全部改写并在报告中标记 `rolledBack`。达到轮数上限而未收敛的方法保留已完成的有效改写，但只有无回滚且成功收敛的方法才会提交 `TransformationEvidence`。
6. **跨方法收尾（`DexFinalizer`）**：按四个固定阶段处理全 DEX 输出快照：
   - `LINKING`：注入必需的合成辅助/适配方法（可声明跳过全局收敛前置条件，避免无关方法回滚导致已改写调用悬空）。
   - `REWRITE`：执行跨方法的成员与常量字符串改写。
   - `PROXY_CLEANUP`：依据同次运行提交的 `TransformationEvidence` 删除无剩余引用与外部入口的代理定义。
   - `RESOURCE_CLEANUP`：回收零引用的已验证 `short[]` 字段及其 `<clinit>` 初始化代码。

## 新增反混淆规则

在对应的 `transformers` 子包下实现 `DexPass`，并在同一类内部声明 `public static final class Provider`：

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
        // 基于 context.graph() 识别字节码模式、完成安全性证明，并通过 Edits / ExceptionEdits 提交改写。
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

接入检查清单：

1. 将二进制内部类名 `me.naptila.deobfuscator.transformers.cleanup.ExampleTransformer$Provider` 追加到 `src/main/resources/META-INF/services/me.naptila.deobfuscator.transform.TransformerProvider`。
2. 在 `Provider.create` 中使用 `options.requireOnly(...)`、`options.bool(key)`（默认 `false`）和 `options.strings(key)`（默认空列表）读取参数，并在 Provider 内完成方法/字段签名格式等领域校验。
3. 新增 NP 规则时可继承 `NpTransformer.Provider`，默认自动关联 `dex.constant-switch`、`dex.unreachable` 与 `np.cleanup`；如需附加专属收尾器或透传参数，覆盖 `cleanup(options)`。仅供内部或旧配置兼容的清理规则可覆盖 `internal()` 返回 `true`，使其不出现在面向用户的默认规则列表中。
4. 仅当新规则需要默认启用时，才同步更新 `RunConfiguration.defaults()` 与 `config.example.yml`。

注意：直接调用底层 `new DexEngine(...)` 只会运行显式传入的 Pass；测试完整的自动清理编排请使用 `Deobfuscator` 或 `TransformerRegistry.scheduled(...)`。若只需扩展通用字符串解密算法，可实现 `me.naptila.deobfuscator.strings.StringDecoder` 并注册到 `META-INF/services/me.naptila.deobfuscator.strings.StringDecoder`。

## 字节码改写安全不变量

- **严禁执行目标字节码**：必须通过有界静态求值器提取常量与模拟辅助方法。证明某个调用的返回值已知，**不等于**证明该调用本身无副作用或可以直接删除。
- **保持类初始化时机与异常语义**：静态调用与静态字段读写可能触发 `<clinit>`。删除或内联路径上的首次静态访问前，必须通过 `ProxyAccess.initializedBefore`（对正常入边求交集，并向异常处理器传播抛异常前的状态）或 `ProxyAccess.hasHarmlessInitializer` 完成证明。注意 `const-class` 不会触发类初始化。
- **同时检查正常与异常后继的寄存器活跃性**：覆盖或删除寄存器赋值前，必须通过 `RegisterLiveness` 检查所有正常后继与当前覆盖的异常处理器。64 位宽值（`J`/`D`）占用相邻两个寄存器槽，改写任意半槽都会使原宽值失效；分配寄存器时还须遵守具体指令的 4 位/8 位编码上限（`appendScratchRegisters` 仅增加高编号寄存器，不会腾出低位寄存器）。
- **保持 try 区间与有序 catch 链**：仅在有序 `CodeGraph.Handler` 列表完全一致的位置之间移动或复制可抛异常指令。统一使用 `Edits`（内部自动调用 `BranchRelaxation` 处理长跳转）和 `ExceptionEdits`，切勿直接按旧下标增删底层指令列表。
- **改写后立即重建控制流图**：对 `context.code()` 应用修改后，必须重新调用 `context.graph()` 获取最新 `CodeGraph` 再做后续数据流分析，严禁跨改写复用旧指令索引。
- **遵守数值运算语义**：`int`/`long` 化简必须严格保持 32/64 位补码溢出语义；`float`/`double` 代数重结合非逐位等价，必须置于显式开关之后且默认关闭。
- **基于已提交证据清理定义**：跨方法删除代理定义必须同时核对同次运行提交的 `TransformationEvidence`、最终 `MethodReferences` 引用计数及外部入口风险，绝不能仅凭化简后方法体简短或看似无引用就直接删除。

## 验证要求

开发过程中可单独运行对应测试类，交付前必须跑通全量测试与分发包构建：

```bash
./gradlew test --tests me.naptila.deobfuscator.DispatcherArithmeticTest
./gradlew clean test installDist distZip
```

每次修改变换规则都应同时覆盖正向还原与负向反例（未知输入、业务副作用、异常路径、64 位宽寄存器、字段/数组逃逸），验证 DEX 写出重读合法性（`CodeGraph.validateAll`）以及二次运行零改动的幂等性。受控回归样本连同来源说明放入 `src/test/resources/`；本地试验 APK、脚本与设备日志放入已被 Git 忽略的 `tmp/`。
