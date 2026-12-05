# 公开可复现混淆语料基线（Public Corpus Lane）

> **边界声明**：本页描述的是**仓库自带源码、使用固定 ProGuard 配置生成的 MIT 许可开源混淆语料**。它的作用是让任何第三方在无需授权样本的前提下，离线或联网复验 `jdec` 的反编译、控制流重写与双引擎差分等价门禁，**不代表真实商业重混淆器（ZKM 27 / custom BVM / JNIC）的强度，也不与 `docs/RESEARCH_LINE.md` 中外置真实语料（HMCL / NeoRaven / Flux）的结果混表**。

## 为什么单列公开语料层

`benchmark.py` 验证纯生成式 Java 夹具，而 `HMCL-3.15.2.exe` 等商业体量真实样本受版权与许可限制无法入库。公开语料层填补中间层：源码完全自研开源（MIT），配置与混淆产物均可合法随源码分发，任何人只需一条命令即可从源码重编或在离线状态下验证全套门禁。

## 组成文件

| 路径 | 作用 |
| --- | --- |
| `corpora/public/src/io/jdec/corpus/*.java` | MIT 自研 Java 8 语料源码（含枚举分发、RPN 栈式求值、多分支字符串 switch、位运算常量与集合 Stream/lambda） |
| `corpora/public/proguard.pro` | 固定 ProGuard 7.6.1 混淆配置（`-dontoptimize -overloadaggressively -allowaccessmodification -repackageclasses 'o'`） |
| `corpora/public/public-lane-proguard.jar` | 按上述源码与配置实际生成的混淆产物（`6,295 B`，SHA-256 `c58e22c1a5d67bebb643ad61bc10f3ca1f2abd771517e6c7562c54c3f515fbf3`） |
| `corpora/public/mapping.txt` | 对应的 ProGuard 类/方法名映射参考表 |
| `scripts/public_corpus.py` | 公开语料自动化验收脚本（离线验证 & `--rebuild` 联网重编译验证） |

## 复现方式

### 1. 离线直接复验（零网络要求，约 0.5s）

```bash
python scripts/public_corpus.py
```

脚本按顺序执行并断言全部通过：
1. `jdec probe corpora/public/public-lane-proguard.jar`（检出 `goto-flood; overload-collision`）
2. `jdec deflat ... -o deflat.jar --rewritten rewritten.txt`（重写控制流并重算 StackMapTable）
3. `jdec reasons` / `jdec ircheck deflat.jar` / `jdec verify deflat.jar`（重放校验 + 逐字节校验 + `-Xverify:all`）
4. `jdec behave ... --derive --from rewritten.txt --execute --engine both`（JVM + 字节码解释器双引擎行为等价对拍）
5. **负控验证**：对重写类常量池整数常量翻转 1 bit，断言 `behave --engine both` 必须检出行为差异（`returncode == 1`）

### 2. 从源码 + Maven Central 从零重编再验证

```bash
python scripts/public_corpus.py --rebuild --json public_corpus_report.json
```

`--rebuild` 会自动从 Maven Central 拉取固定 SHA-256 指纹的 **ProGuard 7.6.1**（`proguard-base-7.6.1.jar` 等 7 个工件），使用本机 `javac --release 8` 重新编译 `corpora/public/src/`、重新运行 ProGuard 混淆，并再次走完上述全部门禁与负控。

## 当前实测记录（2026-12-05，JDK 21 / Windows 11）

- **混淆产物**：`corpora/public/public-lane-proguard.jar`（5 个类：`PublicApi` + 重命名与重载碰撞包 `o/{a,b,c,d}`）
- **`deflat` 重写**：`5` 个方法 across `5` classes（全部产出可重放 derivation 并通过 `-Xverify:all`）
- **`ircheck` / `verify` / `reasons`**：全部退出码 `0`（`22/22` Code 数组逐字节相等，`5/5` 类通过校验）
- **`behave --engine both`**：派生 `20/20` 用例一致（全部返回具体值），双引擎并集 **`3/3 = 100.0%`**（`union nodeny = 3/3 = 100.0%`，`union value = 3/3 = 100.0%`，**`diffs = 0`**）
- **负控**：`DIFF detected`（退出码 `1`，证明并集门禁在公开真实混淆产物上不恒真）
