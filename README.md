# Replicant

先看懂，再重造。二合一：**zword 反编译引擎** + **replica 干净房间重建流程**。

- `zword/`：二进制反编译引擎（上游 [sai2fast/zword](https://github.com/sai2fast/zword)，Apache-2.0，commit `13399e63690f`，v0.1.0）。给 AI agent 用的反编译器：整二进制秒级反编译、每个答案带原始字节证据、输出带类型的 C 伪代码。支持 ELF/PE/Mach-O、.NET CIL、DEX、JVM、WASM 等。
- `replica/`：理解一个已发布应用或二进制、再把它重建成自己的版本的工作流（原来 leanrea + replica 两个流程合并而成）。理解和建造之间隔着一道证据墙：只有行为规格能过墙，反编译代码、原字符串、原图、原商标绝不贴进克隆里。
- `build/`：离线编译用的依赖预取脚本。

## 为什么二合一

replica 理解二进制那段原来没有反编译器可用（Ghidra 在这台机上没有，只能靠 objdump、strings 看个大概）。zword 正好补上这个缺口：一次调用就能找函数、反编译、找调用者，答案还标完整/部分、看到的/推断的，正好对上 replica 证据墙分开记的规矩。主攻原生 ELF/PE/Mach-O；.NET、安卓包仍以 ilspycmd、jadx 为主。

## 编译

需要 Rust 1.98+。本仓库不含 `vendor/`（234 个 crate）和 `target/`，按下面离线方式编译：

```bash
python3 build/fetch-vendor.py   # 用 curl 预取依赖，sha256 对 Cargo.lock 校验
cargo install --locked --offline --path zword --bin zword --bin zword-mcp \
  --config 'source.crates-io.replace-with="vendored-sources"' \
  --config 'source.vendored-sources.directory="$PWD/zword/vendor"'
```

（cargo 自身下载器走某些出口代理会卡死，所以依赖要先用 curl 预取。）

## 编译好的二进制

二进制不进 git（单个文件几十 MB），自己编译，或核对下面这组已验证构建的 sha256：

- `zword` v0.1.0 (commit 13399e63690f)：`05d7965476833fa5dfc65d51cd849a628121441985631dbdb9865236adbcd84b`（45187880 字节）
- `zword-mcp` v0.1.0 (commit 13399e63690f)：`deefd3b1897fed10f9e139c98340434b04d46d5641307038b4256523947584d8`（64330992 字节）

## 常用命令

```bash
zword find-function ./app parse_header        # 找函数在哪、能不能反编译
zword decompile ./app parse_header --text     # 反编译一个函数，看伪代码
zword callers ./app parse_header              # 谁调用它
zword find-string ./app 'usage:'              # 哪个函数用了这个字符串
zword sweep-export ./app --output app.tsv     # 全二进制反编译导出
```

完整命令列表：`zword --help`。

## 许可与来源

- `zword/`：Apache-2.0，见根目录 `LICENSE`；上游版权归 sai2fast/zword 所有。
- `replica/`：工作流是我们自己的整理，原 leanrea / replica 两份 MIT 许可原文见 `replica/LICENSE-MIT-ORIGINAL-LEANREA` 与 `replica/LICENSE-MIT-ORIGINAL-REPLICA`。

## 没放进来的东西

- `target/`（编译输出）、`vendor/`（234 个依赖，用 `build/fetch-vendor.py` 重新拉）、`benchmarks/`（82 MB 测试数据）。
- 二进制文件推不进 git：`docs/assets/` 的 4 张图、`fuzz-local/findings/` 的崩溃样本、`tests/fixtures/` 的二进制测试固件都没进来（zword/README.md 里的图已改成指向上游地址，正常显示）；需要跑完整测试的话去上游仓库取。
