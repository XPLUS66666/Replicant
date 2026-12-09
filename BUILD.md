# 编译说明

```bash
python3 build/fetch-vendor.py   # curl 预取 234 个依赖到 zword/vendor/，sha256 对 Cargo.lock 校验
cargo install --locked --offline --path zword --bin zword --bin zword-mcp \
  --config 'source.crates-io.replace-with="vendored-sources"' \
  --config 'source.vendored-sources.directory="$PWD/zword/vendor"'
```

注意：

- 需要 Rust 1.98+（仓库 `zword/rust-toolchain.toml` 钉 1.98.1；实测 stable 1.99.1 可用，加 `RUSTUP_TOOLCHAIN=stable`）。
- 全量编译约 25 分钟（4 核、CARGO_BUILD_JOBS=2）。
- `~/.cargo/bin` 不在默认 PATH 里，调用用绝对路径，或先 `export PATH="$HOME/.cargo/bin:$PATH"`。
