# Apple platform parser fixtures

The current fixtures cover XZ checks and filters, Apple Archive entries, and PBZX chunk decoding. `MANIFEST.txt` records hashes and lengths of decoded data. At commit `383952a1`, the tracked generator reproduced all 11 current outputs byte for byte using Python 3.12.14 and its standard-library `lzma` module. Earlier archived fixture versions have separate provenance. The current XZ streams decode to their recorded digests. The PBZX payload decodes to the checked-in Apple Archive, including its parser-only `dyld` and cache entries.

`generate.py` makes the current set from literal data patterns and deterministic SHAKE-256 output. It requires Python 3 with the standard `lzma` module. It uses no downloaded inputs. The loader-named member begins with Mach-O magic and an invalid CPU type. The cache-named member begins with cache magic and synthetic text. Both members are inert parser data.

| Fixture | Coverage in the current set |
| --- | --- |
| `crc64-multichunk.xz`, `crc32.xz`, `sha256.xz`, `none.xz` | LZMA2 with CRC64, CRC32, SHA-256 and no integrity check |
| `lc0-lp2-pb0.xz` | Custom LZMA2 properties `lc=0`, `lp=2`, `pb=0` |
| `noise.xz` | Incompressible data exercises raw LZMA2 chunks |
| `bcj.xz` | An x86 branch-conversion filter before LZMA2, used by the unsupported-filter test |
| `multiblock.xz` | Several blocks in a single XZ stream |
| `payload.aar`, `payload.pbzx` | Five archive entries and four PBZX chunks, with compressed and raw storage |

From the repository root, regenerate the files in a new directory.

```sh
scratch=$(mktemp -d)
python3 tests/fixtures/apple_platform/generate.py "$scratch/generated"
```

The exact current outputs and their manifest matched the generated files in the private audit. Keep earlier archived inputs for historical comparisons. Compressed byte sequences can vary across encoder versions, so record the Python runtime and native `_lzma` module digest when preparing a release fixture set.

To exercise a newly generated set in a disposable checkout, copy the files there together and run the existing tests.

```sh
cp "$scratch/generated/"* tests/fixtures/apple_platform/
cargo test --test ota_payloads
cargo test --test hostile_inputs apple_platform_payloads_survive_hostile_mutation
```
