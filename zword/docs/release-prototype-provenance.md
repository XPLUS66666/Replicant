# Release provenance for the embedded prototype tables

This review covers the Windows and POSIX tables at revision
`405b42e31df629b0be6ec947dffe8e541438b786` with database digest
`sha256:c12b3517221930559e0a629113787cf299b39065168f019b8d4cc441a87e8c3e`.
The data is compiled into Zword and has separate provenance from the Cargo
dependency inventory.

## What the tables retain

[The generator](../src/bin/zword-protogen.rs) maps declarations to encoded
symbols, typedef names and type structure, parameter names, calling conventions,
variadic and return attributes, and normalized declaration header names. Export
names and forwarders contribute lookup names. Generation discards header
comments, macro definitions, function bodies and structure layouts. The generator
uses typedefs and macro expansion from the preprocessing environment. The
stored header records the declaration's origin.

Run `cargo run --locked --bin zword-protogen -- dump` to recover each row's ID,
family, declaration header and rendered declaration. The checked-in
[Windows table](../src/decompile/protos/win32.rs) and
[POSIX table](../src/decompile/protos/libc.rs) also retain manual and alias flags.
This review decoded the stored header offsets and counted all 18,793 rows.
[The generation documentation](prototype-sources.md) lists the input bundles,
manual declarations and export sources.

## Windows declaration sources

The installed WinLibs bundle reported the recorded MinGW-w64 14.0.0 UCRT build.
All 310 named headers resolved under that bundle. For WIDL-generated headers,
the banner gave an IDL path and the corresponding MinGW-w64 v14.0.0 IDL supplied
the source notice. For example, `wincodec.h` names
[its Wine-derived IDL](https://github.com/mingw-w64/mingw-w64/blob/v14.0.0/mingw-w64-headers/include/wincodec.idl),
which carries an LGPL notice.

The exact [MinGW-w64 v14.0.0 root COPYING file](../licenses/prototypes/MinGW-w64-14.0.0-COPYING.txt)
is bundled with the prototype notices. It describes package-wide ZPL 2.1 terms
and marked public-domain, BSD and LGPL exceptions. Its presence does not decide
which terms apply to the generated rows or whether the source and binary notice
obligations are complete; that review remains open.

| Source notice | Headers | Rows |
| --- | ---: | ---: |
| Public-domain declarations, including [MinGW-w64's DISCLAIMER.PD](https://github.com/mingw-w64/mingw-w64/blob/v14.0.0/DISCLAIMER.PD) and ReactOS headers | 197 | 11,227 |
| [MinGW-w64's ZPL 2.1 disclaimer](https://github.com/mingw-w64/mingw-w64/blob/v14.0.0/DISCLAIMER) | 82 | 3,851 |
| Explicit ZPL 2.1 in `winusb.h` | 1 | 31 |
| MIT-style notice in `pthread_time.h` | 1 | 15 |
| Manual declarations | — | 33 |
| Microsoft API documentation (MicrosoftDocs code MIT, prose CC-BY-4.0; Learn reference pages), replacing the LGPL rows | — | 404 |

The 418 rows that came from the 29 Wine-derived headers with an
[LGPL 2.1 or later](https://opensource.org/license/lgpl-2-1) notice (14 direct
headers and 15 source IDLs) were removed on branch `agent/proto-relicense`. The
generator no longer reads declarations from LGPL-noticed headers; 404 of the
functions were declared again from Microsoft's documentation and 14
undocumented exports were dropped. See
[the generation documentation](prototype-sources.md#rows-written-from-microsofts-documentation-replacing-the-lgpl-rows).
The counts above this paragraph are from the review revision named at the top.

The declaring header supplies the notice source for an alias as well. The
Windows table has 196 rows marked as aliases, including entries generated from
Windows DLL export forwarders. The generation record accounts for 82 rows from
that step. The manual declarations and the forwarder names retain the source
provenance documented in the generation record.

## POSIX declaration sources

The POSIX table was regenerated on branch `agent/posix-relicense` (database
digest `sha256:d404a20bdd2fed7d224dda223043559ab603817cd63b4a974c970d1cea2eb959`).
The 2,838 rows that came from glibc headers (`libc6-dev`) and the 10 from
libxcrypt's `crypt.h` (`libcrypt-dev`), both LGPL 2.1 or later, were replaced
or dropped; the generator now refuses a POSIX unit that reads a header with an
LGPL or GNU C Library notice, or any file outside its prepared inputs. Counts
are from the regenerated table (2,067 rows):

| Source | Version | Rows | Source notice |
| --- | --- | ---: | --- |
| musl release tarball | 1.2.6, SHA-256 `d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a` | 1,453 | [MIT](../licenses/prototypes/musl-1.2.6-COPYRIGHT.txt) |
| FreeBSD headers | release/15.1.0 `96841ea08dcfa84b954a32dc5ae1a26c28966cf4`, per-file SHA-256 in `posix_sources.py` | 117 | [BSD-2-Clause, BSD-3-Clause, ISC](../licenses/prototypes/FreeBSD-15.1.0-header-notices.txt) |
| `libselinux1-dev` | `3.5-2ubuntu2.1` | 189 | Ubuntu's libselinux public-domain notice and disclaimer |
| `zlib1g-dev` | `1:1.3.dfsg-3.1ubuntu2.3` | 88 | [zlib license](https://github.com/madler/zlib/blob/v1.3.1/LICENSE) |
| `libexpat1-dev` | `2.6.1-2ubuntu0.8` | 68 | [Expat MIT notice](https://github.com/libexpat/libexpat/blob/R_2_6_1/expat/COPYING) |
| Declarations written as facts (`scripts/prototypes/posix-facts.h`) | — | 106 | POSIX.1-2024, LSB Core 5.0, man pages; no text copied |
| glibc ABI aliases (`__isoc99_*`, `__isoc23_*`, `__longjmp_chk`, `__xpg_sigpause`) | — | 46 | copies of the target row |

glibc ABI types that differ from musl's x86-64 headers are written as facts in
`scripts/prototypes/posix-abi.h`. The export lists of the Ubuntu 24.04
`libc6`, `libcrypt1`, `libacl1`, `zlib1g`, `libexpat1` and `libselinux1`
shared objects select which names get a row; they contribute names only. The
1,160 dropped names and every difference of the remaining rows are listed in
`scripts/prototypes/posix-diff.tsv` and explained in
[the generation documentation](prototype-sources.md#family-posix).

## Open distribution review

Keep this record with the table review. Apply Zword's Apache 2.0 notice to
Zword-owned code. Record the notices and any additional redistribution terms
that apply to the generated tables independently of Cargo notices. The tables
contain normalized declaration data, including copied identifier spellings.
The source notices establish where those fields came from. A redistribution
determination still needs to assess which terms apply to the actual generated
data, including the manual declarations, and check the exact source package
texts where a notice is needed. Make that determination for both the public
source snapshot and binaries, which embed the rows. If the applicable rights or
terms for a group cannot be established, use a replacement from sources with
verified redistribution terms or omit that group from the public build and
verify the resulting coverage separately.
