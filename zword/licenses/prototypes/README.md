# Prototype source attribution

These upstream notices document sources used to generate Zword's embedded
prototype tables. The entries below record the notices recovered during the
review. The distribution review for the generated data remains open in
docs/release-prototype-provenance.md.

## Windows

- MinGW-w64-14.0.0-COPYING.txt is the exact root COPYING file from the
  upstream v14.0.0 tag. Source:
  https://github.com/mingw-w64/mingw-w64/blob/v14.0.0/COPYING. Its SHA-256 is
  99a69660981156c21336fdb5661f89341b013c94e4bf9e1c7467b4745718397f.
  The file describes package-wide ZPL 2.1 terms with marked public-domain,
  BSD and LGPL exceptions. Including it preserves the upstream notice; it does
  not settle which terms apply to Zword's generated declaration rows.
- MinGW-w64-14.0.0-DISCLAIMER.txt and MinGW-w64-14.0.0-DISCLAIMER.PD.txt are
  the exact package notices from the MinGW-w64 v14.0.0 tag. They are referenced
  by the matching WinLibs 14.0.0 UCRT declaration headers and IDLs.
- MinGW-w64-14.0.0-header-notices.txt contains 13 selected notice blocks from
  those headers. Each block names its upstream source and how many rows record
  that declaration header. The selection covers 11 public-domain, one ZPL 2.1
  and one MIT-style notice. The blocks preserve the original text with LF
  newlines. The 29 LGPL (Wine-derived) blocks were removed with the rows they
  covered: the generator no longer takes declarations from any header or IDL
  with an LGPL notice (docs/prototype-sources.md).
- MicrosoftDocs-LICENSE-CODE.txt is the MIT licence of the code in the
  MicrosoftDocs/sdk-api and MicrosoftDocs/win32 documentation repositories
  (their prose is CC-BY-4.0). The 404 rows that replace the LGPL rows were
  written from Microsoft's API documentation
  (scripts/prototypes/msdocs_windows.py); they record names, parameter and
  return types only.
- MinGW-w64-14.0.0-AUTHORS.txt is the exact AUTHORS file from the upstream
  v14.0.0 tag, referenced by that tag's DISCLAIMER. Source:
  https://github.com/mingw-w64/mingw-w64/blob/v14.0.0/AUTHORS. Its SHA-256 is
  8f308316e7a94b8410f871868bd3948f126526dc1775aeee97a0e365f9a0fd9f.
  This adds a local copy of the attribution file named by the disclaimer. It
  does not decide whether or on what terms the generated table may be distributed.

## POSIX

The `posix` table no longer contains rows derived from the GNU C Library
(LGPL-2.1-or-later) or libxcrypt (LGPL-2.1-or-later). Those 2,848 rows were
replaced (or dropped, where no permissive source exists and no benchmark
binary imports the name) on branch `agent/posix-relicense` (docs/prototype-sources.md):
`zword-protogen regen` now fails if the POSIX unit reads any header with an
LGPL or GNU C Library notice, and the glibc and libxcrypt notice files
(Ubuntu-libc6-dev-copyright.txt, Ubuntu-libc6-dev-header-notices.txt,
Ubuntu-libcrypt-dev-copyright.txt, LGPL-2.1.txt) were removed with the rows.
glibc's and libxcrypt's shared objects are still read for their export
names, which select the rows; no header text of either is used.

| Notice file | Source | Used for |
| --- | --- | --- |
| musl-1.2.6-COPYRIGHT.txt | musl 1.2.6 release tarball, `COPYRIGHT` (MIT; the public headers may be used without attribution) | the musl header declarations and the parameter names taken from musl's own function definitions |
| FreeBSD-15.1.0-COPYRIGHT.txt | freebsd-src release/15.1.0 (`96841ea0`), `COPYRIGHT` | the FreeBSD declarations in scripts/prototypes/posix-bsd.h |
| FreeBSD-15.1.0-header-notices.txt | the copyright and licence comment of each of the 23 FreeBSD files used (BSD-2-Clause, BSD-3-Clause, ISC) | the same |
| Ubuntu-libexpat1-dev-copyright.txt | libexpat1-dev (Expat MIT) | expat.h |
| Ubuntu-libselinux1-dev-copyright.txt | libselinux1-dev (public domain) | selinux/selinux.h, selinux/context.h, selinux/label.h |
| Ubuntu-zlib1g-dev-copyright.txt | zlib1g-dev (zlib licence) | zlib.h, zconf.h |

The rows written by hand (scripts/prototypes/posix-facts.h and
posix-abi.h) record facts from the POSIX specification, the Linux Standard
Base, the System V psABI supplements and the manual pages: names, parameter
and return types. They copy no text and need no notice.

Each Ubuntu file preserves the package's copyright record. The records can
include terms for package files outside Zword's declaration coverage.
