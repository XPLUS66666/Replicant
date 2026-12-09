#!/usr/bin/env python3
"""Write the Windows prototype rows that replace the Wine-derived (LGPL) rows.

Zword's `windows` prototype table is generated from MinGW-w64 headers by
`src/bin/zword-protogen.rs`. Twenty-nine of those headers carry a GNU LGPL
notice because they come from Wine. The generator no longer takes function
declarations from them. This script writes the declarations of the same
functions from Microsoft's public API documentation instead, as plain C
(`msdocs-windows.h`), which the generator parses as its own translation unit.

Only facts are recorded: symbol names, parameter names, parameter and return
types, and the documented header. No header or documentation prose is copied.

Sources, in order of preference (see `msdocs-windows-sources.tsv`):

* `sdkapi` - Microsoft Learn reference pages generated from the
  MicrosoftDocs/sdk-api repository (content CC-BY-4.0, code MIT). The
  repository's Markdown has no syntax block, so the rendered page at
  learn.microsoft.com is read.
* `win32` - Markdown in the MicrosoftDocs/win32 repository (content
  CC-BY-4.0, code MIT), whose syntax block is in the file.
* `learn` - other Microsoft Learn reference pages (DirectX SDK and XmlLite
  "previous versions" reference).
* `hand` - declarations written in `HAND_WRITTEN` below from the cited page
  when the page gives the parameters but no usable syntax block.
* `dropped` - no Microsoft documentation of the export was found; the row is
  removed instead of being copied from the LGPL header.

Microsoft's win32metadata (`Windows.Win32.winmd`) was considered first. Its
source repository is MIT, but the NuGet package and GitHub release asset that
carry the `.winmd` declare the Windows SDK licence terms
(`sdk_license.txt`, `requireLicenseAcceptance`), so it is not used.

The documentation syntax blocks omit the calling convention. Every replaced
row was `__stdcall` and the documented functions are WINAPI/STDAPI exports, so
a row gets `__stdcall` unless its syntax says otherwise.

Usage (no third-party Python packages):

    python -I msdocs_windows.py fetch --sources S.tsv --cache DIR \
        --sdkapi SDKAPI_CHECKOUT --win32 WIN32_CHECKOUT
    python -I msdocs_windows.py build --sources S.tsv --cache DIR \
        --sdkapi SDKAPI_CHECKOUT --win32 WIN32_CHECKOUT --known KNOWN.txt \
        --out msdocs-windows.h

`fetch` downloads the Learn pages into DIR (nothing is executed). `build`
reads DIR and the two checkouts and writes the header. `--known` lists the
type names the generator's base translation unit already defines (one per
line; `zword-protogen msdocs-known` prints it).
"""

from __future__ import annotations

import argparse
import html
import re
import sys
import time
import urllib.request
from pathlib import Path

LEARN = "https://learn.microsoft.com/en-us"
USER_AGENT = "zword-protogen-docs/1"

# Declarations written from the cited documentation page because the page has
# no syntax block of its own or documents the generic (TCHAR) name only.
# symbol -> (header, declaration, source page, note)
HAND_WRITTEN: dict[str, tuple[str, str, str, str]] = {
    "DirectSoundCaptureCreate": (
        "dsound.h",
        "HRESULT DirectSoundCaptureCreate(LPCGUID lpcGUID, LPDIRECTSOUNDCAPTURE *lplpDSC, LPUNKNOWN pUnkOuter);",
        f"{LEARN}/previous-versions/windows/desktop/ee416760(v=vs.85)",
        "pre-DirectX 8 form of DirectSoundCaptureCreate8; same parameters with IDirectSoundCapture",
    ),
    "DirectSoundCaptureEnumerateA": (
        "dsound.h",
        "HRESULT DirectSoundCaptureEnumerateA(LPDSENUMCALLBACKA lpDSEnumCallback, LPVOID lpContext);",
        f"{LEARN}/previous-versions/windows/desktop/ee416761(v=vs.85)",
        "ANSI export of the documented generic DirectSoundCaptureEnumerate",
    ),
    "DirectSoundCaptureEnumerateW": (
        "dsound.h",
        "HRESULT DirectSoundCaptureEnumerateW(LPDSENUMCALLBACKW lpDSEnumCallback, LPVOID lpContext);",
        f"{LEARN}/previous-versions/windows/desktop/ee416761(v=vs.85)",
        "Unicode export of the documented generic DirectSoundCaptureEnumerate",
    ),
    "DirectSoundEnumerateA": (
        "dsound.h",
        "HRESULT DirectSoundEnumerateA(LPDSENUMCALLBACKA lpDSEnumCallback, LPVOID lpContext);",
        f"{LEARN}/previous-versions/windows/desktop/ee416763(v=vs.85)",
        "ANSI export of the documented generic DirectSoundEnumerate",
    ),
    "DirectSoundEnumerateW": (
        "dsound.h",
        "HRESULT DirectSoundEnumerateW(LPDSENUMCALLBACKW lpDSEnumCallback, LPVOID lpContext);",
        f"{LEARN}/previous-versions/windows/desktop/ee416763(v=vs.85)",
        "Unicode export of the documented generic DirectSoundEnumerate",
    ),
    "DirectSoundFullDuplexCreate": (
        "dsound.h",
        "HRESULT DirectSoundFullDuplexCreate(LPCGUID pcGuidCaptureDevice, LPCGUID pcGuidRenderDevice, "
        "LPCDSCBUFFERDESC pcDSCBufferDesc, LPCDSBUFFERDESC pcDSBufferDesc, HWND hWnd, DWORD dwLevel, "
        "LPDIRECTSOUNDFULLDUPLEX *ppDSFD, LPDIRECTSOUNDCAPTUREBUFFER8 *ppDSCBuffer8, "
        "LPDIRECTSOUNDBUFFER8 *ppDSBuffer8, LPUNKNOWN pUnkOuter);",
        f"{LEARN}/previous-versions/windows/desktop/ee416764(v=vs.85)",
        "parameters of DirectSoundFullDuplexCreate8, which the DevNotes page for this export refers to",
    ),
}

# Exports with no Microsoft documentation that could be found. Their rows are
# removed rather than taken from the LGPL header.
DROPPED: dict[str, str] = {
    "GetdfDIJoystick": "undocumented dinput8 export",
    "CryptCATGetCatAttrInfo": "undocumented wintrust export",
    "WinHttpFreeProxyResultEx": "undocumented winhttp export",
    "WinHttpFreeProxySettings": "undocumented winhttp export (WinHttpFreeProxySettingsEx is documented)",
    "WinHttpGetProxyForUrlEx2": "undocumented winhttp export",
    "WinHttpGetProxyResultEx": "undocumented winhttp export",
    "WinHttpGetProxySettingsVersion": "undocumented winhttp export",
    "WinHttpIsHostInProxyBypassList": "undocumented winhttp export",
    "WinHttpQueryAuthParams": "undocumented winhttp export",
    "WinHttpReadProxySettings": "undocumented winhttp export",
    "WinHttpWriteProxySettings": "undocumented winhttp export",
    "XAudio2CreateWithVersionInfo": "undocumented xaudio2_9 export behind the inline XAudio2Create",
    "XInputGetCapabilitiesEx": "undocumented xinput1_4 export",
    "XInputGetStateEx": "undocumented xinput1_4 ordinal export",
}

# Type names the function declarations use that neither the base translation
# unit nor a Learn type page defines, written from the cited documentation.
# name -> (declaration, source, type names the declaration uses)
_DS = f"{LEARN}/previous-versions/windows/desktop"
_D3D = f"{LEARN}/windows/win32/api/d3dcommon"
HAND_TYPES: dict[str, tuple[str, str, tuple[str, ...]]] = {
    "ID3DBlob": ("typedef ID3D10Blob ID3DBlob;", f"{_D3D}/nn-d3dcommon-id3d10blob", ("ID3D10Blob",)),
    "LPD3D10BLOB": ("typedef ID3D10Blob *LPD3D10BLOB;", f"{_D3D}/nn-d3dcommon-id3d10blob", ("ID3D10Blob",)),
    "ID3DInclude": ("typedef struct ID3DInclude ID3DInclude;", f"{_D3D}/nn-d3dcommon-id3dinclude", ()),
    "ID3D10Include": ("typedef ID3DInclude ID3D10Include;", f"{_D3D}/nn-d3dcommon-id3dinclude", ("ID3DInclude",)),
    "LPD3D10INCLUDE": ("typedef ID3D10Include *LPD3D10INCLUDE;", f"{_D3D}/nn-d3dcommon-id3dinclude", ("ID3D10Include",)),
    "HINTERNET": ("typedef LPVOID HINTERNET;", f"{LEARN}/windows/win32/winhttp/hinternet-handles-in-winhttp", ()),
    "INTERNET_PORT": ("typedef WORD INTERNET_PORT;", f"{LEARN}/windows/win32/winhttp/internet-port", ()),
    "LPDIRECTSOUND": ("typedef struct IDirectSound *LPDIRECTSOUND;", f"{_DS}/mt708921(v=vs.85)", ()),
    "LPDIRECTSOUND8": ("typedef struct IDirectSound8 *LPDIRECTSOUND8;", f"{_DS}/ee416762(v=vs.85)", ()),
    "LPDIRECTSOUNDBUFFER8": ("typedef struct IDirectSoundBuffer8 *LPDIRECTSOUNDBUFFER8;", f"{_DS}/ee416764(v=vs.85)", ()),
    "LPDIRECTSOUNDCAPTURE": ("typedef struct IDirectSoundCapture *LPDIRECTSOUNDCAPTURE;", f"{_DS}/ee416760(v=vs.85)", ()),
    "LPDIRECTSOUNDCAPTURE8": ("typedef struct IDirectSoundCapture8 *LPDIRECTSOUNDCAPTURE8;", f"{_DS}/ee416760(v=vs.85)", ()),
    "LPDIRECTSOUNDCAPTUREBUFFER8": ("typedef struct IDirectSoundCaptureBuffer8 *LPDIRECTSOUNDCAPTUREBUFFER8;", f"{_DS}/ee416764(v=vs.85)", ()),
    "LPDIRECTSOUNDFULLDUPLEX": ("typedef struct IDirectSoundFullDuplex *LPDIRECTSOUNDFULLDUPLEX;", f"{_DS}/ee416764(v=vs.85)", ()),
    "LPCDSBUFFERDESC": ("typedef const struct DSBUFFERDESC *LPCDSBUFFERDESC;", f"{_DS}/ee416764(v=vs.85)", ()),
    "LPCDSCBUFFERDESC": ("typedef const struct DSCBUFFERDESC *LPCDSCBUFFERDESC;", f"{_DS}/ee416764(v=vs.85)", ()),
    "LPDSENUMCALLBACKA": (
        "typedef BOOL (__stdcall *LPDSENUMCALLBACKA)(LPGUID lpGuid, LPCSTR lpcstrDescription, LPCSTR lpcstrModule, LPVOID lpContext);",
        f"{_DS}/ee416829(v=vs.85)", (),
    ),
    "LPDSENUMCALLBACKW": (
        "typedef BOOL (__stdcall *LPDSENUMCALLBACKW)(LPGUID lpGuid, LPCWSTR lpcstrDescription, LPCWSTR lpcstrModule, LPVOID lpContext);",
        f"{_DS}/ee416829(v=vs.85)", (),
    ),
    "LPDIRECTDRAW": ("typedef struct IDirectDraw *LPDIRECTDRAW;", f"{LEARN}/windows/win32/api/ddraw/nf-ddraw-directdrawcreate", ()),
    "LPDIRECTDRAWCLIPPER": ("typedef struct IDirectDrawClipper *LPDIRECTDRAWCLIPPER;", f"{LEARN}/windows/win32/api/ddraw/nf-ddraw-directdrawcreateclipper", ()),
    # Flag combinations of documented constants, passed as a 32-bit int.
    "PROPVAR_CHANGE_FLAGS": ("typedef int PROPVAR_CHANGE_FLAGS;", f"{LEARN}/windows/win32/api/propvarutil/nf-propvarutil-propvariantchangetype", ()),
    "PROPVAR_COMPARE_FLAGS": ("typedef int PROPVAR_COMPARE_FLAGS;", f"{LEARN}/windows/win32/api/propvarutil/nf-propvarutil-propvariantcompareex", ()),
    "PSTIME_FLAGS": ("typedef int PSTIME_FLAGS;", f"{LEARN}/windows/win32/api/propvarutil/nf-propvarutil-propvarianttofiletime", ()),
    "PROPERTYID": ("typedef int PROPERTYID;", f"{LEARN}/windows/win32/winauto/uiauto-automation-element-propids", ()),
    "EVENTID": ("typedef int EVENTID;", f"{LEARN}/windows/win32/winauto/uiauto-event-ids", ()),
    "IXmlReaderInput": ("typedef IUnknown IXmlReaderInput;", f"{_DS}/ms752859(v=vs.85)", ()),
    "IXmlWriterOutput": ("typedef IUnknown IXmlWriterOutput;", f"{_DS}/ms753133(v=vs.85)", ()),
    # "A pointer to the client-defined callback function"; its parameters are
    # not given on the page.
    "READEMBEDPROC": ("typedef void *READEMBEDPROC;", f"{LEARN}/windows/win32/api/t2embapi/nf-t2embapi-ttloadembeddedfont", ()),
    "WRITEEMBEDPROC": ("typedef void *WRITEEMBEDPROC;", f"{LEARN}/windows/win32/api/t2embapi/nf-t2embapi-ttembedfont", ()),
    # Bit mask of processors ("XAUDIO2_PROCESSOR-typed value ... If multiple
    # bits are specified").
    "XAUDIO2_PROCESSOR": ("typedef UINT32 XAUDIO2_PROCESSOR;", f"{LEARN}/windows/win32/api/xaudio2/nf-xaudio2-xaudio2create", ()),
    "REFWICPixelFormatGUID": ("typedef const GUID *REFWICPixelFormatGUID;", f"{LEARN}/windows/win32/wic/-wic-codec-native-pixel-formats", ()),
    "UiaEventArgs": ("typedef struct UiaEventArgs UiaEventArgs;", f"{LEARN}/windows/win32/api/uiautomationcoreapi/nc-uiautomationcoreapi-uiaeventcallback", ()),
    "D3D10_SHADER_MACRO": ("typedef D3D_SHADER_MACRO D3D10_SHADER_MACRO;", f"{LEARN}/windows/win32/api/d3dcommon/ns-d3dcommon-d3d_shader_macro", ("D3D_SHADER_MACRO",)),
    "D3DCOLOR": ("typedef DWORD D3DCOLOR;", f"{LEARN}/windows/win32/direct3d9/d3dcolor", ()),
    "HCATADMIN": ("typedef HANDLE HCATADMIN;", f"{LEARN}/windows/win32/api/mscat/nf-mscat-cryptcatadminacquirecontext", ()),
    "HCATINFO": ("typedef HANDLE HCATINFO;", f"{LEARN}/windows/win32/api/mscat/nf-mscat-cryptcatadminaddcatalog", ()),
    "HUIANODE": ("typedef HANDLE HUIANODE;", f"{LEARN}/windows/win32/winauto/uiauto-coreapi", ()),
    "HUIAEVENT": ("typedef HANDLE HUIAEVENT;", f"{LEARN}/windows/win32/winauto/uiauto-coreapi", ()),
    "HUIAPATTERNOBJECT": ("typedef HANDLE HUIAPATTERNOBJECT;", f"{LEARN}/windows/win32/winauto/uiauto-coreapi", ()),
    "HUIATEXTRANGE": ("typedef HANDLE HUIATEXTRANGE;", f"{LEARN}/windows/win32/winauto/uiauto-coreapi", ()),
}
# Opaque Windows Web Services objects: `typedef struct _WS_HEAP WS_HEAP;` on
# each type's page of MicrosoftDocs/win32 (desktop-src/wsw/ws-heap.md, ...).
for _name in (
    "WS_CHANNEL", "WS_ERROR", "WS_HEAP", "WS_LISTENER", "WS_MESSAGE", "WS_SERVICE_PROXY",
    "WS_XML_BUFFER", "WS_XML_READER", "WS_XML_WRITER",
):
    HAND_TYPES[_name] = (
        f"typedef struct _{_name} {_name};",
        f"{LEARN}/windows/win32/wsw/{_name.lower().replace('_', '-')}",
        (),
    )

# In C the SDK spells these as macros, so a C declaration has the expansion.
C_MACROS = {
    "REFIID": "const IID *",
    "REFCLSID": "const IID *",
    "REFGUID": "const GUID *",
    "REFFMTID": "const IID *",
    "REFPROPVARIANT": "const PROPVARIANT *",
    "REFVARIANT": "const VARIANT *",
    "REFPROPERTYKEY": "const PROPERTYKEY *",
    "VOID": "void",
}


def cache_name(url: str) -> str:
    return re.sub(r"[^A-Za-z0-9._-]+", "_", url.split("//", 1)[1])[:200] + ".html"


def fetch_url(url: str, cache: Path) -> str:
    path = cache / cache_name(url)
    if path.exists():
        return path.read_text(encoding="utf-8")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=60) as response:
        text = response.read().decode("utf-8")
    path.write_text(text, encoding="utf-8")
    time.sleep(0.2)
    return text


def read_sources(path: Path) -> list[dict[str, str]]:
    rows = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        symbol, header, kind, where = line.split("\t")
        rows.append({"symbol": symbol, "header": header, "kind": kind, "where": where})
    return rows


def learn_url_for_sdkapi(path: str) -> str:
    # sdk-api-src/content/<dir>/<page>.md -> /windows/win32/api/<dir>/<page>
    parts = path.split("/")
    return f"{LEARN}/windows/win32/api/{parts[2]}/{parts[3][:-3]}"


def html_syntax(page: str) -> str | None:
    match = re.search(r'id="syntax"[^>]*>.*?<pre><code[^>]*>(.*?)</code></pre>', page, re.S)
    if not match:
        match = re.search(r"<pre[^>]*>\s*<code[^>]*>(.*?)</code>", page, re.S)
    if not match:
        return None
    return html.unescape(re.sub(r"<[^>]+>", "", match.group(1)))


def markdown_syntax(text: str) -> str | None:
    match = re.search(r"```(?:cpp|C\+\+|c\+\+|C)\s*\n(.*?)```", text, re.S)
    return match.group(1) if match else None


def page_syntax(row: dict[str, str], cache: Path, sdkapi: Path, win32: Path) -> str:
    kind, where = row["kind"], row["where"]
    if kind == "sdkapi":
        text = html_syntax(fetch_url(learn_url_for_sdkapi(where), cache))
    elif kind == "win32":
        text = markdown_syntax((win32 / where).read_text(encoding="utf-8"))
    elif kind == "learn":
        text = html_syntax(fetch_url(where, cache))
    else:
        raise SystemExit(f"{row['symbol']}: no syntax for kind {kind}")
    if text is None:
        raise SystemExit(f"{row['symbol']}: no syntax block in {where}")
    return text


# --- C declaration normalisation -------------------------------------------

DROP_WORDS = {
    "WINAPI", "STDAPICALLTYPE", "CALLBACK", "APIENTRY", "WINHTTPAPI", "WINAPI_INLINE",
    "EXTERN_C", "extern", "PSSTDAPI_", "DECLSPEC_IMPORT", "WINBASEAPI", "WINUSERAPI",
    "PROPSYSAPI", "PSSTDAPICALLTYPE", "STDMETHODCALLTYPE", "WINOLEAPI", "D3DCOMPILERAPI",
    "UIAutomationCoreAPI", "IMAGEAPI", "WSAAPI", "NTAPI", "__declspec(dllimport)", "AMOVIEAPI",
}


def strip_annotations(text: str) -> str:
    text = re.sub(r"//[^\n]*", "", text)
    text = re.sub(r"/\*.*?\*/", "", text, flags=re.S)
    # SAL in brackets at the start of a parameter: `[in, optional]`.
    text = re.sub(r"(^|[(,])\s*\[[^\]]*\]", r"\1 ", text, flags=re.M)
    # SAL macros: `_In_`, `_Out_writes_bytes_(n)`, ...
    text = re.sub(r"\b_(?:In|Out|Inout|Reserved|Ret|Outptr|COM_Outptr|Deref|Pre|Post|Check|Must|Success|Field|Frees|Post_invalid)\w*_?(?:\([^()]*(?:\([^()]*\)[^()]*)*\))?", " ", text)
    return text


def normalise(symbol: str, syntax: str) -> tuple[str, str]:
    """Return (return type text, parameter list text) for `symbol`."""
    text = strip_annotations(syntax)
    text = text.replace("__declspec(dllimport)", " ")
    head, sep, rest = text.partition(symbol + "(")
    if not sep:
        head, sep, rest = text.partition(symbol + " (")
    if not sep:
        raise SystemExit(f"{symbol}: name not found in syntax: {syntax!r}")
    depth = 1
    for index, char in enumerate(rest):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                params = rest[:index]
                break
    else:
        raise SystemExit(f"{symbol}: unbalanced syntax")
    head = head.strip().splitlines()[-1] if head.strip() else ""
    stdapi = re.search(r"\b\w*STDAPI_\(\s*([^)]*)\)", head)
    if stdapi:
        ret = stdapi.group(1)
    elif re.search(r"\b\w*STDAPI\b", head):
        ret = "HRESULT"
    else:
        ret = head
    words = [word for word in ret.split() if word not in DROP_WORDS]
    ret = expand_macros(" ".join(words).strip())
    if not ret:
        raise SystemExit(f"{symbol}: no return type in {syntax!r}")
    params = expand_macros(" ".join(params.split()))
    params = re.sub(r"\s*,\s*", ", ", params).strip()
    if params == "":
        params = "void"
    return ret, params


def expand_macros(text: str) -> str:
    return re.sub(
        r"\b(" + "|".join(C_MACROS) + r")\b", lambda match: C_MACROS[match.group(1)], text
    )


def convention(syntax: str) -> str:
    if re.search(r"\b(__cdecl|WINAPIV|CDECL)\b", syntax):
        return "__cdecl"
    return "__stdcall"


IDENT = re.compile(r"[A-Za-z_]\w*")
C_WORDS = {
    "const", "volatile", "void", "char", "short", "int", "long", "float", "double",
    "signed", "unsigned", "struct", "union", "enum", "__stdcall", "__cdecl",
}


def type_names(params: str, ret: str) -> set[str]:
    names: set[str] = set()
    for part in [ret] + ([] if params == "void" else split_params(params)):
        words = IDENT.findall(re.sub(r"\[[^\]]*\]", "", part))
        if part is not ret and len(words) > 1:
            words = words[:-1]  # the last word is the parameter name
        for word in words:
            if word not in C_WORDS:
                names.add(word)
    return names


def split_params(params: str) -> list[str]:
    out, depth, start = [], 0, 0
    for index, char in enumerate(params):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
        elif char == "," and depth == 0:
            out.append(params[start:index].strip())
            start = index + 1
    out.append(params[start:].strip())
    return [part for part in out if part and part != "..."]


# --- type pages -------------------------------------------------------------


def type_page_index(sdkapi: Path) -> dict[str, list[str]]:
    """Lower-case type name to its sdk-api pages (`ns-`, `ne-`, `nc-`, `nn-`).

    Only the file list of the checkout is read (`git ls-tree`), so a sparse
    or blob-less clone is enough: the content comes from the Learn pages.
    """
    import subprocess

    listing = subprocess.run(
        ["git", "-C", str(sdkapi), "ls-tree", "-r", "--name-only", "HEAD", "sdk-api-src/content"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout
    index: dict[str, list[str]] = {}
    for path in sorted(listing.splitlines()):
        match = re.fullmatch(r"sdk-api-src/content/[^/]+/(n[secn])-[^-]+-(.+)\.md", path)
        if match:
            index.setdefault(match.group(2), []).append(path)
    return index


def type_declarations(
    needed: set[str], known: set[str], cache: Path, sdkapi: Path, report: list[str]
) -> list[tuple[str, str, str]]:
    """(name, declaration, source) for every needed type, in dependency order."""
    index = type_page_index(sdkapi)
    done: dict[str, tuple[str, str]] = {}
    order: list[str] = []
    pending = sorted(needed - known)
    prefetched: set[str] = set()
    while pending:
        batch = [name for name in pending if name not in prefetched]
        if batch:
            prefetch(
                [url for name in batch for url in candidate_urls(name, index)], cache
            )
            prefetched.update(batch)
        name = pending.pop(0)
        if name in done or name in known:
            continue
        if name in HAND_TYPES:
            declaration, source, hand_uses = HAND_TYPES[name]
            uses = set(hand_uses)
        else:
            declaration, source, uses = page_type(name, index, cache)
            if declaration is None:
                report.append(f"unresolved type {name}")
                continue
        uses = uses - known - {name}
        for use in sorted(uses - set(done)):
            if use not in pending:
                pending.append(use)
        done[name] = (declaration, source, uses)
        order.append(name)
    # Emit a declaration after the ones it uses.
    emitted: list[str] = []
    remaining = sorted(order)
    while remaining:
        ready = [name for name in remaining if all(use in emitted or use not in done for use in done[name][2])]
        if not ready:
            raise SystemExit(f"type declarations depend on each other: {remaining}")
        emitted.extend(ready)
        remaining = [name for name in remaining if name not in ready]
    return [(name, done[name][0], done[name][1]) for name in emitted]


def candidates_for(name: str, index: dict[str, list[str]]) -> tuple[list[str], str | None]:
    lower = name.lower()
    candidates = index.get(lower, [])
    if candidates:
        return candidates, None
    # Pointer aliases (`PWS_XML_STRING`, `LPD3D10_SHADER_MACRO`) are named on
    # the closing line of the target type's page.
    for prefix in ("lp", "p"):
        if lower.startswith(prefix) and index.get(lower[len(prefix):]):
            return index[lower[len(prefix):]], name
    return [], None


def page_kind(path: str) -> str:
    return path.rsplit("/", 1)[1][:2]


def candidate_urls(name: str, index: dict[str, list[str]]) -> list[str]:
    return [
        learn_url_for_sdkapi(path)
        for path in candidates_for(name, index)[0]
        if page_kind(path) != "nn"
    ]


def prefetch(urls: list[str], cache: Path) -> None:
    """Download pages not yet in the cache, eight at a time."""
    from concurrent.futures import ThreadPoolExecutor

    missing = [url for url in dict.fromkeys(urls) if not (cache / cache_name(url)).exists()]

    def get(url: str) -> None:
        try:
            fetch_url(url, cache)
        except OSError as error:
            print(f"fetch failed: {url}: {error}", file=sys.stderr)

    with ThreadPoolExecutor(8) as pool:
        list(pool.map(get, missing))


def page_type(name: str, index: dict[str, list[str]], cache: Path):
    candidates, pointer = candidates_for(name, index)
    for path in candidates:
        url = learn_url_for_sdkapi(path)
        if page_kind(path) == "nn":
            # A documented COM interface; in C it is a struct of that name.
            if pointer is None:
                return f"typedef struct {name} {name};", url, set()
            continue
        try:
            syntax = html_syntax(fetch_url(url, cache))
        except OSError:
            continue
        if syntax is None:
            continue
        kind = path.rsplit("/", 1)[1][:2]
        result = declaration_from_syntax(kind, name, pointer, syntax)
        if result is not None:
            declaration, uses = result
            return declaration, url, uses
    return None, None, set()


def declaration_from_syntax(kind: str, name: str, pointer: str | None, syntax: str):
    text = strip_annotations(syntax)
    if kind in ("ns", "ne"):
        word = "struct" if kind == "ns" else "enum"
        first = re.search(r"typedef\s+(struct|union|enum)\s+(\w+)?", text)
        last = re.search(r"\}\s*([^;{}]*);\s*$", text.strip() + "\n")
        plain = re.match(r"\s*(struct|union|enum)\s+(\w+)\s*\{", text)
        if not first and plain and plain.group(2) == name and pointer is None:
            # `struct UiaCacheRequest { ... };`: C code names it `struct X`.
            return f"typedef {plain.group(1)} {name} {name};", set()
        if not first or not last:
            return None
        word = first.group(1)
        tag = first.group(2) or name
        names = [part.strip() for part in last.group(1).split(",")]
        target = pointer or name
        for declared in names:
            stars = len(declared) - len(declared.lstrip("*"))
            bare = declared.lstrip("* ").strip()
            if bare == target:
                return f"typedef {word} {tag} {'*' * stars}{bare};", set()
        # Some pages print `} ;` without the typedef name; the page is the
        # type's own, so its tag names it.
        if names == [""] and pointer is None and tag.lstrip("_") == name:
            return f"typedef {word} {tag} {name};", set()
        return None
    if kind == "nn":
        if pointer:
            return None
        return f"typedef struct {name} {name};", set()
    if kind == "nc":
        if pointer:
            return None
        match = re.search(r"\n\s*([^\n;]*?)\b(\w+)\s*\((.*?)\)\s*(?:\{|;|$)", "\n" + text, re.S)
        if not match:
            return None
        ret = expand_macros(
            " ".join(w for w in match.group(1).split() if w not in DROP_WORDS) or "void"
        )
        params = expand_macros(" ".join(match.group(3).split()))
        params = re.sub(r"\s*,\s*", ", ", params).strip() or "void"
        return (
            f"typedef {ret} (__stdcall *{name})({params});",
            type_names(params, ret),
        )
    return None


# --- commands ---------------------------------------------------------------


def command_fetch(args) -> None:
    args.cache.mkdir(parents=True, exist_ok=True)
    for row in read_sources(args.sources):
        if row["kind"] in ("sdkapi", "learn"):
            page_syntax(row, args.cache, args.sdkapi, args.win32)


def command_build(args) -> None:
    known = {
        line.strip()
        for line in args.known.read_text(encoding="utf-8").splitlines()
        if line.strip()
    }
    functions: list[tuple[str, str, str, str]] = []
    needed: set[str] = set()
    report: list[str] = []
    for row in read_sources(args.sources):
        symbol = row["symbol"]
        if row["kind"] == "dropped":
            continue
        if row["kind"] == "hand":
            header, declaration, source, _note = HAND_WRITTEN[symbol]
            syntax = declaration
        else:
            syntax = page_syntax(row, args.cache, args.sdkapi, args.win32)
            source = (
                learn_url_for_sdkapi(row["where"]) if row["kind"] == "sdkapi" else row["where"]
            )
        ret, params = normalise(symbol, syntax)
        needed |= type_names(params, ret)
        functions.append(
            (row["header"], f"{ret} {convention(syntax)} {symbol}({params});", symbol, source)
        )
    types = type_declarations(needed, known, args.cache, args.sdkapi, report)
    # A callback page declares a function. The SDK names either the function
    # type (`UiaEventCallback *pCallback`) or a pointer to it
    # (`WINHTTP_STATUS_CALLBACK lpfn`); the parameters that use the name say
    # which.
    uses = " ".join(declaration for _header, declaration, _symbol, _source in functions)
    uses += " " + " ".join(declaration for _name, declaration, _source in types)
    adjusted = []
    for name, declaration, source in types:
        pointer_form = f"(__stdcall *{name})("
        if pointer_form in declaration and re.search(rf"\b{re.escape(name)}\s*\*", uses):
            declaration = declaration.replace(pointer_form, f"(__stdcall {name})(")
        adjusted.append((name, declaration, source))
    types = adjusted
    out = [
        "/* @generated by scripts/prototypes/msdocs_windows.py from Microsoft's public API",
        " * documentation; see docs/prototype-sources.md. Facts only: names, parameter",
        " * and return types. Regenerate instead of editing. */",
        '# 1 "msdocs/types"',
    ]
    for name, declaration, source in types:
        out.append(f"/* {source} */")
        out.append(declaration)
    for header, declaration, symbol, source in sorted(functions):
        out.append(f'# 1 "msdocs/{header}"')
        out.append(f"/* {source} */")
        out.append(declaration)
    # The generator parses preprocessed GCC C, where WINAPI is an attribute.
    text = "\n".join(out) + "\n"
    text = re.sub(r"\b__(stdcall|cdecl)\b", r"__attribute__((__\1__))", text)
    args.out.write_text(text, encoding="utf-8", newline="\n")
    for line in report:
        print(line, file=sys.stderr)
    print(f"{len(functions)} functions, {len(types)} types, {len(report)} unresolved")


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="command", required=True)
    for name in ("fetch", "build"):
        command = sub.add_parser(name)
        command.add_argument("--sources", type=Path, required=True)
        command.add_argument("--cache", type=Path, required=True)
        command.add_argument("--sdkapi", type=Path, required=True)
        command.add_argument("--win32", type=Path, required=True)
        if name == "build":
            command.add_argument("--known", type=Path, required=True)
            command.add_argument("--out", type=Path, required=True)
    args = parser.parse_args()
    {"fetch": command_fetch, "build": command_build}[args.command](args)


if __name__ == "__main__":
    main()
