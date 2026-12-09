//! Generator and inspection tool for the embedded prototype database
//! (`src/decompile/protos`).
//!
//! `regen` runs the installed C preprocessors over small umbrella translation
//! units, parses the function declarations and the typedefs they use with a
//! restricted C declaration parser, keeps the declarations whose names a
//! library on this machine actually exports, and writes the tables as Rust
//! source. Only API facts are kept (names, types, parameter names, calling
//! convention, `noreturn`); no header text is copied. Declarations from
//! headers with an LGPL notice (the Wine-derived MinGW-w64 headers) are not
//! used; those functions are declared from Microsoft's documentation in
//! `scripts/prototypes/msdocs-windows.h` instead. The `posix` table is built
//! from the musl release headers (MIT), FreeBSD headers (BSD/ISC) and
//! declarations written as facts (`scripts/prototypes/posix-*.h`); a POSIX
//! unit that reads a glibc, libxcrypt or other LGPL-noticed header, or any
//! file outside its prepared inputs, is refused. The exact inputs are
//! recorded in `docs/prototype-sources.md`.
//!
//! The other subcommands read the compiled-in tables: `imports` lists a
//! binary's imported or exported names, `coverage` scores a name list against
//! the database, `dump` prints rows as C declarations and `bench` times
//! lookups.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use anyhow::{Context, Result, anyhow, bail};
use object::{Object, ObjectSymbol};
use zword::decompile::abi::{
    AbiId, AssignStatus, CallShape, DataModel, DeclaredConvention, assign,
};
use zword::decompile::protos::{
    self as db, FLAG_ALIAS, FLAG_MANUAL, FLAG_NORETURN, FLAG_NORETURN_AUDITED,
    FLAG_NORETURN_CONDITIONAL, FLAG_UNPROTOTYPED, FLAG_VARIADIC, Family, FloatKind, IntKind,
    RawParam, RawRow, RawSig, RawType,
};

// ---------------------------------------------------------------------------
// Inputs: translation units, export lists, manual rows, noreturn audit
// ---------------------------------------------------------------------------

struct Unit {
    name: &'static str,
    /// Extra preprocessor arguments.
    args: &'static [&'static str],
    source: &'static str,
}

/// MinGW-w64 translation units. Later units only contribute names the earlier
/// ones did not declare. They are separate because some headers cannot be
/// included together (`wininet.h` and `winhttp.h`; the user-mode and the
/// driver-kit declarations of the native API).
const WINDOWS_UNITS: &[Unit] = &[
    Unit {
        name: "win32",
        args: &[],
        source: r#"
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#define _CRT_RAND_S
#define SECURITY_WIN32
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <ntsecapi.h>
#include <shlobj.h>
#include <shlwapi.h>
#include <shellapi.h>
#include <commctrl.h>
#include <commdlg.h>
#include <objbase.h>
#include <ole2.h>
#include <oleauto.h>
#include <olectl.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <dbghelp.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <ncrypt.h>
#include <wininet.h>
#include <iphlpapi.h>
#include <userenv.h>
#include <sddl.h>
#include <aclapi.h>
#include <accctrl.h>
#include <evntprov.h>
#include <evntrace.h>
#include <powrprof.h>
#include <setupapi.h>
#include <cfgmgr32.h>
#include <shellscalingapi.h>
#include <uxtheme.h>
#include <dwmapi.h>
#include <pathcch.h>
#include <roapi.h>
#include <winstring.h>
#include <wtsapi32.h>
#include <lm.h>
#include <winsvc.h>
#include <imm.h>
#include <usp10.h>
#include <mmsystem.h>
#include <wintrust.h>
#include <security.h>
#include <werapi.h>
#include <appmodel.h>
#include <winver.h>
#include <winnls.h>
#include <wincon.h>
#include <winperf.h>
#include <winioctl.h>
#include <rpc.h>
#include <rpcdce.h>
#include <shobjidl.h>
#include <propvarutil.h>
#include <propsys.h>
#include <urlmon.h>
#include <htmlhelp.h>
#include <richedit.h>
#include <dde.h>
#include <ddeml.h>
#include <lmcons.h>
#include <process.h>
#include <stdio.h>
#include <stdlib.h>
#include <stddef.h>
#include <stdint.h>
#include <inttypes.h>
#include <string.h>
#include <strings.h>
#include <wchar.h>
#include <wctype.h>
#include <ctype.h>
#include <math.h>
#include <time.h>
#include <locale.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <io.h>
#include <direct.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/timeb.h>
#include <sys/utime.h>
#include <malloc.h>
#include <search.h>
#include <conio.h>
#include <mbstring.h>
#include <mbctype.h>
#include <float.h>
#include <fenv.h>
#include <assert.h>
#include <share.h>
#include <crtdbg.h>
#include <stdarg.h>
#include <uchar.h>
#include <corecrt_startup.h>
"#,
    },
    Unit {
        name: "winhttp",
        args: &[],
        source: r#"
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#include <windows.h>
#include <winhttp.h>
"#,
    },
    Unit {
        name: "win32-extra",
        args: &[],
        source: r#"
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#define SECURITY_WIN32
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <winhttp.h>
#include <wincred.h>
#include <dpapi.h>
#include <schannel.h>
#include <elscore.h>
#include <processsnapshot.h>
#include <oleacc.h>
#include <xmllite.h>
#include <msi.h>
#include <msiquery.h>
#include <wlanapi.h>
#include <netioapi.h>
#include <pdh.h>
#include <winevt.h>
#include <tdh.h>
#include <virtdisk.h>
#include <winscard.h>
#include <ras.h>
#include <wincodec.h>
#include <dxgi.h>
#include <d3d11.h>
#include <d3d9.h>
#include <ddraw.h>
#include <dsound.h>
#include <xinput.h>
#include <vfw.h>
#include <avrt.h>
#include <ktmw32.h>
#include <clfsw32.h>
#include <hidsdi.h>
#include <bluetoothapis.h>
#include <winusb.h>
#include <newdev.h>
#include <winsafer.h>
#include <ntdsapi.h>
#include <dsgetdc.h>
#include <winldap.h>
#include <fltuser.h>
#include <fci.h>
#include <fdi.h>
#include <lzexpand.h>
#include <imagehlp.h>
#include <mscat.h>
#include <softpub.h>
#include <cryptuiapi.h>
#include <gl/gl.h>
#include <gl/glu.h>
#include <mfapi.h>
#include <uiautomation.h>
#include <msctf.h>
#include <wscapi.h>
#include <sensapi.h>
#include <windns.h>
#include <http.h>
#include <winnetwk.h>
#include <davclnt.h>
#include <tbs.h>
#include <sfc.h>
#include <mlang.h>
#include <hlink.h>
#include <intshcut.h>
#include <clusapi.h>
#include <resapi.h>
#include <loadperf.h>
#include <magnification.h>
#include <d3dcompiler.h>
#include <mmdeviceapi.h>
#include <audioclient.h>
#include <activation.h>
#include <gdiplus.h>
#include <winspool.h>
#include <nb30.h>
#include <snmp.h>
#include <mprapi.h>
#include <rtutils.h>
#include <wsdapi.h>
#include <fwpmu.h>
#include <netfw.h>
#include <credssp.h>
#include <slpublic.h>
#include <shdeprecated.h>
#include <thumbcache.h>
#include <d2d1.h>
#include <dwrite.h>
#include <dcomp.h>
#include <xaudio2.h>
#include <dinput.h>
#include <txfw32.h>
#include <pla.h>
#include <perflib.h>
#include <interactioncontext.h>
#include <tpcshrd.h>
#include <wow64apiset.h>
#include <timezoneapi.h>
#include <realtimeapiset.h>
#include <ioringapi.h>
#include <icm.h>
#include <t2embapi.h>
#include <hidpi.h>
#include <dbt.h>
#include <shlguid.h>
#include <knownfolders.h>
#include <exdisp.h>
#include <urlhist.h>
#include <docobj.h>
#include <ocidl.h>
#include <richole.h>
#include <sti.h>
#include <wia.h>
#include <taskschd.h>
#include <netlistmgr.h>
#include <endpointvolume.h>
#include <werapi.h>
#include <ntddscsi.h>
#include <wbemcli.h>
#include <bits.h>
#include <winsxs.h>
#include <vss.h>
#include <adsiid.h>
#include <activeds.h>
#include <dhcpcsdk.h>
#include <mgmtapi.h>
#include <qos2.h>
#include <traffic.h>
#include <webservices.h>
#include <d3d12.h>
#include <dxva2api.h>
#include <evr.h>
#include <mfidl.h>
#include <mfreadwrite.h>
#include <wmcodecdsp.h>
#include <dshow.h>
#include <strmif.h>
#include <amvideo.h>
"#,
    },
    Unit {
        name: "ddk",
        // The driver-kit headers include each other without the `ddk/`
        // prefix.
        args: &["-I{include}/ddk"],
        source: r#"
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#include <ddk/ntifs.h>
"#,
    },
];

/// Base of the `msdocs` translation unit: MinGW-w64 headers that carry no
/// LGPL notice, for the common Windows types (`DWORD`, `LPCWSTR`, `HRESULT`,
/// `IUnknown`, `PROPVARIANT`, ...). `regen` fails if any header this pulls in
/// has an LGPL notice. `msxml.h` (Wine-derived) is reached through
/// `urlmon.h`; its include guard keeps it out, and nothing below uses it.
const WINDOWS_DOCS_BASE: &str = r#"
#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A00000C
#define COBJMACROS
#define __msxml_h__
#include <windows.h>
#include <ole2.h>
#include <oleauto.h>
#include <propidl.h>
#include <ocidl.h>
#include <wincrypt.h>
#include <mmsystem.h>
"#;

/// Declarations of the functions the Wine-derived (LGPL) MinGW-w64 headers
/// declared, written from Microsoft's public API documentation by
/// `scripts/prototypes/msdocs_windows.py`. Each `# 1 "msdocs/<header>"`
/// marker names the documented header; the rows are flagged
/// `RowSource::Manual`.
const WINDOWS_DOCS: &str = include_str!("../../scripts/prototypes/msdocs-windows.h");

/// Header-name prefix that marks declarations of the `msdocs` unit.
const DOCS_PREFIX: &str = "msdocs/";

/// Preprocessor arguments of the `posix` unit, after `-nostdinc` and the
/// include directories of the prepared inputs. `_GNU_SOURCE` makes musl
/// declare its GNU and BSD extensions.
const POSIX_ARGS: &[&str] = &["-D_GNU_SOURCE"];

/// Type definitions that keep the rows on glibc's ABI where musl's x86_64
/// types differ, written from the ABI as facts; prepended to the unit. See
/// `scripts/prototypes/posix-abi.h` and `docs/prototype-sources.md`.
const POSIX_ABI: &str = include_str!("../../scripts/prototypes/posix-abi.h");

/// Declarations written by hand from the POSIX specification, the Linux
/// Standard Base and the manual pages, as facts: glibc-specific entry points
/// that benchmark binaries import, and the functions whose musl declaration
/// does not match glibc's ABI. Each `# 1 "facts/<header>"` marker names the
/// documented header; the rows are flagged `RowSource::Manual`. They win
/// over musl's declarations.
const POSIX_FACTS: &str = include_str!("../../scripts/prototypes/posix-facts.h");

/// Declarations taken from FreeBSD's libc headers (BSD licence) for
/// functions musl does not declare, written by
/// `scripts/prototypes/posix_sources.py freebsd`. Each
/// `# 1 "bsd/<header>"` marker names the FreeBSD header.
const POSIX_BSD: &str = include_str!("../../scripts/prototypes/posix-bsd.h");

/// Header-name prefixes that mark the declarations of the two files above.
const FACTS_PREFIX: &str = "facts/";
const BSD_PREFIX: &str = "bsd/";

/// The musl release the `posix` unit is generated from (`posix_sources.py`
/// checks the tarball against it).
const POSIX_MUSL_SHA256: &str = "d585fd3b613c66151fc3249e8ed44f77020cb5e6c1e635a616d3f9f82460512a";

/// The FreeBSD release `posix-bsd.h` was extracted from.
const POSIX_BSD_SOURCE: &str = include_str!("../../scripts/prototypes/posix-bsd.version");

/// Text that marks a GNU LGPL notice or a GNU C Library header. The `posix`
/// unit fails if any header it reads contains one.
const POSIX_LGPL_MARKERS: &[&str] = &[
    "Lesser General Public",
    "GNU Library General Public",
    "GNU C Library",
];

/// glibc ABI aliases: the second name's entry point under the first name
/// with the same parameters and result (glibc's `__isoc99_*` and
/// `__isoc23_*` scanf/strto* entry points, which its headers select by
/// redirecting the ISO C names; the fortified `longjmp`; the XPG
/// `sigpause`). The alias row is flagged
/// `RowSource::HeaderAlias` and carries the target's declaring header.
const POSIX_ABI_ALIASES: &[(&str, &str)] = &[
    ("__isoc99_fscanf", "fscanf"),
    ("__isoc99_fwscanf", "fwscanf"),
    ("__isoc99_scanf", "scanf"),
    ("__isoc99_sscanf", "sscanf"),
    ("__isoc99_swscanf", "swscanf"),
    ("__isoc99_vfscanf", "vfscanf"),
    ("__isoc99_vfwscanf", "vfwscanf"),
    ("__isoc99_vscanf", "vscanf"),
    ("__isoc99_vsscanf", "vsscanf"),
    ("__isoc99_vswscanf", "vswscanf"),
    ("__isoc99_vwscanf", "vwscanf"),
    ("__isoc99_wscanf", "wscanf"),
    ("__isoc23_fscanf", "fscanf"),
    ("__isoc23_fwscanf", "fwscanf"),
    ("__isoc23_scanf", "scanf"),
    ("__isoc23_sscanf", "sscanf"),
    ("__isoc23_swscanf", "swscanf"),
    ("__isoc23_vfscanf", "vfscanf"),
    ("__isoc23_vfwscanf", "vfwscanf"),
    ("__isoc23_vscanf", "vscanf"),
    ("__isoc23_vsscanf", "vsscanf"),
    ("__isoc23_vswscanf", "vswscanf"),
    ("__isoc23_vwscanf", "vwscanf"),
    ("__isoc23_wscanf", "wscanf"),
    ("__isoc23_strtoimax", "strtoimax"),
    ("__isoc23_strtol", "strtol"),
    ("__isoc23_strtol_l", "strtol_l"),
    ("__isoc23_strtoll", "strtoll"),
    ("__isoc23_strtoll_l", "strtoll_l"),
    ("__isoc23_strtoul", "strtoul"),
    ("__isoc23_strtoul_l", "strtoul_l"),
    ("__isoc23_strtoull", "strtoull"),
    ("__isoc23_strtoull_l", "strtoull_l"),
    ("__isoc23_strtoumax", "strtoumax"),
    ("__isoc23_wcstoimax", "wcstoimax"),
    ("__isoc23_wcstol", "wcstol"),
    ("__isoc23_wcstol_l", "wcstol_l"),
    ("__isoc23_wcstoll", "wcstoll"),
    ("__isoc23_wcstoll_l", "wcstoll_l"),
    ("__isoc23_wcstoul", "wcstoul"),
    ("__isoc23_wcstoul_l", "wcstoul_l"),
    ("__isoc23_wcstoull", "wcstoull"),
    ("__isoc23_wcstoull_l", "wcstoull_l"),
    ("__isoc23_wcstoumax", "wcstoumax"),
    ("__longjmp_chk", "longjmp"),
    ("__xpg_sigpause", "sigpause"),
];

const POSIX_HEADERS: &str = r#"
#include <aio.h>
#include <alloca.h>
#include <arpa/inet.h>
#include <assert.h>
#include <byteswap.h>
#include <complex.h>
#include <crypt.h>
#include <ctype.h>
#include <dirent.h>
#include <dlfcn.h>
#include <endian.h>
#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fenv.h>
#include <fnmatch.h>
#include <ftw.h>
#include <getopt.h>
#include <glob.h>
#include <grp.h>
#include <iconv.h>
#include <ifaddrs.h>
#include <inttypes.h>
#include <langinfo.h>
#include <libgen.h>
#include <libintl.h>
#include <link.h>
#include <locale.h>
#include <malloc.h>
#include <math.h>
#include <mntent.h>
#include <monetary.h>
#include <mqueue.h>
#include <net/if.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <nl_types.h>
#include <poll.h>
#include <pthread.h>
#include <pty.h>
#include <pwd.h>
#include <regex.h>
#include <resolv.h>
#include <sched.h>
#include <search.h>
#include <semaphore.h>
#include <setjmp.h>
#include <shadow.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdio_ext.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/auxv.h>
#include <sys/epoll.h>
#include <sys/eventfd.h>
#include <sys/file.h>
#include <sys/fsuid.h>
#include <sys/inotify.h>
#include <sys/ioctl.h>
#include <sys/ipc.h>
#include <sys/klog.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/msg.h>
#include <sys/personality.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/quota.h>
#include <sys/random.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sem.h>
#include <sys/sendfile.h>
#include <sys/shm.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/statvfs.h>
#include <sys/swap.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/timerfd.h>
#include <sys/times.h>
#include <sys/timex.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/vfs.h>
#include <sys/wait.h>
#include <sys/xattr.h>
#include <syslog.h>
#include <termios.h>
#include <threads.h>
#include <time.h>
#include <uchar.h>
#include <ucontext.h>
#include <ulimit.h>
#include <unistd.h>
#include <utime.h>
#include <utmp.h>
#include <utmpx.h>
#include <wchar.h>
#include <wctype.h>
#include <wordexp.h>
#include <expat.h>
#include <selinux/selinux.h>
#include <selinux/context.h>
#include <selinux/label.h>
/* glibc supports large files, so glibc builds of zlib declare its 64-bit
   offset functions (gzseek64, ...) with off64_t. musl's headers are all
   included above, so these do not turn on musl's LFS64 macros. */
#define _LARGEFILE64_SOURCE 1
#define _LFS64_LARGEFILE 1
#include <zlib.h>
"#;

/// Shared objects whose dynamic export lists select and attribute the glibc
/// rows, with the multiarch directory they are read from.
const POSIX_LIBRARY_DIR: &str = "/lib/x86_64-linux-gnu";
const POSIX_LIBRARIES: &[&str] = &[
    "libc.so.6",
    "libm.so.6",
    "libpthread.so.0",
    "libdl.so.2",
    "librt.so.1",
    "libutil.so.1",
    "libresolv.so.2",
    "libcrypt.so.1",
    "libanl.so.1",
    "libz.so.1",
    "libexpat.so.1",
    "libselinux.so.1",
    "libacl.so.1",
];

/// Debian packages whose versions are recorded next to the POSIX table: the
/// shared objects whose export lists select the rows (no header of these is
/// read) and the non-LGPL headers copied into the prepared inputs.
const POSIX_PACKAGES: &[&str] = &[
    "libc6",
    "libcrypt1",
    "libacl1",
    "zlib1g",
    "zlib1g-dev",
    "libexpat1",
    "libexpat1-dev",
    "libselinux1",
    "libselinux1-dev",
    "gcc",
];

/// MinGW import libraries that are not used as a library key: static
/// libraries carry no `__imp_` symbols and drop out on their own; these are
/// import libraries that duplicate another key.
///
/// - `msvcrt`, `ucrt`, `ucrtapp`: in a UCRT toolchain these are the same
///   export set as `ucrtbase` under linker-facing names.
/// - `ucrtbased`: debug runtime.
/// - `moldname`: aliases of the underscore-less POSIX names.
/// - `ntdllcrt`: static helper for `ntdll`.
const WINDOWS_SKIPPED_IMPLIBS: &[&str] = &[
    "msvcrt",
    "ucrt",
    "ucrtapp",
    "ucrtbased",
    "moldname",
    "ntdllcrt",
];

/// Import library stem to library key, where they differ.
const WINDOWS_IMPLIB_KEYS: &[(&str, &str)] = &[("msvcrt-os", "msvcrt")];

/// Declarations no header on the generation machine provides, written from
/// public documentation. They are parsed by the same parser, after the first
/// unit's headers, so they can use its typedefs; a header declaration of the
/// same name always wins. Each entry is documented in
/// `docs/prototype-sources.md`.
const WINDOWS_MANUAL: &str = r#"
struct _s_ThrowInfo;
struct __std_exception_data;
struct _DELAYLOAD_INFO;
struct _IMAGE_DELAYLOAD_DESCRIPTOR;
struct IRestrictedErrorInfo;
enum _MEMORY_INFORMATION_CLASS;
typedef PVOID (__attribute__((__stdcall__)) *PDELAYLOAD_FAILURE_DLL_CALLBACK)(ULONG NotificationReason, struct _DELAYLOAD_INFO *DelayloadInfo);
typedef PVOID (__attribute__((__stdcall__)) *PDELAYLOAD_FAILURE_SYSTEM_ROUTINE)(LPCSTR DllName, LPCSTR ProcedureName);
__attribute__((noreturn)) void __attribute__((__stdcall__)) _CxxThrowException(void *pExceptionObject, struct _s_ThrowInfo *pThrowInfo);
enum _EXCEPTION_DISPOSITION __C_specific_handler(struct _EXCEPTION_RECORD *ExceptionRecord, void *EstablisherFrame, struct _CONTEXT *ContextRecord, struct _DISPATCHER_CONTEXT *DispatcherContext);
enum _EXCEPTION_DISPOSITION __CxxFrameHandler3(struct _EXCEPTION_RECORD *ExceptionRecord, void *EstablisherFrame, struct _CONTEXT *ContextRecord, struct _DISPATCHER_CONTEXT *DispatcherContext);
enum _EXCEPTION_DISPOSITION __CxxFrameHandler4(struct _EXCEPTION_RECORD *ExceptionRecord, void *EstablisherFrame, struct _CONTEXT *ContextRecord, struct _DISPATCHER_CONTEXT *DispatcherContext);
void **__current_exception(void);
void **__current_exception_context(void);
int *__processing_throw(void);
void __std_exception_copy(const struct __std_exception_data *From, struct __std_exception_data *To);
void __std_exception_destroy(struct __std_exception_data *Data);
__attribute__((noreturn)) void terminate(void);
__attribute__((noreturn)) void __std_terminate(void);
int _purecall(void);
int _callnewh(size_t Size);
int _set_new_mode(int NewMode);
int _query_new_mode(void);
int *__p__commode(void);
int _seh_filter_exe(unsigned long ExceptionNum, struct _EXCEPTION_POINTERS *ExceptionPtr);
int _seh_filter_dll(unsigned long ExceptionNum, struct _EXCEPTION_POINTERS *ExceptionPtr);
void __security_init_cookie(void);
void __security_check_cookie(uintptr_t StackCookie);
__attribute__((noreturn)) void __report_gsfailure(uintptr_t StackCookie);
PVOID __attribute__((__stdcall__)) ResolveDelayLoadedAPI(PVOID ParentModuleBase, const struct _IMAGE_DELAYLOAD_DESCRIPTOR *DelayloadDescriptor, PDELAYLOAD_FAILURE_DLL_CALLBACK FailureDllHook, PDELAYLOAD_FAILURE_SYSTEM_ROUTINE FailureSystemHook, PIMAGE_THUNK_DATA ThunkAddress, ULONG Flags);
FARPROC __attribute__((__stdcall__)) DelayLoadFailureHook(LPCSTR pszDllName, LPCSTR pszProcName);
HRESULT __attribute__((__stdcall__)) SetRestrictedErrorInfo(struct IRestrictedErrorInfo *pRestrictedErrorInfo);
HRESULT __attribute__((__stdcall__)) RoGetMatchingRestrictedErrorInfo(HRESULT hrIn, struct IRestrictedErrorInfo **ppRestrictedErrorInfo);
WINBOOL __attribute__((__stdcall__)) RoOriginateError(HRESULT error, HSTRING message);
WINBOOL __attribute__((__stdcall__)) RoOriginateErrorW(HRESULT error, UINT cchMax, PCWSTR message);
WINBOOL __attribute__((__stdcall__)) RoTransformError(HRESULT oldError, HRESULT newError, HSTRING message);
HRESULT __attribute__((__stdcall__)) PropVariantToStringVectorAlloc(const PROPVARIANT *propvar, PWSTR **pprgsz, ULONG *pcElem);
void __attribute__((__stdcall__)) RtlRaiseException(PEXCEPTION_RECORD ExceptionRecord);
__attribute__((noreturn)) void __attribute__((__stdcall__)) RtlRaiseStatus(NTSTATUS Status);
NTSTATUS __attribute__((__stdcall__)) NtQueryVirtualMemory(HANDLE ProcessHandle, PVOID BaseAddress, enum _MEMORY_INFORMATION_CLASS MemoryInformationClass, PVOID MemoryInformation, SIZE_T MemoryInformationLength, PSIZE_T ReturnLength);
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Audit {
    Never,
    Conditional,
    /// Recorded so the choice is explicit; clears a header attribute if one
    /// were ever present.
    Returns,
}

/// Audited noreturn decisions. Header `noreturn` attributes are taken as they
/// are; this list adds functions whose headers lack the attribute and pins
/// the cases worth stating. The reasons are in `docs/prototype-sources.md`.
const NORETURN_AUDIT: &[(Family, &str, Audit)] = &[
    (Family::Windows, "ExitProcess", Audit::Never),
    (Family::Windows, "ExitThread", Audit::Never),
    (Family::Windows, "FreeLibraryAndExitThread", Audit::Never),
    (Family::Windows, "TerminateProcess", Audit::Returns),
    (Family::Windows, "TerminateThread", Audit::Returns),
    (Family::Windows, "RaiseFailFastException", Audit::Never),
    (Family::Windows, "RaiseException", Audit::Conditional),
    (Family::Windows, "RtlRaiseException", Audit::Conditional),
    (Family::Windows, "RtlRaiseStatus", Audit::Never),
    (Family::Windows, "FatalExit", Audit::Never),
    (Family::Windows, "_CxxThrowException", Audit::Never),
    (Family::Windows, "abort", Audit::Never),
    (Family::Windows, "exit", Audit::Never),
    (Family::Windows, "_exit", Audit::Never),
    (Family::Windows, "_Exit", Audit::Never),
    (Family::Windows, "quick_exit", Audit::Never),
    (Family::Windows, "longjmp", Audit::Never),
    (Family::Windows, "terminate", Audit::Never),
    (Family::Windows, "__std_terminate", Audit::Never),
    (Family::Windows, "__report_gsfailure", Audit::Never),
    (Family::Windows, "_invoke_watson", Audit::Never),
    (
        Family::Windows,
        "_invalid_parameter_noinfo_noreturn",
        Audit::Never,
    ),
    (Family::Windows, "_endthread", Audit::Never),
    (Family::Windows, "_endthreadex", Audit::Never),
    // The MinGW-w64 header marks these `noreturn`; the UCRT headers that
    // MSVC-built binaries are compiled against do not, because the debug
    // runtime's assertion dialog has an Ignore button that returns to the
    // caller. Code after the call is reachable in such binaries.
    (Family::Windows, "_assert", Audit::Conditional),
    (Family::Windows, "_wassert", Audit::Conditional),
    (Family::Posix, "abort", Audit::Never),
    (Family::Posix, "exit", Audit::Never),
    (Family::Posix, "_exit", Audit::Never),
    (Family::Posix, "_Exit", Audit::Never),
    (Family::Posix, "quick_exit", Audit::Never),
    (Family::Posix, "__stack_chk_fail", Audit::Never),
    (Family::Posix, "__assert_fail", Audit::Never),
    (Family::Posix, "__assert_perror_fail", Audit::Never),
    (Family::Posix, "__assert", Audit::Never),
    (Family::Posix, "longjmp", Audit::Never),
    (Family::Posix, "_longjmp", Audit::Never),
    (Family::Posix, "siglongjmp", Audit::Never),
    (Family::Posix, "__longjmp_chk", Audit::Never),
    (Family::Posix, "pthread_exit", Audit::Never),
    (Family::Posix, "__chk_fail", Audit::Never),
    (Family::Posix, "err", Audit::Never),
    (Family::Posix, "errx", Audit::Never),
    (Family::Posix, "verr", Audit::Never),
    (Family::Posix, "verrx", Audit::Never),
    (Family::Posix, "error", Audit::Conditional),
    (Family::Posix, "error_at_line", Audit::Conditional),
];

/// Typedef names that are pointer-width in every data model, whatever integer
/// type the headers of the generation target spell them with.
const POINTER_SIGNED: &[&str] = &[
    "intptr_t",
    "ptrdiff_t",
    "ssize_t",
    "INT_PTR",
    "LONG_PTR",
    "SSIZE_T",
];
const POINTER_UNSIGNED: &[&str] = &["uintptr_t", "size_t", "UINT_PTR", "ULONG_PTR"];

/// Windows typedefs of `void *` that the documentation defines as opaque
/// handles. Handles declared with `DECLARE_HANDLE` are recognised by their
/// `struct name__ *` shape and need no entry here.
const WINDOWS_VOID_HANDLES: &[&str] = &[
    "HANDLE",
    "HGDIOBJ",
    "HINTERNET",
    "HCERTSTORE",
    "HDEVINFO",
    "BCRYPT_HANDLE",
    "HCRYPTMSG",
    "HCERTCHAINENGINE",
];

/// glibc typedef names that are 64 bits wide in every data model but are
/// spelled `long` in the LP64 headers (`bits/types.h`: `__SQUAD_TYPE`,
/// `__UQUAD_TYPE`).
const POSIX_FIXED64_SIGNED: &[&str] = &[
    "__int64_t",
    "__quad_t",
    "__intmax_t",
    "__off64_t",
    "__blkcnt64_t",
    "__int_least64_t",
    "int_fast64_t",
];
const POSIX_FIXED64_UNSIGNED: &[&str] = &[
    "__uint64_t",
    "__u_quad_t",
    "__uintmax_t",
    "__dev_t",
    "__ino64_t",
    "__rlim64_t",
    "__fsblkcnt64_t",
    "__fsfilcnt64_t",
    "__uint_least64_t",
    "uint_fast64_t",
];

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

type TyId = u32;
type SigId = u32;

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
enum Ty {
    Void,
    Bool,
    Int(IntKind),
    Float(FloatKind),
    VaList,
    Handle,
    Ptr(TyId),
    Const(TyId),
    Array(TyId, Option<u32>),
    Typedef(String, TyId),
    Struct(String),
    Union(String),
    Enum(String),
    Func(SigId),
    Unsupported(String),
}

#[derive(Clone, PartialEq, Eq, Hash, Debug)]
struct Sig {
    ret: TyId,
    params: Vec<(String, TyId)>,
    variadic: bool,
    unprototyped: bool,
    conv: DeclaredConvention,
}

#[derive(Default)]
struct Arena {
    tys: Vec<Ty>,
    ty_index: HashMap<Ty, TyId>,
    sigs: Vec<Sig>,
    sig_index: HashMap<Sig, SigId>,
    /// Anonymous aggregate tag to the first typedef name given to it.
    anon_names: HashMap<String, String>,
}

impl Arena {
    fn ty(&mut self, ty: Ty) -> TyId {
        if let Some(id) = self.ty_index.get(&ty) {
            return *id;
        }
        let id = self.tys.len() as TyId;
        self.tys.push(ty.clone());
        self.ty_index.insert(ty, id);
        id
    }

    fn sig(&mut self, sig: Sig) -> SigId {
        if let Some(id) = self.sig_index.get(&sig) {
            return *id;
        }
        let id = self.sigs.len() as SigId;
        self.sigs.push(sig.clone());
        self.sig_index.insert(sig, id);
        id
    }

    fn get(&self, id: TyId) -> &Ty {
        &self.tys[id as usize]
    }

    fn strip_const(&self, mut id: TyId) -> TyId {
        while let Ty::Const(inner) = self.get(id) {
            id = *inner;
        }
        id
    }

    fn is_const(&self, mut id: TyId) -> bool {
        loop {
            match self.get(id) {
                Ty::Const(_) => return true,
                Ty::Typedef(_, inner) => id = *inner,
                _ => return false,
            }
        }
    }

    /// Strip typedefs and qualifiers.
    fn resolve(&self, mut id: TyId) -> &Ty {
        loop {
            match self.get(id) {
                Ty::Const(inner) | Ty::Typedef(_, inner) => id = *inner,
                other => return other,
            }
        }
    }

    fn int_bytes(&self, id: TyId, model: DataModel) -> Option<u8> {
        match self.resolve(id) {
            Ty::Int(kind) => Some(kind.bytes(model)),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Lexer
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Kind {
    Ident,
    Number,
    Str,
    Punct,
    Eof,
}

#[derive(Clone, Copy, Debug)]
struct Token {
    kind: Kind,
    start: u32,
    end: u32,
    file: u32,
}

/// Split preprocessed C into tokens, following `# line "file"` markers.
fn lex(source: &str) -> (Vec<Token>, Vec<String>) {
    let bytes = source.as_bytes();
    let mut tokens = Vec::with_capacity(bytes.len() / 4);
    let mut files: Vec<String> = vec!["<unknown>".to_owned()];
    let mut file_index: HashMap<String, u32> = HashMap::new();
    let mut file = 0u32;
    let mut pos = 0usize;
    let mut line_start = true;
    while pos < bytes.len() {
        let byte = bytes[pos];
        if byte == b'\n' {
            line_start = true;
            pos += 1;
            continue;
        }
        if byte.is_ascii_whitespace() {
            pos += 1;
            continue;
        }
        if line_start && byte == b'#' {
            let end = bytes[pos..]
                .iter()
                .position(|byte| *byte == b'\n')
                .map_or(bytes.len(), |offset| pos + offset);
            let line = &source[pos + 1..end];
            let rest = line.trim_start();
            let rest = rest.strip_prefix("line").unwrap_or(rest).trim_start();
            if rest.starts_with(|first: char| first.is_ascii_digit())
                && let Some(open) = rest.find('"')
                && let Some(close) = rest[open + 1..].find('"')
            {
                let name = rest[open + 1..open + 1 + close].replace("\\\\", "/");
                file = *file_index.entry(name.clone()).or_insert_with(|| {
                    files.push(name);
                    (files.len() - 1) as u32
                });
            }
            pos = end;
            continue;
        }
        line_start = false;
        let start = pos;
        let kind = if byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' {
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphanumeric() || bytes[pos] == b'_' || bytes[pos] == b'$')
            {
                pos += 1;
            }
            // Wide and unicode literal prefixes.
            if pos < bytes.len() && (bytes[pos] == b'"' || bytes[pos] == b'\'') {
                pos = skip_literal(bytes, pos);
                Kind::Str
            } else {
                Kind::Ident
            }
        } else if byte.is_ascii_digit()
            || (byte == b'.' && bytes.get(pos + 1).is_some_and(u8::is_ascii_digit))
        {
            while pos < bytes.len()
                && (bytes[pos].is_ascii_alphanumeric()
                    || bytes[pos] == b'.'
                    || bytes[pos] == b'_'
                    || ((bytes[pos] == b'+' || bytes[pos] == b'-')
                        && matches!(bytes[pos - 1], b'e' | b'E' | b'p' | b'P')))
            {
                pos += 1;
            }
            Kind::Number
        } else if byte == b'"' || byte == b'\'' {
            pos = skip_literal(bytes, pos);
            Kind::Str
        } else {
            pos += if bytes[pos..].starts_with(b"...") {
                3
            } else {
                1
            };
            Kind::Punct
        };
        tokens.push(Token {
            kind,
            start: start as u32,
            end: pos as u32,
            file,
        });
    }
    tokens.push(Token {
        kind: Kind::Eof,
        start: bytes.len() as u32,
        end: bytes.len() as u32,
        file,
    });
    (tokens, files)
}

fn skip_literal(bytes: &[u8], mut pos: usize) -> usize {
    let quote = bytes[pos];
    pos += 1;
    while pos < bytes.len() && bytes[pos] != quote && bytes[pos] != b'\n' {
        pos += if bytes[pos] == b'\\' { 2 } else { 1 };
    }
    (pos + 1).min(bytes.len())
}

// ---------------------------------------------------------------------------
// Parser
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Default, Debug)]
struct Attrs {
    conv: Option<DeclaredConvention>,
    noreturn: bool,
    /// `__transparent_union__`: the union is passed as its first member.
    transparent_union: bool,
}

struct Specs {
    base: TyId,
    typedef: bool,
    /// `static` or `inline`: not a declaration of an external function.
    local: bool,
    attrs: Attrs,
}

struct Declarator {
    name: Option<String>,
    ty: TyId,
}

#[derive(Clone, Debug)]
struct Decl {
    name: String,
    sig: SigId,
    noreturn: bool,
    header: String,
    /// `__asm__("symbol")`: the linker-level name of this declaration.
    asm_label: Option<String>,
    manual: bool,
    /// `static`, `inline` or followed by a body: evidence of an external
    /// function only if a library exports the name.
    local: bool,
}

enum Suffix {
    Array(Option<u32>),
    Func {
        params: Vec<(String, TyId)>,
        variadic: bool,
        unprototyped: bool,
    },
}

struct Parser<'a> {
    source: &'a str,
    tokens: Vec<Token>,
    files: Vec<String>,
    pos: usize,
    arena: &'a mut Arena,
    family: Family,
    /// Data model of the headers being parsed, for sanity checks.
    model: DataModel,
    unit: usize,
    anon: u32,
    typedefs: HashMap<String, TyId>,
    /// Union tag to the token index of its opening brace.
    union_bodies: HashMap<String, usize>,
    decls: Vec<Decl>,
    errors: Vec<String>,
    errors_by_header: BTreeMap<String, usize>,
    error_count: usize,
}

const QUALIFIERS: &[&str] = &[
    "volatile",
    "__volatile",
    "__volatile__",
    "restrict",
    "__restrict",
    "__restrict__",
    "__unaligned",
    "__ptr32",
    "__ptr64",
    "__w64",
    "_Nonnull",
    "_Nullable",
];
const CONST_WORDS: &[&str] = &["const", "__const", "__const__"];
const STORAGE: &[&str] = &[
    "extern",
    "static",
    "register",
    "auto",
    "inline",
    "__inline",
    "__inline__",
    "__extension__",
    "_Thread_local",
    "__thread",
    "constexpr",
];
const ATTRIBUTE_WORDS: &[&str] = &["__attribute__", "__attribute"];
const ASM_WORDS: &[&str] = &["__asm__", "__asm", "asm"];

impl<'a> Parser<'a> {
    fn text(&self, index: usize) -> &'a str {
        let token = self.tokens[index.min(self.tokens.len() - 1)];
        &self.source[token.start as usize..token.end as usize]
    }

    fn kind(&self, index: usize) -> Kind {
        self.tokens[index.min(self.tokens.len() - 1)].kind
    }

    fn peek(&self) -> &'a str {
        self.text(self.pos)
    }

    fn peek_kind(&self) -> Kind {
        self.kind(self.pos)
    }

    fn at(&self, text: &str) -> bool {
        self.peek_kind() != Kind::Str && self.peek() == text
    }

    fn at_any(&self, words: &[&str]) -> bool {
        self.peek_kind() == Kind::Ident && words.contains(&self.peek())
    }

    fn bump(&mut self) {
        if self.pos < self.tokens.len() - 1 {
            self.pos += 1;
        }
    }

    fn eat(&mut self, text: &str) -> bool {
        if self.at(text) {
            self.bump();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, text: &str) -> Result<()> {
        if self.eat(text) {
            Ok(())
        } else {
            bail!("expected `{text}`, found `{}`", self.peek())
        }
    }

    fn header_of(&self, index: usize) -> String {
        let file = self.tokens[index.min(self.tokens.len() - 1)].file as usize;
        normalize_header(&self.files[file])
    }

    /// Skip a balanced group starting at the current opening token.
    fn skip_group(&mut self) -> Result<()> {
        let open = self.peek();
        let close = match open {
            "(" => ")",
            "[" => "]",
            "{" => "}",
            other => bail!("expected a group, found `{other}`"),
        };
        let mut depth = 0usize;
        loop {
            if self.peek_kind() == Kind::Eof {
                bail!("unterminated `{open}` group");
            }
            if self.peek_kind() == Kind::Punct {
                if self.peek() == open {
                    depth += 1;
                } else if self.peek() == close {
                    depth -= 1;
                    if depth == 0 {
                        self.bump();
                        return Ok(());
                    }
                }
            }
            self.bump();
        }
    }

    /// `__attribute__((...))`: record the calling convention and `noreturn`.
    fn attribute(&mut self, attrs: &mut Attrs) -> Result<()> {
        self.bump();
        if !self.at("(") {
            return Ok(());
        }
        let start = self.pos;
        self.skip_group()?;
        let mut depth = 0usize;
        for index in start..self.pos {
            match (self.kind(index), self.text(index)) {
                (Kind::Punct, "(") => depth += 1,
                (Kind::Punct, ")") => depth -= 1,
                (Kind::Ident, word) if depth == 2 => {
                    let word = word.trim_matches('_');
                    match word {
                        "stdcall" => attrs.conv = Some(DeclaredConvention::Stdcall),
                        "cdecl" => attrs.conv = Some(DeclaredConvention::C),
                        "fastcall" => attrs.conv = Some(DeclaredConvention::Fastcall),
                        "thiscall" => attrs.conv = Some(DeclaredConvention::Thiscall),
                        "vectorcall" => attrs.conv = Some(DeclaredConvention::Vectorcall),
                        "ms_abi" => attrs.conv = Some(DeclaredConvention::MsAbi),
                        "sysv_abi" => attrs.conv = Some(DeclaredConvention::SysvAbi),
                        "noreturn" => attrs.noreturn = true,
                        "transparent_union" => attrs.transparent_union = true,
                        _ => {}
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }

    fn anon_tag(&mut self) -> String {
        self.anon += 1;
        format!("\u{1}anon{}_{}", self.unit, self.anon)
    }

    fn specs(&mut self) -> Result<Specs> {
        let mut attrs = Attrs::default();
        let mut typedef = false;
        let mut local = false;
        let mut is_const = false;
        let mut base: Option<TyId> = None;
        let (mut long, mut short, mut signed, mut unsigned) = (0u8, false, false, false);
        let mut word: Option<&'static str> = None;
        let mut complex = false;
        loop {
            if self.peek_kind() != Kind::Ident {
                break;
            }
            let text = self.peek();
            if text == "typedef" {
                typedef = true;
            } else if STORAGE.contains(&text) || QUALIFIERS.contains(&text) {
                local |= matches!(text, "static" | "inline" | "__inline" | "__inline__");
            } else if text == "_Noreturn" {
                attrs.noreturn = true;
            } else if CONST_WORDS.contains(&text) {
                is_const = true;
            } else if ATTRIBUTE_WORDS.contains(&text) {
                self.attribute(&mut attrs)?;
                continue;
            } else if matches!(text, "_Alignas" | "__declspec" | "_Atomic")
                && self.text(self.pos + 1) == "("
            {
                self.bump();
                self.skip_group()?;
                continue;
            } else if text == "_Atomic" {
            } else if matches!(text, "__typeof__" | "__typeof" | "typeof" | "typeof_unqual") {
                self.bump();
                self.skip_group()?;
                base = Some(self.arena.ty(Ty::Unsupported("typeof".to_owned())));
                continue;
            } else if text == "long" {
                long += 1;
            } else if text == "short" {
                short = true;
            } else if matches!(text, "signed" | "__signed__" | "__signed") {
                signed = true;
            } else if text == "unsigned" {
                unsigned = true;
            } else if matches!(text, "_Complex" | "__complex__" | "_Imaginary") {
                complex = true;
            } else if let Some(keyword) = [
                "void",
                "char",
                "int",
                "float",
                "double",
                "_Bool",
                "__int128",
                "__float128",
                "_Float128",
                "_Float64x",
                "_Float64",
                "_Float32x",
                "_Float32",
                "_Float16",
                "__bf16",
                "__ibm128",
                "__builtin_va_list",
                "_Decimal32",
                "_Decimal64",
                "_Decimal128",
            ]
            .into_iter()
            .find(|keyword| *keyword == text)
            {
                word = Some(keyword);
            } else if text == "struct" || text == "union" {
                self.bump();
                let mut ignored = Attrs::default();
                while self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut ignored)?;
                }
                let tag = if self.peek_kind() == Kind::Ident {
                    let tag = self.peek().to_owned();
                    self.bump();
                    tag
                } else {
                    self.anon_tag()
                };
                let body = self.at("{").then_some(self.pos);
                if body.is_some() {
                    self.skip_group()?;
                }
                while self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut ignored)?;
                }
                if let Some(open) = body
                    && text == "union"
                {
                    self.union_bodies.insert(tag.clone(), open);
                }
                base = Some(match body {
                    Some(open) if ignored.transparent_union => self.first_member(open)?,
                    _ => self.arena.ty(if text == "struct" {
                        Ty::Struct(tag)
                    } else {
                        Ty::Union(tag)
                    }),
                });
                continue;
            } else if text == "enum" {
                self.bump();
                let mut ignored = Attrs::default();
                while self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut ignored)?;
                }
                let tag = if self.peek_kind() == Kind::Ident {
                    let tag = self.peek().to_owned();
                    self.bump();
                    tag
                } else {
                    self.anon_tag()
                };
                if self.at("{") {
                    self.skip_group()?;
                }
                while self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut ignored)?;
                }
                base = Some(self.arena.ty(Ty::Enum(tag)));
                continue;
            } else {
                let seen =
                    base.is_some() || word.is_some() || long > 0 || short || signed || unsigned;
                match self.typedefs.get(text) {
                    Some(id) if !seen => base = Some(*id),
                    _ => break,
                }
            }
            self.bump();
        }
        let int = |signed_kind: IntKind, unsigned_kind: IntKind| {
            Ty::Int(if unsigned { unsigned_kind } else { signed_kind })
        };
        let built = match word {
            _ if base.is_some() => None,
            Some("void") => Some(Ty::Void),
            Some("_Bool") => Some(Ty::Bool),
            Some("char") => Some(Ty::Int(if unsigned {
                IntKind::UnsignedChar
            } else if signed {
                IntKind::SignedChar
            } else {
                IntKind::Char
            })),
            Some("float" | "_Float32") if !complex => Some(Ty::Float(FloatKind::Float)),
            Some("double") if !complex && long > 0 => Some(Ty::Float(FloatKind::LongDouble)),
            Some("double" | "_Float64" | "_Float32x") if !complex => {
                Some(Ty::Float(FloatKind::Double))
            }
            Some("_Float64x") if !complex => Some(Ty::Float(FloatKind::LongDouble)),
            Some("__float128" | "_Float128") if !complex => Some(Ty::Float(FloatKind::Float128)),
            Some("__int128") => Some(int(IntKind::Int128, IntKind::UInt128)),
            Some("__builtin_va_list") => Some(Ty::VaList),
            Some(other) if other != "int" => Some(Ty::Unsupported(if complex {
                format!("_Complex {other}")
            } else {
                other.to_owned()
            })),
            _ if complex => Some(Ty::Unsupported("_Complex".to_owned())),
            _ if short => Some(int(IntKind::Short, IntKind::UnsignedShort)),
            _ if long >= 2 => Some(int(IntKind::LongLong, IntKind::UnsignedLongLong)),
            _ if long == 1 => Some(int(IntKind::Long, IntKind::UnsignedLong)),
            Some(_) => Some(int(IntKind::Int, IntKind::UnsignedInt)),
            None if signed || unsigned => Some(int(IntKind::Int, IntKind::UnsignedInt)),
            None => None,
        };
        let mut base = match (base, built) {
            (Some(id), _) => id,
            (None, Some(ty)) => self.arena.ty(ty),
            (None, None) => bail!("no type specifier before `{}`", self.peek()),
        };
        if is_const {
            base = self.arena.ty(Ty::Const(base));
        }
        Ok(Specs {
            base,
            typedef,
            local,
            attrs,
        })
    }

    /// Type of the first member of the aggregate whose `{` is at `open`. A
    /// `__transparent_union__` is passed as its first member.
    fn first_member(&mut self, open: usize) -> Result<TyId> {
        let resume = self.pos;
        self.pos = open + 1;
        let member = self.specs()?;
        let member = self.declarator(member.base, Attrs::default())?;
        self.pos = resume;
        Ok(member.ty)
    }

    /// After `(`: does a nested declarator follow, as opposed to a parameter
    /// list?
    fn nested_declarator_follows(&self) -> bool {
        let next = self.text(self.pos + 1);
        match self.kind(self.pos + 1) {
            Kind::Punct => matches!(next, "*" | "(" | "^"),
            Kind::Ident => {
                if ATTRIBUTE_WORDS.contains(&next) {
                    return true;
                }
                !(self.typedefs.contains_key(next)
                    || CONST_WORDS.contains(&next)
                    || QUALIFIERS.contains(&next)
                    || STORAGE.contains(&next)
                    || matches!(
                        next,
                        "void"
                            | "char"
                            | "short"
                            | "int"
                            | "long"
                            | "float"
                            | "double"
                            | "signed"
                            | "__signed__"
                            | "__signed"
                            | "unsigned"
                            | "_Bool"
                            | "_Complex"
                            | "__complex__"
                            | "struct"
                            | "union"
                            | "enum"
                            | "__int128"
                            | "__float128"
                            | "_Float128"
                            | "_Float64x"
                            | "_Float64"
                            | "_Float32x"
                            | "_Float32"
                            | "__builtin_va_list"
                            | "__typeof__"
                            | "typeof"
                    ))
            }
            _ => false,
        }
    }

    /// Qualifiers after a `*`. Returns whether the pointer itself is `const`.
    fn pointer_qualifiers(&mut self, attrs: &mut Attrs) -> Result<bool> {
        let mut is_const = false;
        loop {
            if self.at_any(CONST_WORDS) {
                is_const = true;
                self.bump();
            } else if self.at_any(QUALIFIERS) || self.at("_Atomic") {
                self.bump();
            } else if self.at_any(ATTRIBUTE_WORDS) {
                self.attribute(attrs)?;
            } else {
                return Ok(is_const);
            }
        }
    }

    fn declarator(&mut self, base: TyId, outer: Attrs) -> Result<Declarator> {
        let mut attrs = outer;
        let mut ty = base;
        loop {
            if self.at("*") || self.at("^") {
                self.bump();
                ty = self.arena.ty(Ty::Ptr(ty));
                if self.pointer_qualifiers(&mut attrs)? {
                    ty = self.arena.ty(Ty::Const(ty));
                }
            } else if self.at_any(ATTRIBUTE_WORDS) {
                self.attribute(&mut attrs)?;
            } else {
                break;
            }
        }
        let mut name = None;
        let mut inner: Option<(usize, usize)> = None;
        let mut inner_attrs = Attrs::default();
        if self.at("(") && self.nested_declarator_follows() {
            let start = self.pos + 1;
            self.skip_group()?;
            let end = self.pos - 1;
            inner = Some((start, end));
            // Convention keywords written inside the parentheses belong to
            // the function type the parentheses are applied to.
            let resume = self.pos;
            self.pos = start;
            let mut depth = 0usize;
            while self.pos < end {
                if self.at("(") {
                    depth += 1;
                } else if self.at(")") {
                    depth = depth.saturating_sub(1);
                } else if depth == 0 && self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut inner_attrs)?;
                    continue;
                }
                self.bump();
            }
            self.pos = resume;
        } else if self.peek_kind() == Kind::Ident
            && !ASM_WORDS.contains(&self.peek())
            && !ATTRIBUTE_WORDS.contains(&self.peek())
        {
            name = Some(self.peek().to_owned());
            self.bump();
        }
        let mut suffixes = Vec::new();
        loop {
            if self.at("[") {
                let start = self.pos + 1;
                self.skip_group()?;
                let len = (self.pos - 1 == start + 1 && self.kind(start) == Kind::Number)
                    .then(|| parse_c_integer(self.text(start)))
                    .flatten();
                suffixes.push(Suffix::Array(len));
            } else if self.at("(") {
                suffixes.push(self.parameters()?);
            } else {
                break;
            }
        }
        for (index, suffix) in suffixes.into_iter().enumerate().rev() {
            ty = match suffix {
                Suffix::Array(len) => self.arena.ty(Ty::Array(ty, len)),
                Suffix::Func {
                    params,
                    variadic,
                    unprototyped,
                } => {
                    let conv = if index == 0 {
                        inner_attrs.conv.or(attrs.conv)
                    } else {
                        None
                    };
                    let sig = self.arena.sig(Sig {
                        ret: ty,
                        params,
                        variadic,
                        unprototyped,
                        conv: conv.unwrap_or(DeclaredConvention::C),
                    });
                    self.arena.ty(Ty::Func(sig))
                }
            };
        }
        if let Some((start, end)) = inner {
            let resume = self.pos;
            self.pos = start;
            let nested = self.declarator(ty, Attrs::default())?;
            if self.pos != end {
                bail!(
                    "unparsed tokens in nested declarator near `{}`",
                    self.peek()
                );
            }
            self.pos = resume;
            name = nested.name;
            ty = nested.ty;
        }
        Ok(Declarator { name, ty })
    }

    fn parameters(&mut self) -> Result<Suffix> {
        self.expect("(")?;
        let mut params = Vec::new();
        let mut variadic = false;
        if self.eat(")") {
            return Ok(Suffix::Func {
                params,
                variadic,
                unprototyped: true,
            });
        }
        if self.at("void") && self.text(self.pos + 1) == ")" {
            self.bump();
            self.bump();
            return Ok(Suffix::Func {
                params,
                variadic,
                unprototyped: false,
            });
        }
        loop {
            if self.eat("...") {
                variadic = true;
                self.expect(")")?;
                break;
            }
            let specs = self.specs()?;
            let declarator = self.declarator(specs.base, specs.attrs)?;
            let mut ignored = Attrs::default();
            while self.at_any(ATTRIBUTE_WORDS) {
                self.attribute(&mut ignored)?;
            }
            // Parameter adjustment: arrays and functions decay to pointers.
            let unqualified = self.arena.strip_const(declarator.ty);
            let ty = match self.arena.get(unqualified).clone() {
                Ty::Array(element, _) => self.arena.ty(Ty::Ptr(element)),
                Ty::Func(_) => self.arena.ty(Ty::Ptr(unqualified)),
                // An array typedef decays the same way (`jmp_buf env`, which
                // musl declares where glibc wrote `struct __jmp_buf_tag
                // env[1]`). Applied to the `posix` family only: the windows
                // table was generated without it and is kept as it is.
                Ty::Typedef(..) if self.family == Family::Posix => {
                    match self.arena.resolve(unqualified).clone() {
                        Ty::Array(element, _) => self.arena.ty(Ty::Ptr(element)),
                        _ => unqualified,
                    }
                }
                _ => unqualified,
            };
            params.push((declarator.name.unwrap_or_default(), ty));
            if self.eat(",") {
                continue;
            }
            self.expect(")")?;
            break;
        }
        Ok(Suffix::Func {
            params,
            variadic,
            unprototyped: false,
        })
    }

    fn register_typedef(&mut self, name: String, declared: TyId) -> Result<()> {
        let declared = self.arena.strip_const(declared);
        let mut target = declared;
        let pointer = self.model.pointer_bytes();
        let fixed =
            |arena: &mut Arena, kind: IntKind, want: u8, model: DataModel| -> Result<TyId> {
                match arena.int_bytes(declared, model) {
                    Some(bytes) if bytes == want => Ok(arena.ty(Ty::Int(kind))),
                    other => {
                        bail!("typedef {name}: expected a {want}-byte integer, found {other:?}")
                    }
                }
            };
        if POINTER_SIGNED.contains(&name.as_str()) {
            target = fixed(self.arena, IntKind::IntPtr, pointer, self.model)?;
        } else if POINTER_UNSIGNED.contains(&name.as_str()) {
            target = fixed(self.arena, IntKind::UIntPtr, pointer, self.model)?;
        } else if self.family == Family::Posix && POSIX_FIXED64_SIGNED.contains(&name.as_str()) {
            target = fixed(self.arena, IntKind::LongLong, 8, self.model)?;
        } else if self.family == Family::Posix && POSIX_FIXED64_UNSIGNED.contains(&name.as_str()) {
            target = fixed(self.arena, IntKind::UnsignedLongLong, 8, self.model)?;
        } else if self.family == Family::Windows {
            // `HANDLE`, and the `DECLARE_HANDLE(name)` pattern
            // `typedef struct name__ *name`.
            let handle = match self.arena.get(declared) {
                Ty::Ptr(pointee) => match self.arena.get(*pointee) {
                    Ty::Void => WINDOWS_VOID_HANDLES.contains(&name.as_str()),
                    Ty::Struct(tag) => tag.strip_suffix("__") == Some(name.as_str()),
                    _ => false,
                },
                _ => false,
            };
            if handle {
                target = self.arena.ty(Ty::Handle);
            }
        }
        if let Ty::Struct(tag) | Ty::Union(tag) | Ty::Enum(tag) = self.arena.get(declared)
            && tag.starts_with('\u{1}')
            && !self.arena.anon_names.contains_key(tag)
        {
            let tag = tag.clone();
            self.arena.anon_names.insert(tag, name.clone());
        }
        if !self.typedefs.contains_key(&name) {
            let id = self.arena.ty(Ty::Typedef(name.clone(), target));
            self.typedefs.insert(name, id);
        }
        Ok(())
    }

    fn external_declaration(&mut self) -> Result<()> {
        if self.eat(";") {
            return Ok(());
        }
        if self.at_any(&["_Static_assert", "static_assert"]) || self.at_any(ASM_WORDS) {
            while !self.at(";") && self.peek_kind() != Kind::Eof {
                if self.at("(") || self.at("{") {
                    self.skip_group()?;
                } else {
                    self.bump();
                }
            }
            self.bump();
            return Ok(());
        }
        let first = self.pos;
        let specs = self.specs()?;
        if self.eat(";") {
            return Ok(());
        }
        loop {
            let name_token = self.pos;
            let declarator = self.declarator(specs.base, specs.attrs)?;
            let mut attrs = specs.attrs;
            let mut asm_label = None;
            loop {
                if self.at_any(ASM_WORDS) {
                    self.bump();
                    let start = self.pos;
                    self.skip_group()?;
                    let mut label = String::new();
                    for index in start..self.pos {
                        if self.kind(index) == Kind::Str {
                            label.push_str(self.text(index).trim_matches('"'));
                        }
                    }
                    asm_label = Some(label);
                } else if self.at_any(ATTRIBUTE_WORDS) {
                    self.attribute(&mut attrs)?;
                } else {
                    break;
                }
            }
            let Some(name) = declarator.name else {
                bail!("declaration without a name near `{}`", self.peek());
            };
            if specs.typedef {
                let mut declared = declarator.ty;
                if attrs.transparent_union
                    && let Ty::Union(tag) = self.arena.get(declared)
                    && let Some(open) = self.union_bodies.get(tag).copied()
                {
                    declared = self.first_member(open)?;
                }
                self.register_typedef(name, declared)?;
            } else if let Ty::Func(sig) = self.arena.get(declarator.ty).clone() {
                let mut sig = sig;
                // A convention attribute written after the parameter list.
                if let Some(conv) = attrs.conv
                    && self.arena.sigs[sig as usize].conv != conv
                {
                    let mut changed = self.arena.sigs[sig as usize].clone();
                    changed.conv = conv;
                    sig = self.arena.sig(changed);
                }
                let header = self.header_of(name_token.max(first));
                self.decls.push(Decl {
                    name,
                    sig,
                    noreturn: attrs.noreturn,
                    manual: header == "manual",
                    header,
                    asm_label,
                    local: specs.local,
                });
            }
            if self.eat(",") {
                continue;
            }
            if self.eat(";") {
                return Ok(());
            }
            if self.at("=") {
                while !self.at(";") && !self.at(",") && self.peek_kind() != Kind::Eof {
                    if self.at("(") || self.at("{") || self.at("[") {
                        self.skip_group()?;
                    } else {
                        self.bump();
                    }
                }
                if self.eat(",") {
                    continue;
                }
                self.expect(";")?;
                return Ok(());
            }
            if self.at("{") {
                if !specs.typedef
                    && let Some(last) = self.decls.last_mut()
                {
                    last.local = true;
                }
                return self.skip_group();
            }
            bail!("unexpected `{}` after declarator", self.peek());
        }
    }

    fn recover(&mut self, start: usize) {
        self.pos = self.pos.max(start);
        let mut depth = 0usize;
        loop {
            if self.peek_kind() == Kind::Eof {
                return;
            }
            let text = self.peek();
            let punct = self.peek_kind() == Kind::Punct;
            self.bump();
            if !punct {
                continue;
            }
            match text {
                "{" => depth += 1,
                "}" => {
                    depth = depth.saturating_sub(1);
                    if depth == 0 {
                        self.eat(";");
                        return;
                    }
                }
                ";" if depth == 0 => return,
                _ => {}
            }
        }
    }

    fn run(&mut self) {
        while self.peek_kind() != Kind::Eof {
            let start = self.pos;
            if let Err(error) = self.external_declaration() {
                self.error_count += 1;
                let header = self.header_of(start);
                *self.errors_by_header.entry(header.clone()).or_default() += 1;
                // Compiler intrinsic headers use vector types this parser
                // does not model; they declare no library functions.
                if self.errors.len() < 12 && !header.ends_with("intrin.h") {
                    let snippet: Vec<&str> = (start..(start + 12).min(self.tokens.len() - 1))
                        .map(|index| self.text(index))
                        .collect();
                    self.errors.push(format!(
                        "{}: {error}: {}",
                        self.header_of(start),
                        snippet.join(" ")
                    ));
                }
                self.recover(start + 1);
            }
        }
    }
}

fn parse_c_integer(text: &str) -> Option<u32> {
    let digits = text.trim_end_matches(['u', 'U', 'l', 'L']);
    if let Some(hex) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        u32::from_str_radix(hex, 16).ok()
    } else {
        digits.parse().ok()
    }
}

/// Path of a header relative to its include root, so the tables do not
/// depend on where the toolchain is installed.
fn normalize_header(path: &str) -> String {
    let path = path.replace('\\', "/");
    if path == "manual" {
        return path;
    }
    let tail = path.rfind("/include/").map_or(path.as_str(), |position| {
        &path[position + "/include/".len()..]
    });
    let tail = tail
        .strip_prefix("x86_64-linux-gnu/")
        .or_else(|| tail.strip_prefix("x86_64-w64-mingw32/"))
        .unwrap_or(tail);
    tail.rsplit_once(":/")
        .map_or(tail, |(_, rest)| rest)
        .trim_start_matches("./")
        .to_owned()
}

struct ParsedUnit {
    decls: Vec<Decl>,
    error_count: usize,
    errors: Vec<String>,
    typedefs: usize,
    typedef_names: Vec<String>,
    /// Headers (as [`normalize_header`] names them) that own at least one
    /// token of the unit.
    token_headers: BTreeSet<String>,
}

/// Whether a MinGW-w64 header, or the IDL file WIDL generated it from,
/// carries a GNU LGPL notice (the Wine-derived headers).
fn lgpl_notice(include: &Path, header: &str, cache: &mut HashMap<String, bool>) -> bool {
    if let Some(known) = cache.get(header) {
        return *known;
    }
    let lgpl = |text: &str| text.contains("Lesser General Public");
    let result = match std::fs::read_to_string(include.join(header)) {
        Ok(text) => {
            lgpl(&text)
                || text
                    .lines()
                    .take(3)
                    .find_map(|line| {
                        let start = line.find(" from ")? + " from ".len();
                        let rest = &line[start..];
                        let end = rest.find(".idl")? + ".idl".len();
                        Path::new(&rest[..end])
                            .file_name()
                            .map(|name| include.join(name))
                    })
                    .and_then(|idl| std::fs::read_to_string(idl).ok())
                    .is_some_and(|idl| lgpl(&idl))
        }
        Err(_) => false,
    };
    cache.insert(header.to_owned(), result);
    result
}

fn report_unit(report: &mut String, name: &str, parsed: &ParsedUnit) -> Result<()> {
    writeln!(
        report,
        "  unit {name}: {} function declarations, {} typedefs, {} parse errors",
        parsed.decls.len(),
        parsed.typedefs,
        parsed.error_count
    )?;
    for error in &parsed.errors {
        writeln!(report, "    {error}")?;
    }
    Ok(())
}

fn parse_unit(
    arena: &mut Arena,
    family: Family,
    model: DataModel,
    unit: usize,
    source: &str,
) -> ParsedUnit {
    let (tokens, files) = lex(source);
    let token_headers: BTreeSet<String> = tokens
        .iter()
        .map(|token| token.file as usize)
        .collect::<BTreeSet<_>>()
        .into_iter()
        .filter_map(|file| files.get(file).map(|path| normalize_header(path)))
        .collect();
    let mut parser = Parser {
        source,
        tokens,
        files,
        pos: 0,
        arena,
        family,
        model,
        unit,
        anon: 0,
        typedefs: HashMap::new(),
        union_bodies: HashMap::new(),
        decls: Vec::new(),
        errors: Vec::new(),
        errors_by_header: BTreeMap::new(),
        error_count: 0,
    };
    for (name, kind) in [
        ("__int128_t", IntKind::Int128),
        ("__uint128_t", IntKind::UInt128),
    ] {
        let id = parser.arena.ty(Ty::Int(kind));
        parser.typedefs.insert(name.to_owned(), id);
    }
    let va_list = parser.arena.ty(Ty::VaList);
    parser
        .typedefs
        .insert("__builtin_ms_va_list".to_owned(), va_list);
    parser.run();
    let mut errors: Vec<String> = parser
        .errors_by_header
        .iter()
        .map(|(header, count)| format!("{count} in {header}"))
        .collect();
    errors.extend(parser.errors);
    let mut typedef_names: Vec<String> = parser.typedefs.keys().cloned().collect();
    typedef_names.sort();
    ParsedUnit {
        typedefs: parser.typedefs.len(),
        typedef_names,
        token_headers,
        decls: parser.decls,
        error_count: parser.error_count,
        errors,
    }
}

// ---------------------------------------------------------------------------
// Export lists
// ---------------------------------------------------------------------------

/// Symbols with an `__imp_` entry in the symbol index of a COFF import
/// library (`ar` archive; the index is the first member, named `/`).
fn implib_exports(bytes: &[u8]) -> Vec<String> {
    let mut names = Vec::new();
    if !bytes.starts_with(b"!<arch>\n") || bytes.len() < 8 + 60 {
        return names;
    }
    let header = &bytes[8..8 + 60];
    if &header[..2] != b"/ " {
        return names;
    }
    let size: usize = std::str::from_utf8(&header[48..58])
        .ok()
        .and_then(|text| text.trim().parse().ok())
        .unwrap_or(0);
    let Some(body) = bytes.get(68..68 + size) else {
        return names;
    };
    if body.len() < 4 {
        return names;
    }
    let count = u32::from_be_bytes([body[0], body[1], body[2], body[3]]) as usize;
    let Some(strings) = body.get(4 + count.saturating_mul(4)..) else {
        return names;
    };
    for raw in strings.split(|byte| *byte == 0).take(count) {
        if let Ok(name) = std::str::from_utf8(raw)
            && let Some(symbol) = name.strip_prefix("__imp_")
        {
            names.push(symbol.to_owned());
        }
    }
    names
}

fn elf_exports(bytes: &[u8]) -> Result<Vec<String>> {
    let file = object::File::parse(bytes)?;
    let mut names = Vec::new();
    for symbol in file.dynamic_symbols() {
        if symbol.is_undefined() || !symbol.is_global() && !symbol.is_weak() {
            continue;
        }
        if let Ok(name) = symbol.name() {
            names.push(name.to_owned());
        }
    }
    Ok(names)
}

// ---------------------------------------------------------------------------
// Table construction
// ---------------------------------------------------------------------------

struct Built {
    family: Family,
    digest: String,
    pool: Vec<u8>,
    rows: Vec<RawRow>,
    row_names: Vec<String>,
    params: Vec<RawParam>,
    types: Vec<RawType>,
    sigs: Vec<RawSig>,
    names: Vec<u32>,
    headers: Vec<u32>,
    libs: Vec<u32>,
    lib_names: Vec<String>,
    lib_ranges: Vec<(u32, u32)>,
    lib_rows: Vec<u32>,
    by_id: Vec<u32>,
}

#[derive(Default)]
struct Pool {
    bytes: Vec<u8>,
    index: HashMap<String, u32>,
}

impl Pool {
    fn new() -> Self {
        let mut pool = Self::default();
        pool.bytes.push(0);
        pool.index.insert(String::new(), 0);
        pool
    }

    fn add(&mut self, text: &str) -> Result<u32> {
        if let Some(offset) = self.index.get(text) {
            return Ok(*offset);
        }
        let len = u8::try_from(text.len()).map_err(|_| anyhow!("name too long: {text}"))?;
        let offset = u32::try_from(self.bytes.len())?;
        self.bytes.push(len);
        self.bytes.extend_from_slice(text.as_bytes());
        self.index.insert(text.to_owned(), offset);
        Ok(offset)
    }
}

struct Encoder<'a> {
    arena: &'a Arena,
    pool: Pool,
    types: Vec<RawType>,
    type_index: HashMap<(u8, u8, u32, u32), u16>,
    type_memo: HashMap<TyId, u16>,
    sigs: Vec<RawSig>,
    sig_memo: HashMap<SigId, u32>,
    params: Vec<RawParam>,
    param_memo: HashMap<SigId, u32>,
    names: Vec<u32>,
    name_index: HashMap<String, u16>,
}

impl Encoder<'_> {
    fn raw_type(&mut self, kind: u8, flags: u8, a: u32, b: u32) -> Result<u16> {
        if let Some(index) = self.type_index.get(&(kind, flags, a, b)) {
            return Ok(*index);
        }
        let index =
            u16::try_from(self.types.len()).map_err(|_| anyhow!("more than 65535 types"))?;
        self.types.push(db::ty(kind, flags, a, b));
        self.type_index.insert((kind, flags, a, b), index);
        Ok(index)
    }

    fn tag(&mut self, tag: &str) -> Result<u32> {
        if tag.starts_with('\u{1}') {
            let name = self.arena.anon_names.get(tag).cloned().unwrap_or_default();
            self.pool.add(&name)
        } else {
            self.pool.add(tag)
        }
    }

    fn ty(&mut self, id: TyId) -> Result<u16> {
        let id = self.arena.strip_const(id);
        if let Some(index) = self.type_memo.get(&id) {
            return Ok(*index);
        }
        let index = match self.arena.get(id).clone() {
            Ty::Void => self.raw_type(db::KIND_VOID, 0, 0, 0)?,
            Ty::Bool => self.raw_type(db::KIND_BOOL, 0, 0, 0)?,
            Ty::Int(kind) => self.raw_type(db::KIND_INT, 0, kind.code(), 0)?,
            Ty::Float(kind) => self.raw_type(db::KIND_FLOAT, 0, kind.code(), 0)?,
            Ty::VaList => self.raw_type(db::KIND_VA_LIST, 0, 0, 0)?,
            Ty::Handle => self.raw_type(db::KIND_HANDLE, 0, 0, 0)?,
            Ty::Ptr(pointee) => {
                let flags = if self.arena.is_const(pointee) {
                    db::TYPE_CONST_POINTEE
                } else {
                    0
                };
                let pointee = self.ty(pointee)?;
                self.raw_type(db::KIND_POINTER, flags, u32::from(pointee), 0)?
            }
            Ty::Const(inner) => self.ty(inner)?,
            Ty::Array(element, len) => {
                let element = self.ty(element)?;
                self.raw_type(
                    db::KIND_ARRAY,
                    0,
                    u32::from(element),
                    len.unwrap_or(db::ARRAY_NO_LENGTH),
                )?
            }
            Ty::Typedef(name, target) => {
                let name = self.pool.add(&name)?;
                let target = self.ty(target)?;
                self.raw_type(db::KIND_TYPEDEF, 0, name, u32::from(target))?
            }
            Ty::Struct(tag) => {
                let tag = self.tag(&tag)?;
                self.raw_type(db::KIND_STRUCT, 0, tag, 0)?
            }
            Ty::Union(tag) => {
                let tag = self.tag(&tag)?;
                self.raw_type(db::KIND_UNION, 0, tag, 0)?
            }
            Ty::Enum(tag) => {
                let tag = self.tag(&tag)?;
                self.raw_type(db::KIND_ENUM, 0, tag, 0)?
            }
            Ty::Func(sig) => {
                let sig = self.sig(sig)?;
                self.raw_type(db::KIND_FUNCTION, 0, sig, 0)?
            }
            Ty::Unsupported(what) => {
                let what = self.pool.add(&what)?;
                self.raw_type(db::KIND_UNSUPPORTED, 0, what, 0)?
            }
        };
        self.type_memo.insert(id, index);
        Ok(index)
    }

    fn param_name(&mut self, name: &str) -> Result<u16> {
        let trimmed = name.trim_start_matches('_');
        if let Some(index) = self.name_index.get(trimmed) {
            return Ok(*index);
        }
        let offset = self.pool.add(trimmed)?;
        let index = u16::try_from(self.names.len())
            .map_err(|_| anyhow!("more than 65535 parameter names"))?;
        self.names.push(offset);
        self.name_index.insert(trimmed.to_owned(), index);
        Ok(index)
    }

    /// Start index of a signature's parameter run.
    fn param_run(&mut self, sig: SigId) -> Result<u32> {
        if let Some(start) = self.param_memo.get(&sig) {
            return Ok(*start);
        }
        let list = self.arena.sigs[sig as usize].params.clone();
        if list.len() > 255 {
            bail!("more than 255 parameters");
        }
        let mut encoded = Vec::with_capacity(list.len());
        for (name, ty) in &list {
            let ty = self.ty(*ty)?;
            let name = self.param_name(name)?;
            encoded.push(db::par(name, ty));
        }
        let start = u32::try_from(self.params.len())?;
        self.params.extend(encoded);
        self.param_memo.insert(sig, start);
        Ok(start)
    }

    fn sig_flags(&self, sig: SigId) -> u8 {
        let sig = &self.arena.sigs[sig as usize];
        (if sig.variadic { FLAG_VARIADIC } else { 0 })
            | (if sig.unprototyped {
                FLAG_UNPROTOTYPED
            } else {
                0
            })
    }

    fn sig(&mut self, sig: SigId) -> Result<u32> {
        if let Some(index) = self.sig_memo.get(&sig) {
            return Ok(*index);
        }
        let data = self.arena.sigs[sig as usize].clone();
        let ret = self.ty(data.ret)?;
        let params = self.param_run(sig)?;
        let index = u32::try_from(self.sigs.len())?;
        self.sigs.push(db::sig(
            params,
            ret,
            data.params.len() as u8,
            db::convention_code(data.conv),
            self.sig_flags(sig),
        ));
        self.sig_memo.insert(sig, index);
        Ok(index)
    }
}

struct Selected {
    decl: Decl,
    alias: bool,
}

/// `(forwarding export, target library key, target symbol)`.
type Forwarder = (String, String, String);

/// Named export forwarders of a PE image.
fn pe_forwarders(path: &Path) -> Result<Vec<Forwarder>> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let file = object::File::parse(bytes.as_slice())?;
    let mut out = Vec::new();
    for export in file.exports()? {
        let export = export?;
        let object::NameOrOrdinal::Name(name) = export.name() else {
            continue;
        };
        if let object::ExportTarget::Reexport {
            library,
            name: object::NameOrOrdinal::Name(target),
        } = export.target()
        {
            out.push((
                String::from_utf8_lossy(name).into_owned(),
                db::library_key(&String::from_utf8_lossy(library)),
                String::from_utf8_lossy(target).into_owned(),
            ));
        }
    }
    out.sort();
    Ok(out)
}

fn build_table(
    family: Family,
    arena: &Arena,
    units: Vec<ParsedUnit>,
    exports: &BTreeMap<String, BTreeSet<String>>,
    forwarders: &[Forwarder],
    report: &mut String,
) -> Result<Built> {
    let mut exported: HashMap<&str, Vec<&str>> = HashMap::new();
    for (library, symbols) in exports {
        for symbol in symbols {
            exported.entry(symbol).or_default().push(library);
        }
    }
    // First declaration of a name wins; a prototyped declaration replaces an
    // unprototyped one.
    let mut chosen: BTreeMap<String, Selected> = BTreeMap::new();
    let consider =
        |name: &str, decl: &Decl, alias: bool, chosen: &mut BTreeMap<String, Selected>| {
            if !decl.manual && !exported.contains_key(name) {
                // No library on the generation machine exports the name. glibc's
                // export lists are complete, so an unexported declaration there
                // is internal (`__acos`). The MinGW import libraries do not cover
                // every Windows DLL and API set, so a plain `extern` declaration
                // in a Windows header is kept, unless it is `static`/`inline`
                // (a header-only helper) or a MIDL-generated proxy or stub.
                let generated = ["_Proxy", "_Stub"]
                    .iter()
                    .any(|suffix| name.ends_with(suffix));
                if family != Family::Windows || decl.local || generated {
                    return;
                }
            }
            if name.starts_with("__builtin_") {
                return;
            }
            let unprototyped = arena.sigs[decl.sig as usize].unprototyped;
            match chosen.get(name) {
                Some(existing)
                    if !(arena.sigs[existing.decl.sig as usize].unprototyped && !unprototyped) => {}
                _ => {
                    let mut decl = decl.clone();
                    decl.name = name.to_owned();
                    chosen.insert(name.to_owned(), Selected { decl, alias });
                }
            }
        };
    for unit in &units {
        for decl in &unit.decls {
            match &decl.asm_label {
                // The declaration's linker-level name is the label. The C
                // name is kept as well: the library exports it for binaries
                // built without the redirect.
                Some(label) if label != &decl.name => {
                    consider(label, decl, true, &mut chosen);
                    consider(&decl.name, decl, false, &mut chosen);
                }
                _ => consider(&decl.name, decl, false, &mut chosen),
            }
        }
    }
    if family == Family::Windows {
        // ntdll exports every system call stub under both an `Nt` and a `Zw`
        // name with the same signature; headers usually declare one.
        let twins: Vec<(String, Decl)> = chosen
            .iter()
            .filter_map(|(name, selected)| {
                let (prefix, rest) = name.split_at_checked(2)?;
                let twin = match prefix {
                    "Nt" => format!("Zw{rest}"),
                    "Zw" => format!("Nt{rest}"),
                    _ => return None,
                };
                let in_ntdll = |symbol: &str| {
                    exports
                        .get("ntdll")
                        .is_some_and(|symbols| symbols.contains(symbol))
                };
                (rest.starts_with(|first: char| first.is_ascii_uppercase())
                    && in_ntdll(name)
                    && in_ntdll(&twin))
                .then(|| (twin, selected.decl.clone()))
            })
            .collect();
        for (twin, decl) in twins {
            if !chosen.contains_key(&twin) {
                let mut decl = decl;
                decl.name = twin.clone();
                chosen.insert(twin, Selected { decl, alias: true });
            }
        }
    }

    if family == Family::Posix {
        let mut aliased = 0usize;
        for (alias, target) in POSIX_ABI_ALIASES {
            if chosen.contains_key(*alias) || !exported.contains_key(alias) {
                continue;
            }
            let Some(selected) = chosen.get(*target) else {
                writeln!(report, "  posix alias `{alias}`: no row for `{target}`")?;
                continue;
            };
            let mut decl = selected.decl.clone();
            decl.name = (*alias).to_owned();
            chosen.insert((*alias).to_owned(), Selected { decl, alias: true });
            aliased += 1;
        }
        writeln!(report, "  posix: {aliased} rows from glibc ABI aliases")?;
    }

    // An export forwarder is the same entry point under another name, so the
    // target takes the forwarding export's declaration when no header
    // declares the target itself.
    let mut forwarded = 0usize;
    for (from, library, target) in forwarders {
        let known = exports
            .get(library)
            .is_some_and(|symbols| symbols.contains(target));
        if !known || chosen.contains_key(target) {
            continue;
        }
        if let Some(selected) = chosen.get(from) {
            let mut decl = selected.decl.clone();
            decl.name = target.clone();
            chosen.insert(target.clone(), Selected { decl, alias: true });
            forwarded += 1;
        }
    }
    if !forwarders.is_empty() {
        writeln!(
            report,
            "  {}: {forwarded} rows from export forwarders",
            family.name()
        )?;
    }

    let mut audit: HashMap<&str, Audit> = HashMap::new();
    for (audit_family, name, decision) in NORETURN_AUDIT {
        if *audit_family == family {
            audit.insert(name, *decision);
            if !chosen.contains_key(*name) {
                writeln!(
                    report,
                    "  noreturn audit: `{name}` has no row in {}",
                    family.name()
                )?;
            }
        }
    }

    let mut encoder = Encoder {
        arena,
        pool: Pool::new(),
        types: Vec::new(),
        type_index: HashMap::new(),
        type_memo: HashMap::new(),
        sigs: Vec::new(),
        sig_memo: HashMap::new(),
        params: Vec::new(),
        param_memo: HashMap::new(),
        names: vec![0],
        name_index: HashMap::from([(String::new(), 0)]),
    };
    let mut headers: Vec<u32> = Vec::new();
    let mut header_index: HashMap<String, u16> = HashMap::new();
    let mut rows = Vec::with_capacity(chosen.len());
    let mut row_names = Vec::with_capacity(chosen.len());
    let mut ids: HashMap<u32, String> = HashMap::new();
    // BTreeMap iteration is in byte order of the symbol.
    for (name, selected) in &chosen {
        let decl = &selected.decl;
        let sig = &arena.sigs[decl.sig as usize];
        let id = db::row_id_for(family, name).0;
        if let Some(other) = ids.insert(id, name.clone()) {
            bail!("row ID collision between `{other}` and `{name}`");
        }
        let header = match header_index.get(&decl.header) {
            Some(index) => *index,
            None => {
                let index = u16::try_from(headers.len())?;
                headers.push(encoder.pool.add(&decl.header)?);
                header_index.insert(decl.header.clone(), index);
                index
            }
        };
        let mut flags = encoder.sig_flags(decl.sig);
        if decl.noreturn {
            flags |= FLAG_NORETURN;
        }
        match audit.get(name.as_str()) {
            Some(Audit::Never) => {
                // Keep the header's attribute as the source when it agrees.
                if flags & FLAG_NORETURN == 0 {
                    flags |= FLAG_NORETURN | FLAG_NORETURN_AUDITED;
                }
            }
            Some(Audit::Conditional) => {
                flags =
                    (flags & !FLAG_NORETURN) | FLAG_NORETURN_CONDITIONAL | FLAG_NORETURN_AUDITED;
            }
            Some(Audit::Returns) => {
                flags = (flags & !FLAG_NORETURN) | FLAG_NORETURN_AUDITED;
            }
            None => {}
        }
        if decl.manual {
            flags |= FLAG_MANUAL;
        }
        if selected.alias {
            flags |= FLAG_ALIAS;
        }
        let ret = encoder.ty(sig.ret)?;
        let params = encoder.param_run(decl.sig)?;
        let name_offset = encoder.pool.add(name)?;
        rows.push(db::row(
            id,
            name_offset,
            params,
            ret,
            header,
            sig.params.len() as u8,
            db::convention_code(sig.conv),
            flags,
        ));
        row_names.push(name.clone());
    }

    // Library index: only libraries that export at least one row.
    let mut per_library: BTreeMap<&str, Vec<u32>> = BTreeMap::new();
    for (index, name) in row_names.iter().enumerate() {
        if let Some(libraries) = exported.get(name.as_str()) {
            for library in libraries {
                per_library.entry(library).or_default().push(index as u32);
            }
        }
    }
    let mut libs = Vec::new();
    let mut lib_names = Vec::new();
    let mut lib_ranges = Vec::new();
    let mut lib_rows = Vec::new();
    for (library, mut indices) in per_library {
        indices.sort_unstable();
        indices.dedup();
        let start = lib_rows.len() as u32;
        lib_rows.extend(indices);
        libs.push(encoder.pool.add(library)?);
        lib_names.push(library.to_owned());
        lib_ranges.push((start, lib_rows.len() as u32));
    }
    let mut by_id: Vec<u32> = (0..rows.len() as u32).collect();
    by_id.sort_by_key(|index| rows[*index as usize].id);

    let digest = db::canonical_digest(
        family,
        &encoder.pool.bytes,
        &rows,
        &encoder.params,
        &encoder.types,
        &encoder.sigs,
        &encoder.names,
        &headers,
        &libs,
        &lib_ranges,
        &lib_rows,
        &by_id,
    );
    let parse_errors: usize = units.iter().map(|unit| unit.error_count).sum();
    writeln!(
        report,
        "  {}: {} rows, {} parameters, {} types, {} function types, {} parameter names, {} libraries, pool {} bytes, {} parse errors",
        family.name(),
        rows.len(),
        encoder.params.len(),
        encoder.types.len(),
        encoder.sigs.len(),
        encoder.names.len(),
        libs.len(),
        encoder.pool.bytes.len(),
        parse_errors,
    )?;
    Ok(Built {
        family,
        digest,
        pool: encoder.pool.bytes,
        rows,
        row_names,
        params: encoder.params,
        types: encoder.types,
        sigs: encoder.sigs,
        names: encoder.names,
        headers,
        libs,
        lib_names,
        lib_ranges,
        lib_rows,
        by_id,
    })
}

// ---------------------------------------------------------------------------
// Rust source emission
// ---------------------------------------------------------------------------

fn emit_table(built: &Built) -> String {
    let mut out = String::new();
    let family = match built.family {
        Family::Windows => "Windows",
        Family::Posix => "Posix",
    };
    out.push_str("// @generated by zword-protogen. Do not edit; see docs/prototype-sources.md.\n");
    out.push_str(
        "use super::{Family, RawParam, RawRow, RawSig, RawType, Table, par, row, sig, ty};\n\n",
    );
    let _ = writeln!(
        out,
        "pub static TABLE: Table = Table {{\n    family: Family::{family},\n    digest: \"{}\",\n    pool: POOL,\n    rows: &ROWS,\n    params: &PARAMS,\n    types: &TYPES,\n    sigs: &SIGS,\n    names: &NAMES,\n    headers: &HEADERS,\n    libs: &LIBS,\n    lib_ranges: &LIB_RANGES,\n    lib_rows: &LIB_ROWS,\n    by_id: &BY_ID,\n}};\n",
        built.digest
    );

    // Pool: one `\xNN` length byte then the text, a few entries per line.
    out.push_str("static POOL: &[u8] = b\"\\\n");
    let mut line = String::from("    ");
    let mut offset = 0usize;
    while offset < built.pool.len() {
        let len = built.pool[offset] as usize;
        let mut entry = format!("\\x{:02x}", len);
        for byte in &built.pool[offset + 1..offset + 1 + len] {
            match byte {
                b'"' | b'\\' => {
                    entry.push('\\');
                    entry.push(*byte as char);
                }
                0x20..=0x7e => entry.push(*byte as char),
                other => {
                    let _ = write!(entry, "\\x{other:02x}");
                }
            }
        }
        if line.len() + entry.len() > 110 {
            out.push_str(&line);
            out.push_str("\\\n");
            line = String::from("    ");
        }
        line.push_str(&entry);
        offset += 1 + len;
    }
    out.push_str(&line);
    out.push_str("\";\n\n");

    let _ = writeln!(out, "static ROWS: [RawRow; {}] = [", built.rows.len());
    for (raw, name) in built.rows.iter().zip(&built.row_names) {
        let _ = writeln!(
            out,
            "    row(0x{:08x}, {}, {}, {}, {}, {}, {}, {}), // {}",
            raw.id,
            raw.name,
            raw.params,
            raw.ret,
            raw.header,
            raw.nparams,
            raw.conv,
            raw.flags,
            name
        );
    }
    out.push_str("];\n\n");

    let _ = writeln!(out, "static PARAMS: [RawParam; {}] = [", built.params.len());
    wrap(
        &mut out,
        built
            .params
            .iter()
            .map(|param| format!("par({}, {})", param.name, param.ty)),
    );
    out.push_str("];\n\n");

    let _ = writeln!(out, "static TYPES: [RawType; {}] = [", built.types.len());
    wrap(
        &mut out,
        built
            .types
            .iter()
            .map(|raw| format!("ty({}, {}, {}, {})", raw.kind, raw.flags, raw.a, raw.b)),
    );
    out.push_str("];\n\n");

    let _ = writeln!(out, "static SIGS: [RawSig; {}] = [", built.sigs.len());
    wrap(
        &mut out,
        built.sigs.iter().map(|raw| {
            format!(
                "sig({}, {}, {}, {}, {})",
                raw.params, raw.ret, raw.nparams, raw.conv, raw.flags
            )
        }),
    );
    out.push_str("];\n\n");

    for (name, values) in [
        ("NAMES", &built.names),
        ("HEADERS", &built.headers),
        ("LIBS", &built.libs),
        ("LIB_ROWS", &built.lib_rows),
        ("BY_ID", &built.by_id),
    ] {
        let _ = writeln!(out, "static {name}: [u32; {}] = [", values.len());
        wrap(&mut out, values.iter().map(u32::to_string));
        out.push_str("];\n\n");
    }
    let _ = writeln!(out, "// Library order: {}", built.lib_names.join(" "));
    let _ = writeln!(
        out,
        "static LIB_RANGES: [(u32, u32); {}] = [",
        built.lib_ranges.len()
    );
    wrap(
        &mut out,
        built
            .lib_ranges
            .iter()
            .map(|(start, end)| format!("({start}, {end})")),
    );
    out.push_str("];\n");
    out
}

fn wrap(out: &mut String, items: impl Iterator<Item = String>) {
    let mut line = String::from("   ");
    for item in items {
        if line.len() + item.len() + 2 > 110 {
            out.push_str(&line);
            out.push('\n');
            line = String::from("   ");
        }
        line.push(' ');
        line.push_str(&item);
        line.push(',');
    }
    if line.trim().is_empty() {
        return;
    }
    out.push_str(&line);
    out.push('\n');
}

// ---------------------------------------------------------------------------
// regen
// ---------------------------------------------------------------------------

struct Options {
    /// PE images whose export forwarders (`KERNEL32!X -> NTDLL.Y`) give the
    /// forward target the forwarding export's declaration.
    forwarders: Vec<PathBuf>,
    mingw: Option<PathBuf>,
    /// Prepared POSIX inputs (`scripts/prototypes/posix_sources.py prepare`).
    posix_inputs: Option<PathBuf>,
    distro: Option<String>,
    out: PathBuf,
    work: Option<PathBuf>,
    reuse: bool,
    /// Keep the compiled-in `posix` table (see [`write_tables`]).
    keep_posix: bool,
    /// Keep the compiled-in `windows` table.
    keep_windows: bool,
}

fn run_capture(command: &mut Command, stdin: Option<&[u8]>, what: &str) -> Result<Vec<u8>> {
    command
        .stdin(if stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .with_context(|| format!("starting {what}"))?;
    let writer = stdin.map(|input| {
        let mut pipe = child.stdin.take();
        let input = input.to_vec();
        std::thread::spawn(move || {
            if let Some(pipe) = pipe.as_mut() {
                let _ = pipe.write_all(&input);
            }
        })
    });
    let output = child.wait_with_output()?;
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    if !output.status.success() {
        bail!(
            "{what} failed: {}",
            String::from_utf8_lossy(&output.stderr)
                .lines()
                .take(12)
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    Ok(output.stdout)
}

fn wsl(distro: Option<&str>) -> Command {
    let mut command = Command::new("wsl.exe");
    if let Some(distro) = distro {
        command.arg("-d").arg(distro);
    }
    command.arg("--");
    command
}

fn cached(
    options: &Options,
    name: &str,
    produce: impl FnOnce() -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let path = options.work.as_ref().map(|work| work.join(name));
    if options.reuse
        && let Some(path) = &path
        && path.exists()
    {
        return Ok(std::fs::read(path)?);
    }
    let bytes = produce()?;
    if let Some(path) = &path {
        std::fs::write(path, &bytes)?;
    }
    Ok(bytes)
}

fn regen(options: &Options) -> Result<()> {
    if let Some(work) = &options.work {
        std::fs::create_dir_all(work)?;
    }
    if options.keep_windows && options.keep_posix {
        bail!("--keep-windows and --keep-posix together leave nothing to regenerate");
    }
    let mut report = String::new();
    let mut sources: Vec<(String, String)> = Vec::new();
    let windows = if options.keep_windows {
        None
    } else {
        Some(build_windows(options, &mut report, &mut sources)?)
    };
    let posix = if options.keep_posix {
        None
    } else {
        Some(build_posix(options, &mut report, &mut sources)?)
    };
    write_tables(options, windows.as_ref(), posix.as_ref(), sources, &report)
}

fn build_windows(
    options: &Options,
    report: &mut String,
    sources: &mut Vec<(String, String)>,
) -> Result<Built> {
    let mut report = report;
    let mingw = options
        .mingw
        .as_ref()
        .ok_or_else(|| anyhow!("regen needs --mingw unless --keep-windows is given"))?;
    // --- Windows -----------------------------------------------------------
    let gcc = mingw.join("bin").join("gcc.exe");
    let mingw_version = std::fs::read_to_string(mingw.join("version_info.txt"))
        .ok()
        .and_then(|text| text.lines().next().map(str::to_owned))
        .unwrap_or_else(|| "unknown".to_owned());
    sources.push(("windows".to_owned(), mingw_version));
    let include = mingw
        .join("x86_64-w64-mingw32")
        .join("include")
        .to_string_lossy()
        .replace('\\', "/");
    let mut arena = Arena::default();
    let mut windows_units = Vec::new();
    for (index, unit) in WINDOWS_UNITS.iter().enumerate() {
        let text = cached(options, &format!("{}.i", unit.name), || {
            let mut command = Command::new(&gcc);
            let path = std::env::var_os("PATH").unwrap_or_default();
            let mut paths = vec![mingw.join("bin")];
            paths.extend(std::env::split_paths(&path));
            command
                .env("PATH", std::env::join_paths(paths)?)
                .args(["-E", "-std=gnu17", "-x", "c"])
                .args(
                    unit.args
                        .iter()
                        .map(|arg| arg.replace("{include}", &include)),
                )
                .arg("-");
            run_capture(&mut command, Some(unit.source.as_bytes()), unit.name)
        })?;
        let mut text = String::from_utf8_lossy(&text).into_owned();
        if index == 0 {
            text.push_str("\n# 1 \"manual\"\n");
            text.push_str(WINDOWS_MANUAL);
        }
        let parsed = parse_unit(&mut arena, Family::Windows, DataModel::Llp64, index, &text);
        report_unit(&mut report, unit.name, &parsed)?;
        windows_units.push(parsed);
    }

    // Function declarations from Wine-derived headers (LGPL notice in the
    // header or its IDL source) are not used; the `msdocs` unit declares
    // those functions from Microsoft's documentation instead.
    let include_dir = mingw.join("x86_64-w64-mingw32").join("include");
    let mut lgpl_cache: HashMap<String, bool> = HashMap::new();
    let mut excluded: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for unit in &mut windows_units {
        unit.decls.retain(|decl| {
            if decl.manual || !lgpl_notice(&include_dir, &decl.header, &mut lgpl_cache) {
                return true;
            }
            excluded
                .entry(decl.header.clone())
                .or_default()
                .insert(decl.name.clone());
            false
        });
    }
    writeln!(
        report,
        "  LGPL headers: {} headers, {} function declarations not used",
        excluded.len(),
        excluded.values().map(BTreeSet::len).sum::<usize>()
    )?;
    for (header, names) in &excluded {
        writeln!(report, "    {header}: {}", names.len())?;
    }

    let docs_base = cached(options, "msdocs-base.i", || preprocess_docs_base(mingw))?;
    let mut text = String::from_utf8_lossy(&docs_base).into_owned();
    text.push('\n');
    // The file is not preprocessed; drop its `/* source */` comments.
    let mut rest = WINDOWS_DOCS;
    while let Some(open) = rest.find("/*") {
        text.push_str(&rest[..open]);
        let close = rest[open..]
            .find("*/")
            .ok_or_else(|| anyhow!("unterminated comment in msdocs-windows.h"))?;
        rest = &rest[open + close + 2..];
    }
    text.push_str(rest);
    let mut docs = parse_unit(
        &mut arena,
        Family::Windows,
        DataModel::Llp64,
        WINDOWS_UNITS.len(),
        &text,
    );
    report_unit(&mut report, "msdocs", &docs)?;
    for header in &docs.token_headers {
        if lgpl_notice(&include_dir, header, &mut lgpl_cache) {
            bail!("the msdocs base unit uses the LGPL header {header}");
        }
    }
    let docs_errors: Vec<&String> = docs
        .errors
        .iter()
        .filter(|error| error.contains(DOCS_PREFIX))
        .collect();
    if !docs_errors.is_empty() {
        bail!(
            "parse errors in the msdocs declarations:\n{}",
            docs_errors
                .iter()
                .map(|error| error.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }
    docs.decls.retain_mut(|decl| {
        let Some(header) = decl.header.strip_prefix(DOCS_PREFIX) else {
            return false;
        };
        decl.header = header.to_owned();
        decl.manual = true;
        true
    });
    writeln!(report, "  msdocs: {} declarations", docs.decls.len())?;
    // First declaration wins: the documented declarations take precedence.
    windows_units.insert(0, docs);
    let mut windows_exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let lib_dir = mingw.join("x86_64-w64-mingw32").join("lib");
    let mut entries: Vec<PathBuf> = std::fs::read_dir(&lib_dir)
        .with_context(|| format!("reading {}", lib_dir.display()))?
        .filter_map(|entry| entry.ok().map(|entry| entry.path()))
        .collect();
    entries.sort();
    for path in entries {
        let Some(stem) = path
            .file_name()
            .and_then(|name| name.to_str())
            .and_then(|name| name.strip_prefix("lib"))
            .and_then(|name| name.strip_suffix(".a"))
        else {
            continue;
        };
        if WINDOWS_SKIPPED_IMPLIBS.contains(&stem) {
            continue;
        }
        let key = WINDOWS_IMPLIB_KEYS
            .iter()
            .find(|(from, _)| *from == stem)
            .map_or(stem, |(_, to)| *to)
            .to_ascii_lowercase();
        let symbols = implib_exports(&std::fs::read(&path)?);
        if !symbols.is_empty() {
            windows_exports.entry(key).or_default().extend(symbols);
        }
    }
    let mut forwarders = Vec::new();
    for path in &options.forwarders {
        forwarders.extend(pe_forwarders(path)?);
    }
    forwarders.sort();
    forwarders.dedup();
    let windows = build_table(
        Family::Windows,
        &arena,
        windows_units,
        &windows_exports,
        &forwarders,
        &mut report,
    )?;
    Ok(windows)
}

/// Converts a `/mnt/<drive>/...` path to the Windows path of the same file,
/// and a Windows path to its `/mnt/<drive>/...` form.
fn mnt_to_windows(path: &str) -> Option<PathBuf> {
    let rest = path.strip_prefix("/mnt/")?;
    let (drive, tail) = rest.split_once('/')?;
    (drive.len() == 1).then(|| PathBuf::from(format!("{}:/{tail}", drive.to_ascii_uppercase())))
}

fn windows_to_mnt(path: &Path) -> Result<String> {
    let text = path.to_string_lossy().replace('\\', "/");
    let (drive, tail) = text
        .split_once(":/")
        .ok_or_else(|| anyhow!("{} is not an absolute Windows path", path.display()))?;
    if drive.len() != 1 {
        bail!("{} is not on a drive WSL mounts under /mnt", path.display());
    }
    Ok(format!("/mnt/{}/{tail}", drive.to_ascii_lowercase()))
}

/// Whether header text carries a GNU LGPL notice or is part of the GNU C
/// Library.
fn lgpl_text(text: &str) -> bool {
    POSIX_LGPL_MARKERS
        .iter()
        .any(|marker| text.contains(marker))
}

/// The files a preprocessed unit read, from its `# <line> "<file>"` markers.
fn line_marker_files(text: &str) -> BTreeSet<String> {
    text.lines()
        .filter_map(|line| {
            let rest = line.strip_prefix("# ")?;
            let (number, rest) = rest.split_once(' ')?;
            number.parse::<u32>().ok()?;
            let rest = rest.strip_prefix('"')?;
            Some(rest[..rest.find('"')?].to_owned())
        })
        .collect()
}

/// Appends a checked-in declaration file to a preprocessed base unit, with
/// its `/* ... */` comments removed (the file is not preprocessed).
fn append_declarations(text: &mut String, file: &str, what: &str) -> Result<()> {
    text.push('\n');
    let mut rest = file;
    while let Some(open) = rest.find("/*") {
        text.push_str(&rest[..open]);
        let close = rest[open..]
            .find("*/")
            .ok_or_else(|| anyhow!("unterminated comment in {what}"))?;
        rest = &rest[open + close + 2..];
    }
    text.push_str(rest);
    text.push('\n');
    Ok(())
}

/// The `posix` table from permissively licensed inputs: the facts unit
/// (`posix-facts.h`), musl's headers, FreeBSD declarations (`posix-bsd.h`),
/// with names selected by the export lists of the generation machine's
/// glibc, and the glibc ABI aliases of [`POSIX_ABI_ALIASES`].
fn build_posix(
    options: &Options,
    report: &mut String,
    sources: &mut Vec<(String, String)>,
) -> Result<Built> {
    let inputs = options
        .posix_inputs
        .as_ref()
        .ok_or_else(|| anyhow!("regen needs --posix-inputs unless --keep-posix is given"))?;
    let distro = options.distro.as_deref();
    let recorded = std::fs::read_to_string(inputs.join("inputs.txt"))
        .with_context(|| format!("reading {}/inputs.txt", inputs.display()))?;
    let musl = recorded
        .lines()
        .next()
        .and_then(|line| {
            let mut words = line.split_whitespace();
            let name = words.next()?;
            let version = words.next()?;
            let digest = words.find(|word| word.starts_with("sha256:"))?;
            Some(format!("{name} {version} ({digest})"))
        })
        .ok_or_else(|| anyhow!("inputs.txt does not name the musl release"))?;
    if !musl.contains(POSIX_MUSL_SHA256) {
        bail!("the prepared inputs are not musl {POSIX_MUSL_SHA256}");
    }
    let packages = cached(options, "posix-packages.txt", || {
        let mut command = wsl(distro);
        command.args(["dpkg-query", "-W"]).args(POSIX_PACKAGES);
        run_capture(&mut command, None, "dpkg-query")
    })?;
    let mut recorded_sources = vec![musl, POSIX_BSD_SOURCE.to_owned()];
    recorded_sources.extend(
        String::from_utf8_lossy(&packages)
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|line| !line.is_empty()),
    );
    sources.push(("posix".to_owned(), recorded_sources.join(", ")));

    let root = windows_to_mnt(inputs)?;
    let include_args: Vec<String> = [
        "musl/arch/x86_64",
        "musl/arch/generic",
        "musl-gen",
        "musl/include",
        "extra",
    ]
    .iter()
    .map(|dir| format!("-I{root}/{dir}"))
    .collect();
    let mut source = String::from(POSIX_ABI);
    source.push_str(POSIX_HEADERS);
    let base = cached(options, "posix-musl.i", || {
        let mut command = wsl(distro);
        command
            .args(["gcc", "-E", "-std=gnu17", "-nostdinc", "-x", "c"])
            .args(POSIX_ARGS)
            .args(&include_args)
            .arg("-");
        run_capture(&mut command, Some(source.as_bytes()), "posix-musl")
    })?;
    let mut text = String::from_utf8_lossy(&base).into_owned();

    // Every file the unit read must lie in the prepared inputs (musl, its two
    // generated headers, the copied zlib/Expat/libselinux headers), and none
    // may carry an LGPL notice: no glibc header reaches the table.
    let mut read = 0usize;
    for file in line_marker_files(&text) {
        if file.starts_with('<') {
            continue;
        }
        if !file.starts_with(&format!("{root}/")) {
            bail!("the posix unit read {file}, outside the prepared inputs {root}");
        }
        let path = mnt_to_windows(&file).ok_or_else(|| anyhow!("unexpected path {file}"))?;
        let header = std::fs::read_to_string(&path)
            .with_context(|| format!("reading {}", path.display()))?;
        if lgpl_text(&header) {
            bail!("the posix unit read {file}, which carries an LGPL notice");
        }
        read += 1;
    }
    writeln!(
        report,
        "  posix: {read} header files read, none with an LGPL notice"
    )?;

    // FreeBSD text first so that the facts can use its types (FTS, FTSENT);
    // which declaration wins is decided by the partition below, not by order.
    for (file, what) in [(POSIX_BSD, "posix-bsd.h"), (POSIX_FACTS, "posix-facts.h")] {
        if lgpl_text(file) {
            bail!("{what} carries an LGPL notice");
        }
        append_declarations(&mut text, file, what)?;
    }
    let mut arena = Arena::default();
    let parsed = parse_unit(&mut arena, Family::Posix, DataModel::Lp64, 0, &text);
    report_unit(report, "posix-musl", &parsed)?;
    let own_errors: Vec<&String> = parsed
        .errors
        .iter()
        .filter(|error| error.contains(FACTS_PREFIX) || error.contains(BSD_PREFIX))
        .collect();
    if !own_errors.is_empty() {
        bail!(
            "parse errors in posix-facts.h or posix-bsd.h:\n{}",
            own_errors
                .iter()
                .map(|error| error.as_str())
                .collect::<Vec<_>>()
                .join("\n")
        );
    }

    // Parameter names from musl's own definitions, for the parameters its
    // headers leave unnamed.
    let names_text = std::fs::read_to_string(inputs.join("param-names.tsv"))?;
    let mut param_names: HashMap<&str, Vec<String>> = HashMap::new();
    for line in names_text.lines().filter(|line| !line.starts_with('#')) {
        let mut fields = line.split('\t');
        let (Some(symbol), Some(names)) = (fields.next(), fields.next()) else {
            continue;
        };
        let names = if names.is_empty() {
            Vec::new()
        } else {
            names
                .split(',')
                .map(|name| name.trim_start_matches('_').to_owned())
                .collect()
        };
        param_names.insert(symbol, names);
    }

    let mut facts = Vec::new();
    let mut musl_decls = Vec::new();
    let mut bsd = Vec::new();
    let mut named = 0usize;
    for mut decl in parsed.decls {
        if let Some(header) = decl.header.strip_prefix(FACTS_PREFIX) {
            decl.header = header.to_owned();
            decl.manual = true;
            facts.push(decl);
        } else if let Some(header) = decl.header.strip_prefix(BSD_PREFIX) {
            decl.header = header.to_owned();
            bsd.push(decl);
        } else {
            // The copied zlib, Expat and libselinux headers keep their
            // include-relative names.
            if let Some(rest) = decl.header.strip_prefix(&format!("{root}/extra/")) {
                decl.header = rest.to_owned();
            }
            let sig = &arena.sigs[decl.sig as usize];
            if let Some(names) = param_names.get(decl.name.as_str())
                && names.len() == sig.params.len()
                && sig.params.iter().any(|(name, _)| name.is_empty())
            {
                let mut sig = sig.clone();
                for ((name, _), from) in sig.params.iter_mut().zip(names) {
                    if name.is_empty() {
                        name.clone_from(from);
                    }
                }
                decl.sig = arena.sig(sig);
                named += 1;
            }
            musl_decls.push(decl);
        }
    }
    writeln!(
        report,
        "  posix: {} facts, {} musl ({named} named from musl's sources), {} FreeBSD declarations",
        facts.len(),
        musl_decls.len(),
        bsd.len()
    )?;
    let unit = |decls: Vec<Decl>| ParsedUnit {
        decls,
        error_count: 0,
        errors: Vec::new(),
        typedefs: 0,
        typedef_names: Vec::new(),
        token_headers: BTreeSet::new(),
    };
    // First declaration wins: facts, then musl, then FreeBSD.
    let posix_units = vec![unit(facts), unit(musl_decls), unit(bsd)];

    let mut posix_exports: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for library in POSIX_LIBRARIES {
        let bytes = cached(options, library, || {
            let mut command = wsl(distro);
            command
                .arg("cat")
                .arg(format!("{POSIX_LIBRARY_DIR}/{library}"));
            run_capture(&mut command, None, library)
        })?;
        let symbols = elf_exports(&bytes).with_context(|| format!("parsing {library}"))?;
        posix_exports
            .entry(db::library_key(library))
            .or_default()
            .extend(symbols);
    }
    build_table(
        Family::Posix,
        &arena,
        posix_units,
        &posix_exports,
        &[],
        report,
    )
}

/// Writes the regenerated tables and `digest.rs`. A family that was not
/// regenerated (`--keep-windows`, `--keep-posix`) keeps its compiled-in
/// table, digest and recorded source versions.
fn write_tables(
    options: &Options,
    windows: Option<&Built>,
    posix: Option<&Built>,
    mut sources: Vec<(String, String)>,
    report: &str,
) -> Result<()> {
    let mut ids: HashMap<u32, (Family, String)> = HashMap::new();
    let mut digests = Vec::new();
    let mut total = 0usize;
    for (family, built) in [(Family::Windows, windows), (Family::Posix, posix)] {
        let names: Vec<(u32, String)> = match built {
            Some(built) => {
                digests.push(built.digest.clone());
                total += built.rows.len();
                built
                    .rows
                    .iter()
                    .zip(&built.row_names)
                    .map(|(raw, name)| (raw.id, name.clone()))
                    .collect()
            }
            None => {
                let table = family.table();
                if table.canonical_digest() != table.digest {
                    bail!(
                        "the compiled-in {} table does not match its stored digest",
                        family.name()
                    );
                }
                digests.push(table.digest.to_owned());
                total += table.len();
                let source = db::PROTO_DB_SOURCES
                    .iter()
                    .find(|(name, _)| *name == family.name())
                    .map(|(_, source)| (*source).to_owned())
                    .ok_or_else(|| anyhow!("no recorded {} source", family.name()))?;
                sources.push((family.name().to_owned(), source));
                table
                    .prototypes()
                    .map(|prototype| (prototype.row_id().0, prototype.symbol().to_owned()))
                    .collect()
            }
        };
        // Row IDs are unique across the whole database.
        for (id, name) in names {
            if let Some((other_family, other)) = ids.insert(id, (family, name.clone()))
                && other_family != family
            {
                bail!("row ID collision across families: `{other}` and `{name}`");
            }
        }
    }
    sources.sort_by_key(|(family, _)| family != "windows");
    let digest_refs: Vec<&str> = digests.iter().map(String::as_str).collect();
    let combined = db::combined_digest(&digest_refs);
    let mut digest = String::new();
    digest
        .push_str("// @generated by zword-protogen. Do not edit; see docs/prototype-sources.md.\n");
    let _ = writeln!(digest, "pub const PROTO_DB_DIGEST: &str = \"{combined}\";");
    let _ = writeln!(digest, "pub const PROTO_DB_ROWS: usize = {total};");
    digest.push_str("/// Header packages the tables were generated from, per family.\n");
    digest.push_str("pub const PROTO_DB_SOURCES: &[(&str, &str)] = &[\n");
    for (family, source) in &sources {
        let _ = writeln!(digest, "    ({family:?}, {source:?}),");
    }
    digest.push_str("];\n");
    std::fs::create_dir_all(&options.out)?;
    if let Some(windows) = windows {
        std::fs::write(options.out.join("win32.rs"), emit_table(windows))?;
    }
    if let Some(posix) = posix {
        std::fs::write(options.out.join("libc.rs"), emit_table(posix))?;
    }
    std::fs::write(options.out.join("digest.rs"), digest)?;
    for (family, kept) in [("windows", windows.is_none()), ("posix", posix.is_none())] {
        if kept {
            println!("  {family}: kept the compiled-in table");
        }
    }
    println!("{report}  database: {total} rows, {combined}");
    Ok(())
}

// ---------------------------------------------------------------------------
// Inspection subcommands
// ---------------------------------------------------------------------------

/// Preprocessed [`WINDOWS_DOCS_BASE`].
fn preprocess_docs_base(mingw: &Path) -> Result<Vec<u8>> {
    let mut command = Command::new(mingw.join("bin").join("gcc.exe"));
    let path = std::env::var_os("PATH").unwrap_or_default();
    let mut paths = vec![mingw.join("bin")];
    paths.extend(std::env::split_paths(&path));
    command
        .env("PATH", std::env::join_paths(paths)?)
        .args(["-E", "-std=gnu17", "-x", "c", "-"]);
    run_capture(
        &mut command,
        Some(WINDOWS_DOCS_BASE.as_bytes()),
        "msdocs base",
    )
}

/// Type names the `msdocs` unit's base defines, one per line, for
/// `scripts/prototypes/msdocs_windows.py build --known`.
fn docs_known(mingw: &Path) -> Result<()> {
    let text = preprocess_docs_base(mingw)?;
    let mut arena = Arena::default();
    let parsed = parse_unit(
        &mut arena,
        Family::Windows,
        DataModel::Llp64,
        WINDOWS_UNITS.len(),
        &String::from_utf8_lossy(&text),
    );
    let mut stdout = std::io::stdout().lock();
    for name in &parsed.typedef_names {
        writeln!(stdout, "{name}")?;
    }
    Ok(())
}

/// Spell a type with every typedef expanded: `LPCWSTR=>const WCHAR=>...`.
fn resolved_spelling(ty: db::TypeRef, depth: usize) -> String {
    if depth > 32 {
        return "...".to_owned();
    }
    match ty.kind() {
        db::TypeKind::Typedef { name, target } => {
            format!("{name}=>{}", resolved_spelling(target, depth + 1))
        }
        db::TypeKind::Pointer {
            pointee,
            const_pointee,
        } => format!(
            "*{}({})",
            if const_pointee { "const " } else { "" },
            resolved_spelling(pointee, depth + 1)
        ),
        db::TypeKind::Array { element, len } => format!(
            "[{}]({})",
            len.map_or(String::new(), |len| len.to_string()),
            resolved_spelling(element, depth + 1)
        ),
        db::TypeKind::Function(signature) => {
            let params: Vec<String> = signature
                .params()
                .map(|param| resolved_spelling(param.ty, depth + 1))
                .collect();
            format!(
                "fn {:?}({}{}) -> {}",
                signature.convention(),
                params.join(", "),
                if signature.is_variadic() { ", ..." } else { "" },
                resolved_spelling(signature.return_type(), depth + 1)
            )
        }
        db::TypeKind::Struct(tag) => format!("struct {tag}"),
        db::TypeKind::Union(tag) => format!("union {tag}"),
        db::TypeKind::Enum(tag) => format!("enum {tag}"),
        db::TypeKind::Int(kind) => kind.c_name().to_owned(),
        db::TypeKind::Float(kind) => kind.c_name().to_owned(),
        db::TypeKind::Void => "void".to_owned(),
        db::TypeKind::Bool => "_Bool".to_owned(),
        db::TypeKind::Handle => "HANDLE".to_owned(),
        db::TypeKind::VaList => "va_list".to_owned(),
        db::TypeKind::Unsupported(what) => format!("unsupported {what}"),
    }
}

/// One line per row: symbol, header, source, convention, flags, return type
/// and parameters with every typedef expanded. Used to compare two tables.
fn dump_resolved(family: Option<&str>) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    for candidate in Family::ALL {
        if family.is_some_and(|name| name != candidate.name()) {
            continue;
        }
        for prototype in candidate.table().prototypes() {
            let params: Vec<String> = prototype
                .params()
                .map(|param| {
                    format!(
                        "{} {}",
                        param.name.unwrap_or("-"),
                        resolved_spelling(param.ty, 0)
                    )
                })
                .collect();
            writeln!(
                stdout,
                "{}\t{}\t{:?}\t{:?}\tvariadic={} unprototyped={} noreturn={:?}\t{}\t{}",
                prototype.symbol(),
                prototype.header(),
                prototype.source(),
                prototype.convention(),
                prototype.is_variadic(),
                prototype.is_unprototyped(),
                prototype.noreturn(),
                resolved_spelling(prototype.return_type(), 0),
                params.join("; ")
            )?;
        }
    }
    Ok(())
}

/// Name to "is code" for the named, non-forwarded exports of a PE image: an
/// export whose address lies in an executable section is a function.
fn pe_export_kinds(bytes: &[u8]) -> Result<BTreeMap<String, bool>> {
    use object::ObjectSection;
    let file = object::File::parse(bytes)?;
    let code: Vec<(u64, u64)> = file
        .sections()
        .filter(|section| section.kind() == object::SectionKind::Text)
        .map(|section| (section.address(), section.address() + section.size()))
        .collect();
    let mut kinds = BTreeMap::new();
    for export in file.exports()? {
        let export = export?;
        let object::NameOrOrdinal::Name(name) = export.name() else {
            continue;
        };
        let is_code = match export.target() {
            object::ExportTarget::Address { address } => code
                .iter()
                .any(|(start, end)| (*start..*end).contains(&address)),
            // A forwarder's kind is its target's; assume a function.
            _ => true,
        };
        kinds.insert(String::from_utf8_lossy(name).into_owned(), is_code);
    }
    Ok(kinds)
}

/// Print `kind<TAB>library<TAB>symbol` for every named import (or export) of
/// a PE or ELF image; `kind` is `func` or `data`. Ordinal-only imports have
/// no name and are not listed.
///
/// A PE import carries no type. With `resolve`, an import whose library is a
/// file in that directory is `data` when the library exports the name from a
/// non-executable section; everything else is listed as `func`. ELF imports
/// use the symbol type.
fn list_names(path: &Path, exports: bool, resolve: Option<&Path>) -> Result<()> {
    let bytes = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let file = object::File::parse(bytes.as_slice())?;
    let mut lines = BTreeSet::new();
    let kind_name = |code: bool| if code { "func" } else { "data" };
    if exports {
        for (name, code) in pe_export_kinds(&bytes)? {
            lines.insert(format!("{}\t\t{name}", kind_name(code)));
        }
    } else {
        let mut elf_kinds: HashMap<String, bool> = HashMap::new();
        if file.format() == object::BinaryFormat::Elf {
            for symbol in file.dynamic_symbols() {
                if let Ok(name) = symbol.name() {
                    let data = matches!(
                        symbol.kind(),
                        object::SymbolKind::Data | object::SymbolKind::Tls
                    );
                    elf_kinds.insert(name.to_owned(), !data);
                }
            }
        }
        let mut resolved: HashMap<String, Option<BTreeMap<String, bool>>> = HashMap::new();
        for import in file.imports()? {
            let import = import?;
            let object::NameOrOrdinal::Name(name) = import.name() else {
                continue;
            };
            let name = String::from_utf8_lossy(name).into_owned();
            let library = String::from_utf8_lossy(import.library()).to_ascii_lowercase();
            let mut code = elf_kinds.get(&name).copied().unwrap_or(true);
            if let Some(directory) = resolve
                && !library.is_empty()
            {
                let kinds = resolved.entry(library.clone()).or_insert_with(|| {
                    std::fs::read(directory.join(&library))
                        .ok()
                        .and_then(|bytes| pe_export_kinds(&bytes).ok())
                });
                if let Some(kinds) = kinds
                    && let Some(known) = kinds.get(&name)
                {
                    code = *known;
                }
            }
            lines.insert(format!("{}\t{library}\t{name}", kind_name(code)));
        }
    }
    let mut stdout = std::io::stdout().lock();
    for line in lines {
        writeln!(stdout, "{line}")?;
    }
    Ok(())
}

fn family_named(name: &str) -> Result<Family> {
    Family::ALL
        .into_iter()
        .find(|family| family.name() == name)
        .ok_or_else(|| anyhow!("unknown family `{name}`"))
}

/// Score a name list (`binary<TAB>family<TAB>kind<TAB>library<TAB>symbol`
/// per line) against the compiled-in database. Only `func` lines count;
/// `data` lines are imports of objects, which have no prototype.
fn coverage(path: &Path, list_uncovered: bool) -> Result<()> {
    let text = std::fs::read_to_string(path)?;
    let mut per_binary: BTreeMap<String, (usize, usize, usize, Vec<String>)> = BTreeMap::new();
    // Per binary: covered imports whose every argument and result location
    // is determined under the platform's 64-bit C convention, and names
    // matched only through an inferred alias.
    let mut assignable: BTreeMap<String, (usize, usize)> = BTreeMap::new();
    for line in text.lines() {
        if line.starts_with('#') || line.trim().is_empty() {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [binary, family, kind, library, symbol] = fields.as_slice() else {
            bail!("malformed line: {line}");
        };
        let entry = per_binary.entry((*binary).to_owned()).or_default();
        if *kind != "func" {
            entry.2 += 1;
            continue;
        }
        let family = family_named(family)?;
        let library = (!library.is_empty()).then_some(*library);
        entry.1 += 1;
        if let Some(found) = db::lookup(family, library, symbol) {
            entry.0 += 1;
            let abi = match family {
                Family::Windows => AbiId::MicrosoftX64,
                Family::Posix => AbiId::SysvAmd64,
            };
            let model = abi.model();
            let kinds = found.prototype.param_kinds(model.data_model);
            let results = found.prototype.result_kinds(model.data_model);
            let shape = CallShape {
                params: &kinds,
                results: &results,
                variadic_from: found.prototype.is_variadic().then_some(kinds.len()),
            };
            let stats = assignable.entry((*binary).to_owned()).or_default();
            if assign(model, &shape).status == AssignStatus::Complete
                && !found.prototype.is_unprototyped()
            {
                stats.0 += 1;
            }
            if found.name.ucrt_private || found.name.nt_zw_twin {
                stats.1 += 1;
            }
        } else {
            entry.3.push(format!("{}!{symbol}", library.unwrap_or("")));
        }
    }
    let (mut covered, mut total) = (0, 0);
    for (binary, (hit, all, data, missing)) in &per_binary {
        covered += hit;
        total += all;
        let (complete, inferred) = assignable.get(binary).copied().unwrap_or_default();
        println!(
            "{binary}: {hit} / {all} ({:.1}%), {data} data imports not counted; of the covered, {complete} have every argument and result location determined, {inferred} matched through an inferred alias",
            100.0 * *hit as f64 / (*all).max(1) as f64
        );
        if list_uncovered {
            for name in missing {
                println!("    {name}");
            }
        }
    }
    println!(
        "total: {covered} / {total} ({:.1}%)",
        100.0 * covered as f64 / total.max(1) as f64
    );
    Ok(())
}

fn dump(family: Option<&str>) -> Result<()> {
    let mut stdout = std::io::stdout().lock();
    for candidate in Family::ALL {
        if family.is_some_and(|name| name != candidate.name()) {
            continue;
        }
        for prototype in candidate.table().prototypes() {
            writeln!(
                stdout,
                "{:08x}\t{}\t{}\t{};",
                prototype.row_id().0,
                candidate.name(),
                prototype.header(),
                prototype.render()
            )?;
        }
    }
    Ok(())
}

/// Time lookups over every symbol in the database plus as many misses.
fn bench() -> Result<()> {
    for family in Family::ALL {
        let table = family.table();
        let symbols: Vec<&str> = table
            .prototypes()
            .map(|prototype| prototype.symbol())
            .collect();
        if symbols.is_empty() {
            continue;
        }
        let misses: Vec<String> = symbols.iter().map(|symbol| format!("{symbol}~")).collect();
        let decorated: Vec<String> = symbols
            .iter()
            .map(|symbol| format!("_{symbol}@8"))
            .collect();
        let rounds = 20;
        let mut found = 0usize;
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            for symbol in &symbols {
                found += usize::from(db::lookup(family, None, symbol).is_some());
            }
        }
        let hit = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            for symbol in &misses {
                found += usize::from(db::lookup(family, None, symbol).is_some());
            }
        }
        let miss = start.elapsed();
        let start = std::time::Instant::now();
        for _ in 0..rounds {
            for symbol in &decorated {
                found += usize::from(db::lookup(family, Some("KERNEL32.dll"), symbol).is_some());
            }
        }
        let undecorate = start.elapsed();
        let per = |elapsed: std::time::Duration| {
            elapsed.as_nanos() as f64 / (rounds * symbols.len()) as f64
        };
        println!(
            "{}: {} rows; exact hit {:.0} ns, miss {:.0} ns, decorated with library {:.0} ns per lookup ({} lookups each, {found} found)",
            family.name(),
            symbols.len(),
            per(hit),
            per(miss),
            per(undecorate),
            rounds * symbols.len(),
        );
    }
    Ok(())
}

fn usage() -> ! {
    eprintln!(
        "usage:\n  zword-protogen regen --out <dir> [--mingw <dir>] [--posix-inputs <dir>] [--wsl-distro <name>] [--forwarders <pe>]... [--work <dir> [--reuse]] [--keep-posix | --keep-windows]\n  zword-protogen msdocs-known --mingw <dir>\n  zword-protogen dump-resolved [windows|posix]\n  zword-protogen imports <binary> [--resolve <dir>]\n  zword-protogen exports <binary>\n  zword-protogen coverage <list.tsv> [--uncovered]\n  zword-protogen dump [windows|posix]\n  zword-protogen bench\n  zword-protogen digest"
    );
    std::process::exit(2);
}

#[path = "zword_mcp/panic_hook.rs"]
mod panic_hook;

fn main() -> Result<()> {
    panic_hook::install();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let flag = |name: &str| -> Option<String> {
        args.iter()
            .position(|arg| arg == name)
            .and_then(|position| args.get(position + 1).cloned())
    };
    match args.first().map(String::as_str) {
        Some("regen") => {
            let options = Options {
                forwarders: args
                    .iter()
                    .enumerate()
                    .filter(|(_, arg)| *arg == "--forwarders")
                    .filter_map(|(position, _)| args.get(position + 1).map(PathBuf::from))
                    .collect(),
                mingw: flag("--mingw").map(PathBuf::from),
                posix_inputs: flag("--posix-inputs").map(PathBuf::from),
                distro: flag("--wsl-distro"),
                out: flag("--out").map(PathBuf::from).unwrap_or_else(|| usage()),
                work: flag("--work").map(PathBuf::from),
                reuse: args.iter().any(|arg| arg == "--reuse"),
                keep_posix: args.iter().any(|arg| arg == "--keep-posix"),
                keep_windows: args.iter().any(|arg| arg == "--keep-windows"),
            };
            regen(&options)
        }
        Some("msdocs-known") => docs_known(
            &flag("--mingw")
                .map(PathBuf::from)
                .unwrap_or_else(|| usage()),
        ),
        Some("dump-resolved") => dump_resolved(args.get(1).map(String::as_str)),
        Some("imports") => list_names(
            Path::new(args.get(1).unwrap_or_else(|| usage())),
            false,
            flag("--resolve").as_deref().map(Path::new),
        ),
        Some("exports") => list_names(
            Path::new(args.get(1).unwrap_or_else(|| usage())),
            true,
            None,
        ),
        Some("coverage") => coverage(
            Path::new(args.get(1).unwrap_or_else(|| usage())),
            args.iter().any(|arg| arg == "--uncovered"),
        ),
        Some("dump") => dump(args.get(1).map(String::as_str)),
        Some("bench") => bench(),
        Some("digest") => {
            for family in Family::ALL {
                let table = family.table();
                let bytes = std::mem::size_of_val(table.pool)
                    + std::mem::size_of_val(table.rows)
                    + std::mem::size_of_val(table.params)
                    + std::mem::size_of_val(table.types)
                    + std::mem::size_of_val(table.sigs)
                    + std::mem::size_of_val(table.names)
                    + std::mem::size_of_val(table.headers)
                    + std::mem::size_of_val(table.libs)
                    + std::mem::size_of_val(table.lib_ranges)
                    + std::mem::size_of_val(table.lib_rows)
                    + std::mem::size_of_val(table.by_id);
                println!(
                    "{}: {} rows, {} bytes of table data, stored {}, recomputed {}",
                    family.name(),
                    table.len(),
                    bytes,
                    table.digest,
                    table.canonical_digest()
                );
            }
            println!(
                "database: {} rows, {}",
                db::PROTO_DB_ROWS,
                db::PROTO_DB_DIGEST
            );
            Ok(())
        }
        _ => usage(),
    }
}
