//! The built-in type library: Windows SDK basics for PE images, C and POSIX
//! basics for ELF and Mach-O. The definitions are C text parsed with
//! [`crate::types::c`] at first use and cached per platform and ABI.
//!
//! `<stdint.h>` names (`int8_t`..`uint64_t`, `intptr_t`, `uintptr_t`,
//! `size_t`, `ssize_t`, `ptrdiff_t`) are not listed here: the parser knows
//! them as base types on every platform.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, OnceLock};

use crate::types::c::{NoTypes, ParseOptions, Resolver, parse};
use crate::types::model::{Abi, DefKind, TypeDef};

/// Which library applies: Windows for PE, Posix for ELF, Apple for Mach-O.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Platform {
    Windows,
    Posix,
    Apple,
}

const WINDOWS_COMMON: &str = r#"
typedef unsigned char BYTE;
typedef unsigned short WORD;
typedef unsigned long DWORD;
typedef unsigned __int64 QWORD;
typedef int BOOL;
typedef BYTE BOOLEAN;
typedef char CHAR;
typedef unsigned char UCHAR;
typedef short SHORT;
typedef unsigned short USHORT;
typedef int INT;
typedef unsigned int UINT;
typedef long LONG;
typedef unsigned long ULONG;
typedef __int64 LONGLONG;
typedef unsigned __int64 ULONGLONG;
typedef ULONG_PTR DWORD_PTR;
typedef ULONG_PTR SIZE_T;
typedef LONG_PTR SSIZE_T;
typedef void *PVOID;
typedef void *LPVOID;
typedef const void *LPCVOID;
typedef void *HANDLE;
typedef HANDLE *PHANDLE;
struct HINSTANCE__ { int unused; };
typedef struct HINSTANCE__ *HINSTANCE;
typedef HINSTANCE HMODULE;
struct HWND__ { int unused; };
typedef struct HWND__ *HWND;
struct HKEY__ { int unused; };
typedef struct HKEY__ *HKEY;
typedef CHAR *PCHAR;
typedef CHAR *LPSTR;
typedef const CHAR *LPCSTR;
typedef wchar_t WCHAR;
typedef WCHAR *PWSTR;
typedef WCHAR *LPWSTR;
typedef const WCHAR *LPCWSTR;
typedef const WCHAR *PCWSTR;
typedef LONG NTSTATUS;
typedef long HRESULT;

typedef struct _GUID {
    unsigned long Data1;
    unsigned short Data2;
    unsigned short Data3;
    unsigned char Data4[8];
} GUID;

typedef struct _UNICODE_STRING {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR Buffer;
} UNICODE_STRING, *PUNICODE_STRING;
typedef const UNICODE_STRING *PCUNICODE_STRING;

typedef struct _STRING {
    USHORT Length;
    USHORT MaximumLength;
    PCHAR Buffer;
} STRING, *PSTRING;
typedef STRING ANSI_STRING;
typedef PSTRING PANSI_STRING;

typedef struct _LIST_ENTRY {
    struct _LIST_ENTRY *Flink;
    struct _LIST_ENTRY *Blink;
} LIST_ENTRY, *PLIST_ENTRY;

typedef struct _SINGLE_LIST_ENTRY {
    struct _SINGLE_LIST_ENTRY *Next;
} SINGLE_LIST_ENTRY, *PSINGLE_LIST_ENTRY;

typedef union _LARGE_INTEGER {
    struct {
        DWORD LowPart;
        LONG HighPart;
    };
    struct {
        DWORD LowPart;
        LONG HighPart;
    } u;
    LONGLONG QuadPart;
} LARGE_INTEGER, *PLARGE_INTEGER;

typedef union _ULARGE_INTEGER {
    struct {
        DWORD LowPart;
        DWORD HighPart;
    };
    struct {
        DWORD LowPart;
        DWORD HighPart;
    } u;
    ULONGLONG QuadPart;
} ULARGE_INTEGER, *PULARGE_INTEGER;

typedef struct _OBJECT_ATTRIBUTES {
    ULONG Length;
    HANDLE RootDirectory;
    PUNICODE_STRING ObjectName;
    ULONG Attributes;
    PVOID SecurityDescriptor;
    PVOID SecurityQualityOfService;
} OBJECT_ATTRIBUTES, *POBJECT_ATTRIBUTES;

typedef struct _IO_STATUS_BLOCK {
    union {
        NTSTATUS Status;
        PVOID Pointer;
    };
    ULONG_PTR Information;
} IO_STATUS_BLOCK, *PIO_STATUS_BLOCK;

typedef struct _CLIENT_ID {
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} CLIENT_ID, *PCLIENT_ID;

typedef struct _SECURITY_ATTRIBUTES {
    DWORD nLength;
    LPVOID lpSecurityDescriptor;
    BOOL bInheritHandle;
} SECURITY_ATTRIBUTES, *PSECURITY_ATTRIBUTES, *LPSECURITY_ATTRIBUTES;

typedef struct _OVERLAPPED {
    ULONG_PTR Internal;
    ULONG_PTR InternalHigh;
    union {
        struct {
            DWORD Offset;
            DWORD OffsetHigh;
        };
        PVOID Pointer;
    };
    HANDLE hEvent;
} OVERLAPPED, *LPOVERLAPPED;

typedef struct _RTL_CRITICAL_SECTION_DEBUG *PRTL_CRITICAL_SECTION_DEBUG;
typedef struct _RTL_CRITICAL_SECTION {
    PRTL_CRITICAL_SECTION_DEBUG DebugInfo;
    LONG LockCount;
    LONG RecursionCount;
    HANDLE OwningThread;
    HANDLE LockSemaphore;
    ULONG_PTR SpinCount;
} RTL_CRITICAL_SECTION, *PRTL_CRITICAL_SECTION;
typedef RTL_CRITICAL_SECTION CRITICAL_SECTION;
typedef PRTL_CRITICAL_SECTION PCRITICAL_SECTION;
typedef PRTL_CRITICAL_SECTION LPCRITICAL_SECTION;

typedef struct _FILETIME {
    DWORD dwLowDateTime;
    DWORD dwHighDateTime;
} FILETIME, *PFILETIME, *LPFILETIME;

typedef struct _SYSTEMTIME {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
} SYSTEMTIME, *PSYSTEMTIME, *LPSYSTEMTIME;

typedef struct tagPOINT {
    LONG x;
    LONG y;
} POINT, *PPOINT, *LPPOINT;

typedef struct tagRECT {
    LONG left;
    LONG top;
    LONG right;
    LONG bottom;
} RECT, *PRECT, *LPRECT;

#pragma pack(push, 2)
typedef struct _IMAGE_DOS_HEADER {
    WORD e_magic;
    WORD e_cblp;
    WORD e_cp;
    WORD e_crlc;
    WORD e_cparhdr;
    WORD e_minalloc;
    WORD e_maxalloc;
    WORD e_ss;
    WORD e_sp;
    WORD e_csum;
    WORD e_ip;
    WORD e_cs;
    WORD e_lfarlc;
    WORD e_ovno;
    WORD e_res[4];
    WORD e_oemid;
    WORD e_oeminfo;
    WORD e_res2[10];
    LONG e_lfanew;
} IMAGE_DOS_HEADER, *PIMAGE_DOS_HEADER;
#pragma pack(pop)

typedef struct _IMAGE_FILE_HEADER {
    WORD Machine;
    WORD NumberOfSections;
    DWORD TimeDateStamp;
    DWORD PointerToSymbolTable;
    DWORD NumberOfSymbols;
    WORD SizeOfOptionalHeader;
    WORD Characteristics;
} IMAGE_FILE_HEADER, *PIMAGE_FILE_HEADER;

typedef struct _IMAGE_DATA_DIRECTORY {
    DWORD VirtualAddress;
    DWORD Size;
} IMAGE_DATA_DIRECTORY, *PIMAGE_DATA_DIRECTORY;
"#;

const POSIX_COMMON: &str = r#"
typedef long off_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned int mode_t;
typedef long time_t;
typedef long suseconds_t;
typedef unsigned int socklen_t;
typedef unsigned short sa_family_t;
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
typedef unsigned long ino_t;
typedef long blkcnt_t;

struct _IO_FILE;
typedef struct _IO_FILE FILE;
struct __dirstream;
typedef struct __dirstream DIR;

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
struct timeval {
    time_t tv_sec;
    suseconds_t tv_usec;
};
struct iovec {
    void *iov_base;
    size_t iov_len;
};
struct sockaddr {
    sa_family_t sa_family;
    char sa_data[14];
};
struct in_addr {
    in_addr_t s_addr;
};
struct sockaddr_in {
    sa_family_t sin_family;
    in_port_t sin_port;
    struct in_addr sin_addr;
    unsigned char sin_zero[8];
};
struct dirent {
    ino_t d_ino;
    off_t d_off;
    unsigned short d_reclen;
    unsigned char d_type;
    char d_name[256];
};
"#;

/// x86-64 `struct stat`: the kernel ABI layout (`arch/x86/include/uapi/asm/stat.h`;
/// glibc and musl use the same one), checked with gcc in WSL. Only the layout
/// (a fact) is recorded; the reserved tail's name is the one glibc gives it.
const POSIX_X86_64: &str = r#"
typedef unsigned long dev_t;
typedef unsigned long nlink_t;
typedef long blksize_t;
struct stat {
    dev_t st_dev;
    ino_t st_ino;
    nlink_t st_nlink;
    mode_t st_mode;
    uid_t st_uid;
    gid_t st_gid;
    int __pad0;
    dev_t st_rdev;
    off_t st_size;
    blksize_t st_blksize;
    blkcnt_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
    long __glibc_reserved[3];
};
"#;

/// The generic kernel layout (`asm-generic/stat.h`, used by AArch64 libcs):
/// no AArch64 sysroot was available, so this follows that header.
const POSIX_AARCH64: &str = r#"
typedef unsigned long dev_t;
typedef unsigned int nlink_t;
typedef int blksize_t;
struct stat {
    dev_t st_dev;
    ino_t st_ino;
    mode_t st_mode;
    nlink_t st_nlink;
    uid_t st_uid;
    gid_t st_gid;
    dev_t st_rdev;
    dev_t __pad1;
    off_t st_size;
    blksize_t st_blksize;
    int __pad2;
    blkcnt_t st_blocks;
    struct timespec st_atim;
    struct timespec st_mtim;
    struct timespec st_ctim;
    unsigned int __glibc_reserved[2];
};
"#;

/// 32-bit Linux: types only (struct stat differs by `_FILE_OFFSET_BITS` and
/// is left out).
const POSIX_ILP32: &str = r#"
typedef unsigned long long dev_t;
typedef unsigned int nlink_t;
typedef long blksize_t;
"#;

/// Darwin (64-bit inodes, `__DARWIN_STRUCT_STAT64`), from the SDK headers;
/// not compiler-checked (no Darwin SDK here).
const APPLE: &str = r#"
typedef long long off_t;
typedef int pid_t;
typedef unsigned int uid_t;
typedef unsigned int gid_t;
typedef unsigned short mode_t;
typedef long time_t;
typedef int suseconds_t;
typedef unsigned int socklen_t;
typedef unsigned char sa_family_t;
typedef uint16_t in_port_t;
typedef uint32_t in_addr_t;
typedef int dev_t;
typedef unsigned long long ino_t;
typedef unsigned short nlink_t;
typedef int blksize_t;
typedef long long blkcnt_t;

struct __sFILE;
typedef struct __sFILE FILE;

struct timespec {
    time_t tv_sec;
    long tv_nsec;
};
struct timeval {
    time_t tv_sec;
    suseconds_t tv_usec;
};
struct iovec {
    void *iov_base;
    size_t iov_len;
};
struct sockaddr {
    unsigned char sa_len;
    sa_family_t sa_family;
    char sa_data[14];
};
struct in_addr {
    in_addr_t s_addr;
};
struct sockaddr_in {
    unsigned char sin_len;
    sa_family_t sin_family;
    in_port_t sin_port;
    struct in_addr sin_addr;
    char sin_zero[8];
};
struct dirent {
    uint64_t d_ino;
    uint64_t d_seekoff;
    uint16_t d_reclen;
    uint16_t d_namlen;
    uint8_t d_type;
    char d_name[1024];
};
"#;

const APPLE_STAT64: &str = r#"
struct stat {
    dev_t st_dev;
    mode_t st_mode;
    nlink_t st_nlink;
    ino_t st_ino;
    uid_t st_uid;
    gid_t st_gid;
    dev_t st_rdev;
    struct timespec st_atimespec;
    struct timespec st_mtimespec;
    struct timespec st_ctimespec;
    struct timespec st_birthtimespec;
    off_t st_size;
    blkcnt_t st_blocks;
    blksize_t st_blksize;
    uint32_t st_flags;
    uint32_t st_gen;
    int32_t st_lspare;
    int64_t st_qspare[2];
};
"#;

/// The C text of the library for a platform and ABI.
pub fn builtin_text(platform: Platform, abi: &Abi) -> String {
    match platform {
        Platform::Windows => {
            let ptr = if abi.pointer_size == 8 {
                "typedef __int64 LONG_PTR;\ntypedef unsigned __int64 ULONG_PTR;\n"
            } else {
                "typedef long LONG_PTR;\ntypedef unsigned long ULONG_PTR;\n"
            };
            format!("{ptr}{WINDOWS_COMMON}")
        }
        Platform::Posix => {
            let extra = match (abi.pointer_size, abi.name) {
                (8, "aapcs64") => POSIX_AARCH64,
                (8, "sysv-x86_64") => POSIX_X86_64,
                (8, _) => {
                    "typedef unsigned long dev_t;\ntypedef unsigned long nlink_t;\ntypedef long blksize_t;\n"
                }
                _ => POSIX_ILP32,
            };
            format!("{POSIX_COMMON}{extra}")
        }
        Platform::Apple => {
            if abi.pointer_size == 8 {
                format!("{APPLE}{APPLE_STAT64}")
            } else {
                APPLE.to_string()
            }
        }
    }
}

struct Set {
    defs: Arc<Vec<TypeDef>>,
    index: HashMap<(DefKind, String), usize>,
}

type Key = (Platform, &'static str, u32, u32, (u32, u32), u32, u32, bool);

fn key(platform: Platform, abi: &Abi) -> Key {
    (
        platform,
        abi.name,
        abi.pointer_size,
        abi.long_size,
        abi.long_double,
        abi.align_8,
        abi.wchar_size,
        abi.big_endian,
    )
}

fn set(platform: Platform, abi: &Abi) -> Arc<Set> {
    static CACHE: OnceLock<Mutex<HashMap<Key, Arc<Set>>>> = OnceLock::new();
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = cache.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(s) = map.get(&key(platform, abi)) {
        return s.clone();
    }
    let text = builtin_text(platform, abi);
    // The texts are tested to parse under every ABI of their platform; a
    // failure leaves the library empty rather than failing the caller.
    let defs = parse(&text, abi, &NoTypes, ParseOptions::default())
        .map(|p| p.types)
        .unwrap_or_default();
    let index = defs
        .iter()
        .enumerate()
        .map(|(i, d)| ((d.kind, d.name.clone()), i))
        .collect();
    let s = Arc::new(Set {
        defs: Arc::new(defs),
        index,
    });
    map.insert(key(platform, abi), s.clone());
    s
}

/// The built-in definitions for a platform and ABI, laid out.
pub fn builtins(platform: Platform, abi: &Abi) -> Arc<Vec<TypeDef>> {
    set(platform, abi).defs.clone()
}

/// A resolver over the built-ins of one platform and ABI.
#[derive(Clone)]
pub struct BuiltinResolver {
    set: Arc<Set>,
}

impl BuiltinResolver {
    /// The definitions, in library order.
    pub fn defs(&self) -> Arc<Vec<TypeDef>> {
        self.set.defs.clone()
    }

    /// The definition, without cloning.
    pub fn get(&self, kind: DefKind, name: &str) -> Option<&TypeDef> {
        self.set
            .index
            .get(&(kind, name.to_string()))
            .and_then(|&i| self.set.defs.get(i))
    }
}

impl Resolver for BuiltinResolver {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        self.get(kind, name).cloned()
    }

    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        self.get(kind, name)
            .map(|d| (d.size, d.align, d.declaration_only))
    }
}

pub fn builtin_resolver(platform: Platform, abi: &Abi) -> BuiltinResolver {
    BuiltinResolver {
        set: set(platform, abi),
    }
}

/// Look in `first`, then in `then` (stored definitions before built-ins).
pub struct Chain<'a> {
    pub first: &'a dyn Resolver,
    pub then: &'a dyn Resolver,
}

impl Resolver for Chain<'_> {
    fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
        self.first
            .lookup(kind, name)
            .or_else(|| self.then.lookup(kind, name))
    }

    fn layout_of(&self, kind: DefKind, name: &str) -> Option<(Option<u64>, Option<u32>, bool)> {
        self.first
            .layout_of(kind, name)
            .or_else(|| self.then.layout_of(kind, name))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::c::{parse_prototype, parse_type, render};
    use crate::types::layout::{member_at, size_align};
    use crate::types::model::Ty;

    const ALL: [(Platform, &[Abi]); 3] = [
        (Platform::Windows, &[Abi::WIN64, Abi::WIN32_X86]),
        (
            Platform::Posix,
            &[Abi::SYSV_X86_64, Abi::AAPCS64, Abi::SYSV_I386, Abi::AAPCS32],
        ),
        (Platform::Apple, &[Abi::APPLE_ARM64, Abi::SYSV_X86_64]),
    ];

    #[test]
    fn every_library_parses_and_lays_out() {
        for (platform, abis) in ALL {
            for abi in abis {
                let text = builtin_text(platform, abi);
                let p = parse(&text, abi, &NoTypes, ParseOptions::default())
                    .unwrap_or_else(|e| panic!("{platform:?} {}: {e:?}", abi.name));
                assert!(
                    p.warnings.is_empty(),
                    "{platform:?} {}: {:?}",
                    abi.name,
                    p.warnings
                );
                let defs = builtins(platform, abi);
                assert_eq!(defs.len(), p.types.len());
                for d in defs.iter() {
                    if matches!(d.kind, DefKind::Struct | DefKind::Union | DefKind::Enum)
                        && !d.declaration_only
                    {
                        assert!(d.size.is_some(), "{platform:?} {}: {}", abi.name, d.name);
                    }
                    if d.kind == DefKind::Typedef {
                        // Every typedef resolves (opaque FILE/DIR stay
                        // pointers-only, handled below).
                        let r = builtin_resolver(platform, abi);
                        let t = Ty::Named {
                            kind: DefKind::Typedef,
                            name: d.name.clone(),
                        };
                        let opaque = matches!(d.name.as_str(), "FILE" | "DIR");
                        assert_eq!(size_align(&t, abi, &r).is_some(), !opaque, "{}", d.name);
                    }
                }
            }
        }
    }

    fn sa(platform: Platform, abi: &Abi, name: &str) -> (u64, u32) {
        let r = builtin_resolver(platform, abi);
        let t = parse_type(name, abi, &r).unwrap_or_else(|e| panic!("{name}: {e}"));
        size_align(&t, abi, &r).unwrap_or_else(|| panic!("{name} has no size"))
    }

    fn off(platform: Platform, abi: &Abi, kind: DefKind, name: &str, field: &str) -> u64 {
        let r = builtin_resolver(platform, abi);
        let d = r.get(kind, name).unwrap_or_else(|| panic!("{name}"));
        d.fields
            .iter()
            .find(|f| f.name == field)
            .unwrap_or_else(|| panic!("{name}.{field}"))
            .offset
    }

    #[test]
    fn windows_layouts_match_the_sdk() {
        // Checked with _Static_assert against the mingw-w64 SDK headers
        // (winlibs gcc 14 for x86_64; clang 18 --target=i686-w64-mingw32 for
        // x86): (type, win64 size, win64 align, win32 size, win32 align).
        let cases: &[(&str, u64, u32, u64, u32)] = &[
            ("UNICODE_STRING", 16, 8, 8, 4),
            ("ANSI_STRING", 16, 8, 8, 4),
            ("GUID", 16, 4, 16, 4),
            ("LIST_ENTRY", 16, 8, 8, 4),
            ("SINGLE_LIST_ENTRY", 8, 8, 4, 4),
            ("LARGE_INTEGER", 8, 8, 8, 8),
            ("ULARGE_INTEGER", 8, 8, 8, 8),
            ("OBJECT_ATTRIBUTES", 48, 8, 24, 4),
            ("IO_STATUS_BLOCK", 16, 8, 8, 4),
            ("CLIENT_ID", 16, 8, 8, 4),
            ("SECURITY_ATTRIBUTES", 24, 8, 12, 4),
            ("OVERLAPPED", 32, 8, 20, 4),
            ("RTL_CRITICAL_SECTION", 40, 8, 24, 4),
            ("CRITICAL_SECTION", 40, 8, 24, 4),
            ("FILETIME", 8, 4, 8, 4),
            ("SYSTEMTIME", 16, 2, 16, 2),
            ("POINT", 8, 4, 8, 4),
            ("RECT", 16, 4, 16, 4),
            ("IMAGE_DOS_HEADER", 64, 2, 64, 2),
            ("IMAGE_FILE_HEADER", 20, 4, 20, 4),
            ("IMAGE_DATA_DIRECTORY", 8, 4, 8, 4),
            ("ULONG_PTR", 8, 8, 4, 4),
            ("LONG_PTR", 8, 8, 4, 4),
            ("SIZE_T", 8, 8, 4, 4),
            ("SSIZE_T", 8, 8, 4, 4),
            ("DWORD_PTR", 8, 8, 4, 4),
            ("DWORD", 4, 4, 4, 4),
            ("QWORD", 8, 8, 8, 8),
            ("WCHAR", 2, 2, 2, 2),
            ("BOOLEAN", 1, 1, 1, 1),
            ("BOOL", 4, 4, 4, 4),
            ("NTSTATUS", 4, 4, 4, 4),
            ("HRESULT", 4, 4, 4, 4),
            ("HMODULE", 8, 8, 4, 4),
            ("HWND", 8, 8, 4, 4),
            ("HKEY", 8, 8, 4, 4),
            ("LPCWSTR", 8, 8, 4, 4),
            ("PUNICODE_STRING", 8, 8, 4, 4),
        ];
        for (name, s64, a64, s32, a32) in cases {
            assert_eq!(
                sa(Platform::Windows, &Abi::WIN64, name),
                (*s64, *a64),
                "win64 {name}"
            );
            assert_eq!(
                sa(Platform::Windows, &Abi::WIN32_X86, name),
                (*s32, *a32),
                "win32 {name}"
            );
        }
        let offs: &[(&str, &str, u64, u64)] = &[
            ("_UNICODE_STRING", "Buffer", 8, 4),
            ("_OBJECT_ATTRIBUTES", "ObjectName", 16, 8),
            ("_OBJECT_ATTRIBUTES", "Attributes", 24, 12),
            ("_OBJECT_ATTRIBUTES", "SecurityQualityOfService", 40, 20),
            ("_IO_STATUS_BLOCK", "Information", 8, 4),
            ("_SECURITY_ATTRIBUTES", "bInheritHandle", 16, 8),
            ("_OVERLAPPED", "hEvent", 24, 16),
            ("_RTL_CRITICAL_SECTION", "OwningThread", 16, 12),
            ("_RTL_CRITICAL_SECTION", "SpinCount", 32, 20),
            ("_IMAGE_DOS_HEADER", "e_lfanew", 60, 60),
            ("_LARGE_INTEGER", "QuadPart", 0, 0),
        ];
        for (s, f, o64, o32) in offs {
            let kind = if s.ends_with("_INTEGER") {
                DefKind::Union
            } else {
                DefKind::Struct
            };
            assert_eq!(
                off(Platform::Windows, &Abi::WIN64, kind, s, f),
                *o64,
                "win64 {s}.{f}"
            );
            assert_eq!(
                off(Platform::Windows, &Abi::WIN32_X86, kind, s, f),
                *o32,
                "win32 {s}.{f}"
            );
        }
        // Anonymous members are reached by name through member_at.
        let r = builtin_resolver(Platform::Windows, &Abi::WIN64);
        let li = r.get(DefKind::Union, "_LARGE_INTEGER").unwrap();
        let (path, _) = member_at(li, 4, 4, &Abi::WIN64, &r).unwrap();
        assert_eq!(
            path,
            vec![crate::types::layout::PathStep::Field("HighPart".into())]
        );
        let ov = r.get(DefKind::Struct, "_OVERLAPPED").unwrap();
        let (path, _) = member_at(ov, 20, 4, &Abi::WIN64, &r).unwrap();
        assert_eq!(
            path,
            vec![crate::types::layout::PathStep::Field("OffsetHigh".into())]
        );
        // SDK tag names with typedefs.
        let us = parse_type("PUNICODE_STRING", &Abi::WIN64, &r).unwrap();
        assert_eq!(render(&us, "p"), "PUNICODE_STRING p");
        assert!(r.get(DefKind::Struct, "_UNICODE_STRING").is_some());
        assert!(r.get(DefKind::Struct, "_LIST_ENTRY").is_some());
    }

    #[test]
    fn posix_layouts_match_glibc() {
        // x86-64: gcc 13 with glibc 2.39 headers (sizeof/_Alignof/offsetof).
        let x = &Abi::SYSV_X86_64;
        let p = Platform::Posix;
        for (name, s, a) in [
            ("struct stat", 144, 8),
            ("struct dirent", 280, 8),
            ("struct sockaddr", 16, 2),
            ("struct sockaddr_in", 16, 4),
            ("struct timespec", 16, 8),
            ("struct timeval", 16, 8),
            ("struct iovec", 16, 8),
            ("struct in_addr", 4, 4),
            ("off_t", 8, 8),
            ("pid_t", 4, 4),
            ("uid_t", 4, 4),
            ("gid_t", 4, 4),
            ("mode_t", 4, 4),
            ("time_t", 8, 8),
            ("suseconds_t", 8, 8),
            ("socklen_t", 4, 4),
            ("sa_family_t", 2, 2),
            ("in_port_t", 2, 2),
            ("in_addr_t", 4, 4),
            ("ino_t", 8, 8),
            ("blkcnt_t", 8, 8),
            ("dev_t", 8, 8),
            ("nlink_t", 8, 8),
            ("blksize_t", 8, 8),
            ("size_t", 8, 8),
            ("FILE *", 8, 8),
        ] {
            assert_eq!(sa(p, x, name), (s, a), "{name}");
        }
        let st = [
            ("st_dev", 0),
            ("st_ino", 8),
            ("st_nlink", 16),
            ("st_mode", 24),
            ("st_uid", 28),
            ("st_gid", 32),
            ("st_rdev", 40),
            ("st_size", 48),
            ("st_blksize", 56),
            ("st_blocks", 64),
            ("st_atim", 72),
            ("st_mtim", 88),
            ("st_ctim", 104),
        ];
        for (f, o) in st {
            assert_eq!(off(p, x, DefKind::Struct, "stat", f), o, "stat.{f}");
        }
        for (f, o) in [
            ("d_off", 8),
            ("d_reclen", 16),
            ("d_type", 18),
            ("d_name", 19),
        ] {
            assert_eq!(off(p, x, DefKind::Struct, "dirent", f), o, "dirent.{f}");
        }
        for (f, o) in [("sin_port", 2), ("sin_addr", 4), ("sin_zero", 8)] {
            assert_eq!(
                off(p, x, DefKind::Struct, "sockaddr_in", f),
                o,
                "sockaddr_in.{f}"
            );
        }
        // AArch64: the asm-generic/stat.h layout (no AArch64 sysroot was
        // available to compile against).
        let a = &Abi::AAPCS64;
        assert_eq!(sa(p, a, "struct stat"), (128, 8));
        for (f, o) in [
            ("st_mode", 16),
            ("st_nlink", 20),
            ("st_uid", 24),
            ("st_rdev", 32),
            ("st_size", 48),
            ("st_blksize", 56),
            ("st_blocks", 64),
            ("st_atim", 72),
            ("st_ctim", 104),
        ] {
            assert_eq!(off(p, a, DefKind::Struct, "stat", f), o, "aarch64 stat.{f}");
        }
        // 32-bit Linux has no struct stat in the library.
        assert!(
            builtin_resolver(p, &Abi::SYSV_I386)
                .get(DefKind::Struct, "stat")
                .is_none()
        );
        assert_eq!(sa(p, &Abi::SYSV_I386, "struct timespec"), (8, 4));
    }

    #[test]
    fn apple_layouts() {
        // From the Darwin SDK headers (not compiler-checked here).
        let p = Platform::Apple;
        let a = &Abi::APPLE_ARM64;
        assert_eq!(sa(p, a, "struct stat"), (144, 8));
        for (f, o) in [
            ("st_mode", 4),
            ("st_nlink", 6),
            ("st_ino", 8),
            ("st_uid", 16),
            ("st_rdev", 24),
            ("st_atimespec", 32),
            ("st_birthtimespec", 80),
            ("st_size", 96),
            ("st_blocks", 104),
            ("st_blksize", 112),
            ("st_flags", 116),
            ("st_qspare", 128),
        ] {
            assert_eq!(off(p, a, DefKind::Struct, "stat", f), o, "darwin stat.{f}");
        }
        assert_eq!(sa(p, a, "struct dirent"), (1048, 8));
        assert_eq!(sa(p, a, "struct sockaddr"), (16, 1));
        assert_eq!(sa(p, a, "struct sockaddr_in"), (16, 4));
        assert_eq!(sa(p, a, "struct timeval"), (16, 8));
        assert_eq!(sa(p, a, "off_t"), (8, 8));
        assert_eq!(sa(p, a, "mode_t"), (2, 2));
    }

    #[test]
    fn chain_prefers_the_first_resolver() {
        let win = builtin_resolver(Platform::Windows, &Abi::WIN64);
        let stored = parse(
            "typedef unsigned long long HANDLE;",
            &Abi::WIN64,
            &NoTypes,
            ParseOptions::default(),
        )
        .unwrap()
        .types;
        struct Stored(Vec<TypeDef>);
        impl Resolver for Stored {
            fn lookup(&self, kind: DefKind, name: &str) -> Option<TypeDef> {
                self.0
                    .iter()
                    .find(|d| d.kind == kind && d.name == name)
                    .cloned()
            }
        }
        let stored = Stored(stored);
        let chain = Chain {
            first: &stored,
            then: &win,
        };
        let h = chain.lookup(DefKind::Typedef, "HANDLE").unwrap();
        assert!(matches!(h.target, Some(Ty::Base { .. })));
        assert!(chain.lookup(DefKind::Typedef, "DWORD").is_some());
        let (_, sig) = parse_prototype("BOOL CloseHandle(HANDLE h)", &Abi::WIN64, &chain).unwrap();
        assert_eq!(sig.params.len(), 1);
        // The cache returns the same library.
        assert!(Arc::ptr_eq(
            &builtins(Platform::Windows, &Abi::WIN64),
            &win.defs()
        ));
    }
}
