/* glibc ABI type definitions for the `posix` prototype table.
 *
 * zword-protogen prepends this file to the musl translation unit. The rows
 * describe glibc builds, but musl's x86_64 headers define a few types
 * differently from glibc's ABI. Each definition below is written as a fact
 * from the ABI specification (Linux Standard Base Core 5.0, "Data
 * Definitions" for x86-64, IA-32 and AArch64, and the System V psABI
 * supplements); nothing is copied from glibc. Defining musl's
 * `__DEFINED_<name>` guard keeps musl's own definition out.
 *
 * The table is generated from LP64 headers and read under ILP32 too: `long`
 * is 32 bits there, `long long` 64 in every model. A type that glibc keeps at
 * 64 bits on i386 must therefore be spelled `long long`; one that follows
 * the register width on i386 without _FILE_OFFSET_BITS=64 (off_t, ino_t,
 * time_t, rlim_t, ...) stays `long`, as in musl's x86_64 headers. */

/* 64-bit in every glibc data model (musl spells them `long` on x86_64). */
typedef signed long long int64_t;
#define __DEFINED_int64_t
typedef unsigned long long uint64_t;
#define __DEFINED_uint64_t
typedef unsigned long long u_int64_t;
#define __DEFINED_u_int64_t
typedef signed long long intmax_t;
#define __DEFINED_intmax_t
typedef unsigned long long uintmax_t;
#define __DEFINED_uintmax_t
/* dev_t is 64 bits on every glibc target, i386 included. */
typedef unsigned long long dev_t;
#define __DEFINED_dev_t

/* glibc: rlim_t follows the register width (musl: unsigned long long). */
typedef unsigned long rlim_t;
#define __DEFINED_rlim_t

/* glibc: pthread_t is an unsigned long (musl's C headers use a pointer). */
typedef unsigned long pthread_t;
#define __DEFINED_pthread_t

/* glibc: thrd_t is an unsigned long (musl's C headers use a pointer). musl
 * defines it in threads.h without a guard; the first definition the
 * generator sees wins. */
typedef unsigned long thrd_t;

/* glibc: regoff_t is int (musl: the register width). */
typedef int regoff_t;
#define __DEFINED_regoff_t

/* The large-file types of glibc's `*64` interfaces: 64 bits in every data
 * model. musl has none (its `*64` names are macros). */
typedef long long off64_t;
typedef unsigned long long ino64_t;
typedef long long blkcnt64_t;
typedef unsigned long long fsblkcnt64_t;
typedef unsigned long long fsfilcnt64_t;
typedef unsigned long long rlim64_t;
typedef long long loff_t;

/* glibc's opaque synchronisation objects are unions of a byte array and an
 * alignment member (musl: structs). Only the kind (union) is recorded; the
 * generator skips bodies, and pointer parameters are passed alike either way.
 * Sizes are the x86-64 ones from the LSB data definitions. */
typedef union { unsigned char __bytes[56]; long __align; } pthread_attr_t;
#define __DEFINED_pthread_attr_t
typedef union { unsigned char __bytes[40]; long __align; } pthread_mutex_t;
#define __DEFINED_pthread_mutex_t
typedef union { unsigned char __bytes[4]; int __align; } pthread_mutexattr_t;
#define __DEFINED_pthread_mutexattr_t
typedef union { unsigned char __bytes[48]; long long __align; } pthread_cond_t;
#define __DEFINED_pthread_cond_t
typedef union { unsigned char __bytes[4]; int __align; } pthread_condattr_t;
#define __DEFINED_pthread_condattr_t
typedef union { unsigned char __bytes[56]; long __align; } pthread_rwlock_t;
#define __DEFINED_pthread_rwlock_t
typedef union { unsigned char __bytes[8]; long __align; } pthread_rwlockattr_t;
#define __DEFINED_pthread_rwlockattr_t
typedef union { unsigned char __bytes[32]; long __align; } pthread_barrier_t;
#define __DEFINED_pthread_barrier_t
typedef union { unsigned char __bytes[4]; int __align; } pthread_barrierattr_t;
#define __DEFINED_pthread_barrierattr_t
typedef union { unsigned char __bytes[40]; long __align; } mtx_t;
#define __DEFINED_mtx_t
typedef union { unsigned char __bytes[48]; long long __align; } cnd_t;
#define __DEFINED_cnd_t
/* No musl guard for these; the first definition the generator sees wins. */
typedef union { unsigned char __bytes[32]; long __align; } sem_t;
/* glibc: fpos_t is a struct of a 64-bit offset and the mbstate_t. */
typedef struct _G_fpos_t { long long __pos; struct { int __count; unsigned __value; } __state; } fpos_t;
/* glibc: once_flag is a struct holding one int. */
typedef struct __once_flag { int __data; } once_flag;
