/* Declarations for the `posix` prototype table, written by hand as facts.
 *
 * Only names, parameter and return types (and parameter names where the
 * cited specification gives them) are recorded; no text is copied from any
 * header. zword-protogen appends this file to the preprocessed musl unit, so
 * the types musl and posix-abi.h define are in scope. Each `# 1 "facts/<h>"`
 * line names the header the specification documents the function in; the
 * rows are flagged RowSource::Manual and win over musl's declarations.
 * Sources are cited per group; docs/prototype-sources.md has the details. */

# 1 "facts/manual"
/* Linux Standard Base Core 5.0, libc interface definitions (stack
 * protector and fortify failure handlers, __libc_start_main); Itanium C++
 * ABI (__cxa_*); GCC libitm ABI (_ITM_*); POSIX.1e draft 17 and the
 * acl_*(3) manual pages (libacl). */
typedef struct __acl_ext *acl_t;
typedef unsigned int acl_type_t;
__attribute__((noreturn)) void __stack_chk_fail(void);
__attribute__((noreturn)) void __chk_fail(void);
int __libc_start_main(int (*main)(int, char **, char **), int argc, char **ubp_av, void (*init)(void), void (*fini)(void), void (*rtld_fini)(void), void *stack_end);
int __cxa_atexit(void (*func)(void *), void *arg, void *dso_handle);
void __cxa_finalize(void *d);
void __gmon_start__(void);
void _ITM_registerTMCloneTable(void *table, size_t entries);
void _ITM_deregisterTMCloneTable(void *table);
void *__memcpy_chk(void *dest, const void *src, size_t len, size_t destlen);
void *__memmove_chk(void *dest, const void *src, size_t len, size_t destlen);
void *__mempcpy_chk(void *dest, const void *src, size_t len, size_t destlen);
void *__memset_chk(void *dest, int c, size_t len, size_t destlen);
char *__stpcpy_chk(char *dest, const char *src, size_t destlen);
char *__stpncpy_chk(char *dest, const char *src, size_t n, size_t destlen);
char *__strcat_chk(char *dest, const char *src, size_t destlen);
char *__strcpy_chk(char *dest, const char *src, size_t destlen);
char *__strncat_chk(char *s1, const char *s2, size_t n, size_t s1len);
char *__strncpy_chk(char *s1, const char *s2, size_t n, size_t s1len);
int acl_delete_def_file(const char *path_p);
int acl_free(void *obj_p);
acl_t acl_from_text(const char *buf_p);
acl_t acl_get_file(const char *path_p, acl_type_t type);
int acl_set_file(const char *path_p, acl_type_t type, acl_t acl);
char *acl_to_text(acl_t acl, ssize_t *len_p);
char *acl_to_any_text(acl_t acl, const char *prefix, char separator, int options);

/* ---- Functions whose musl declaration does not have glibc's ABI. ---- */

# 1 "facts/assert.h"
/* LSB Core 5.0, __assert_fail: the line number is unsigned int. */
__attribute__((noreturn)) void __assert_fail(const char *assertion, const char *file, unsigned int line, const char *function);

# 1 "facts/stdio_ext.h"
/* __fpurge(3): returns nothing. */
void __fpurge(FILE *stream);

# 1 "facts/sys/ioctl.h"
/* ioctl(2), glibc: the request is an unsigned long. */
int ioctl(int fd, unsigned long request, ...);

# 1 "facts/string.h"
/* The GNU strerror_r(3) (the exported `strerror_r`; the XSI version is
 * `__xpg_strerror_r`) returns a string. The GNU basename(3) takes a const
 * string (POSIX's version is `__xpg_basename`). */
char *strerror_r(int errnum, char *buf, size_t buflen);
char *basename(const char *path);

# 1 "facts/sys/socket.h"
/* recvmmsg(2), sendmmsg(2): vlen is unsigned, flags is int. */
int recvmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags, struct timespec *timeout);
int sendmmsg(int sockfd, struct mmsghdr *msgvec, unsigned int vlen, int flags);

# 1 "facts/fcntl.h"
/* splice(2), readahead(2), sync_file_range(2): offsets are 64 bits on every
 * glibc target (off64_t; the man pages write loff_t / off_t). */
ssize_t splice(int fd_in, off64_t *off_in, int fd_out, off64_t *off_out, size_t len, unsigned int flags);
ssize_t readahead(int fd, off64_t offset, size_t count);
int sync_file_range(int fd, off64_t offset, off64_t nbytes, unsigned int flags);

# 1 "facts/unistd.h"
/* copy_file_range(2): 64-bit offsets. */
ssize_t copy_file_range(int fd_in, off64_t *off_in, int fd_out, off64_t *off_out, size_t len, unsigned int flags);

# 1 "facts/stdlib.h"
/* Callback types named as in the Linux Standard Base Core 5.0 data
 * definitions (stdlib.h, search.h, ftw.h). A named function-pointer type
 * keeps declarations of callback variables and parameters valid C in the
 * pseudocode. Parameter names follow POSIX.1-2024 and the man pages. */
typedef int (*__compar_fn_t)(const void *, const void *);
void qsort(void *base, size_t nel, size_t width, __compar_fn_t compar);
void *bsearch(const void *key, const void *base, size_t nel, size_t width, __compar_fn_t compar);

# 1 "facts/search.h"
typedef void (*__action_fn_t)(const void *, VISIT, int);
typedef void (*__free_fn_t)(void *);
void *lfind(const void *key, const void *base, size_t *nelp, size_t width, __compar_fn_t compar);
void *lsearch(const void *key, void *base, size_t *nelp, size_t width, __compar_fn_t compar);
void *tsearch(const void *key, void **rootp, __compar_fn_t compar);
void *tfind(const void *key, void *const *rootp, __compar_fn_t compar);
void *tdelete(const void *key, void **rootp, __compar_fn_t compar);
void twalk(const void *root, __action_fn_t action);
void tdestroy(void *root, __free_fn_t free_node);

# 1 "facts/ftw.h"
typedef int (*__ftw_func_t)(const char *, const struct stat *, int);
typedef int (*__nftw_func_t)(const char *, const struct stat *, int, struct FTW *);
int ftw(const char *path, __ftw_func_t fn, int fd_limit);
int nftw(const char *path, __nftw_func_t fn, int fd_limit, int flags);

# 1 "facts/signal.h"
/* signal(2), sigset(3): the Linux man pages spell the handler type with the
 * GNU `sighandler_t` typedef (musl declares it under _GNU_SOURCE but writes
 * these functions without it); a named type keeps declarations of handler
 * variables valid C in the pseudocode. */
sighandler_t signal(int sig, sighandler_t handler);
sighandler_t sigset(int sig, sighandler_t disp);
sighandler_t bsd_signal(int sig, sighandler_t func);

/* ---- glibc-specific entry points that the benchmark binaries import. ---- */

# 1 "facts/ctype.h"
/* LSB Core 5.0: the locale's classification and case tables. */
const unsigned short **__ctype_b_loc(void);
const int32_t **__ctype_tolower_loc(void);
const int32_t **__ctype_toupper_loc(void);
/* POSIX.1-2008 XSI _tolower(3), _toupper(3) (imported by Mach-O binaries as
 * ___tolower / ___toupper); musl does not declare them. */
int _tolower(int);
int _toupper(int);

# 1 "facts/fts.h"
/* fts(3) on Linux: the comparator takes `const FTSENT **` (FreeBSD's header
 * adds a second const; the ABI is the same). */
FTS *fts_open(char *const *, int, int (*)(const FTSENT **, const FTSENT **));

# 1 "facts/stdio.h"
/* LSB Core 5.0, fortified stdio (`flag` is the fortify level; `slen` the
 * destination size the compiler knows) and the stdio buffer helpers. */
int __printf_chk(int flag, const char *format, ...);
int __fprintf_chk(FILE *stream, int flag, const char *format, ...);
int __sprintf_chk(char *s, int flag, size_t slen, const char *format, ...);
int __snprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, ...);
int __vfprintf_chk(FILE *stream, int flag, const char *format, va_list ap);
int __vsnprintf_chk(char *s, size_t maxlen, int flag, size_t slen, const char *format, va_list ap);
int __vasprintf_chk(char **strp, int flag, const char *format, va_list ap);
ssize_t __getdelim(char **lineptr, size_t *n, int delim, FILE *stream);
int __overflow(FILE *stream, int c);
int __uflow(FILE *stream);
/* Large File Support (LFS) interfaces: the 64-bit-offset variants. */
FILE *fopen64(const char *pathname, const char *mode);

# 1 "facts/fcntl.h"
/* LSB Core 5.0: open with the mode check of _FORTIFY_SOURCE. */
int __open_2(const char *path, int oflag);
int __open64_2(const char *path, int oflag);
int __openat_2(int fd, const char *path, int oflag);
/* LFS. */
int open64(const char *path, int oflag, ...);
int openat64(int fd, const char *path, int oflag, ...);
int fcntl64(int fd, int cmd, ...);
int lockf64(int fd, int cmd, off64_t len);
int posix_fadvise64(int fd, off64_t offset, off64_t len, int advice);
int posix_fallocate64(int fd, off64_t offset, off64_t len);

# 1 "facts/unistd.h"
/* LSB Core 5.0, fortified readlinkat; __sysconf is sysconf's entry point. */
ssize_t __readlinkat_chk(int dirfd, const char *path, char *buf, size_t len, size_t buflen);
long __sysconf(int name);
/* LFS. */
off64_t lseek64(int fd, off64_t offset, int whence);
ssize_t pread64(int fd, void *buf, size_t count, off64_t offset);
ssize_t pwrite64(int fd, const void *buf, size_t count, off64_t offset);
int ftruncate64(int fd, off64_t length);
int truncate64(const char *path, off64_t length);

# 1 "facts/stdlib.h"
/* LSB Core 5.0, fortified realpath. */
char *__realpath_chk(const char *path, char *resolved_path, size_t resolvedlen);

# 1 "facts/string.h"
/* glibc's fortified explicit_bzero, strlcpy and strlcat (2.38). */
void __explicit_bzero_chk(void *s, size_t len, size_t destlen);
size_t __strlcpy_chk(char *dst, const char *src, size_t size, size_t dstlen);
size_t __strlcat_chk(char *dst, const char *src, size_t size, size_t dstlen);

# 1 "facts/sys/select.h"
/* LSB Core 5.0: the fortified FD_SET index check. */
long __fdelt_chk(long d);

# 1 "facts/sched.h"
/* CPU_ALLOC(3) and CPU_FREE(3) entry points. */
cpu_set_t *__sched_cpualloc(size_t count);
void __sched_cpufree(cpu_set_t *set);

# 1 "facts/syslog.h"
/* LSB Core 5.0, fortified syslog. */
void __syslog_chk(int priority, int flag, const char *format, ...);

# 1 "facts/error.h"
/* error(3): exits when status is nonzero (NORETURN_AUDIT: conditional). */
void error(int status, int errnum, const char *format, ...);

# 1 "facts/semaphore.h"
/* POSIX.1-2024, sem_clockwait. */
int sem_clockwait(sem_t *sem, clockid_t clock_id, const struct timespec *abstime);

# 1 "facts/sys/stat.h"
/* LFS. */
int stat64(const char *path, struct stat64 *buf);
int fstat64(int fd, struct stat64 *buf);
int lstat64(const char *path, struct stat64 *buf);
int fstatat64(int fd, const char *path, struct stat64 *buf, int flag);

# 1 "facts/sys/statvfs.h"
/* LFS. */
int statvfs64(const char *path, struct statvfs64 *buf);
int fstatvfs64(int fd, struct statvfs64 *buf);

# 1 "facts/sys/resource.h"
/* LFS. */
int getrlimit64(int resource, struct rlimit64 *rlim);
int setrlimit64(int resource, const struct rlimit64 *rlim);

# 1 "facts/sys/mman.h"
/* LFS. */
void *mmap64(void *addr, size_t length, int prot, int flags, int fd, off64_t offset);

# 1 "facts/sys/uio.h"
/* LFS, preadv2(2) and pwritev2(2). */
ssize_t preadv64v2(int fd, const struct iovec *iov, int iovcnt, off64_t offset, int flags);
ssize_t pwritev64v2(int fd, const struct iovec *iov, int iovcnt, off64_t offset, int flags);

# 1 "facts/sys/sendfile.h"
/* LFS. */
ssize_t sendfile64(int out_fd, int in_fd, off64_t *offset, size_t count);

# 1 "facts/dirent.h"
/* LFS. */
struct dirent64 *readdir64(DIR *dirp);
