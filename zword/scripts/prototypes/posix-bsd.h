/* Declarations taken from FreeBSD's libc headers for functions musl does
 * not declare. Written by scripts/prototypes/posix_sources.py freebsd from
 * freebsd-src release/15.1.0 (96841ea08dcfa84b954a32dc5ae1a26c28966cf4); each file is under
 * the BSD licence its own notice states (licenses/prototypes/FreeBSD-*).
 * Attribute macros are removed and FreeBSD's internal type names are
 * replaced by the public names. Do not edit. */

# 1 "bsd/types"
/* Opaque types the declarations below use, written as facts. */
typedef struct FTS FTS;
typedef struct _ftsent FTSENT;
struct ttyent;
struct rpcent;
struct sigstack;

# 1 "bsd/arpa/inet.h"
char *inet_net_ntop(int, const void *, int, char *, size_t);
int inet_net_pton(int, const char *, void *, size_t);
char * inet_neta(in_addr_t, char *, size_t);
unsigned inet_nsap_addr(const char *, unsigned char *, int);
char *inet_nsap_ntoa(int, const unsigned char *, char *);

# 1 "bsd/arpa/nameser.h"
uint32_t ns_datetosecs(const char *cp, int *errp);
int ns_format_ttl(unsigned long, char *, size_t);
int ns_makecanon(const char *, char *, size_t);
int ns_msg_getflag(ns_msg, int);
int ns_name_compress(const char *, unsigned char *, size_t, const unsigned char **, const unsigned char **);
int ns_name_ntol(const unsigned char *, unsigned char *, size_t);
int ns_name_ntop(const unsigned char *, char *, size_t);
int ns_name_pack(const unsigned char *, unsigned char *, int, const unsigned char **, const unsigned char **);
int ns_name_pton(const char *, unsigned char *, size_t);
void ns_name_rollback(const unsigned char *, const unsigned char **, const unsigned char **);
int ns_name_skip(const unsigned char **, const unsigned char *);
int ns_name_unpack(const unsigned char *, const unsigned char *, const unsigned char *, unsigned char *, size_t);
int ns_parse_ttl(const char *, unsigned long *);
int ns_samedomain(const char *, const char *);
int ns_samename(const char *, const char *);
int ns_sprintrr(const ns_msg *, const ns_rr *, const char *, const char *, char *, size_t);
int ns_sprintrrf(const unsigned char *, size_t, const char *, ns_class, ns_type, unsigned long, const unsigned char *, size_t, const char *, const char *, char *, size_t);
int ns_subdomain(const char *, const char *);

# 1 "bsd/dirent.h"
ssize_t getdirentries(int, char *, size_t, off_t *);
int scandirat(int, const char *, struct dirent ***, int (*)(const struct dirent *), int (*)(const struct dirent **, const struct dirent **));

# 1 "bsd/dlfcn.h"
void *dlvsym(void * __restrict, const char * __restrict, const char * __restrict);

# 1 "bsd/fenv.h"
int fedisableexcept(int __mask);
int feenableexcept(int __mask);

# 1 "bsd/fts.h"
FTSENT *fts_children(FTS *, int);
int fts_close(FTS *);
FTS *fts_open(char * const *, int, int (*)(const FTSENT * const *, const FTSENT * const *));
FTSENT *fts_read(FTS *);
int fts_set(FTS *, FTSENT *, int);

# 1 "bsd/grp.h"
int getgrent_r(struct group *, char *, size_t, struct group **);

# 1 "bsd/netdb.h"
void endnetgrent(void);
int gethostent_r(struct hostent *, char *, size_t, struct hostent **, int *);
int getnetbyaddr_r(uint32_t, int, struct netent *, char *, size_t, struct netent**, int *);
int getnetbyname_r(const char *, struct netent *, char *, size_t, struct netent **, int *);
int getnetent_r(struct netent *, char *, size_t, struct netent **, int *);
int getnetgrent(char **, char **, char **);
int getnetgrent_r(char **, char **, char **, char *, size_t);
int getprotobyname_r(const char *, struct protoent *, char *, size_t, struct protoent **);
int getprotobynumber_r(int, struct protoent *, char *, size_t, struct protoent **);
int getprotoent_r(struct protoent *, char *, size_t, struct protoent **);
int getservent_r(struct servent *, char *, size_t, struct servent **);
int innetgr(const char *, const char *, const char *, const char *);

# 1 "bsd/netinet6/in6.h"
int inet6_opt_append(void *, socklen_t, int, uint8_t, socklen_t, uint8_t, void **);
int inet6_opt_find(void *, socklen_t, int, uint8_t, socklen_t *, void **);
int inet6_opt_finish(void *, socklen_t, int);
int inet6_opt_get_val(void *, int, void *, socklen_t);
int inet6_opt_init(void *, socklen_t);
int inet6_opt_next(void *, socklen_t, int, uint8_t *, socklen_t *, void **);
int inet6_opt_set_val(void *, int, void *, socklen_t);
uint8_t *inet6_option_alloc(struct cmsghdr *, int, int, int);
int inet6_option_append(struct cmsghdr *, const uint8_t *, int, int);
int inet6_option_find(const struct cmsghdr *, uint8_t **, int);
int inet6_option_init(void *, struct cmsghdr **, int);
int inet6_option_next(const struct cmsghdr *, uint8_t **);
int inet6_option_space(int);
int inet6_rth_add(void *, const struct in6_addr *);
struct in6_addr *inet6_rth_getaddr(const void *, int);
void *inet6_rth_init(void *, socklen_t, int, int);
int inet6_rth_reverse(const void *, void *);
int inet6_rth_segments(const void *);
socklen_t inet6_rth_space(int, int);

# 1 "bsd/pwd.h"
int getpwent_r(struct passwd *, char *, size_t, struct passwd **);

# 1 "bsd/resolv.h"
int res_dnok(const char *);
int res_hnok(const char *);
int res_mailok(const char *);
int res_nmkquery(res_state, int, const char *, int, int, const unsigned char *, int, const unsigned char *, unsigned char *, int);
int res_nquery(res_state, const char *, int, int, unsigned char *, int);
int res_nquerydomain(res_state, const char *, const char *, int, int, unsigned char *, int);
int res_nsearch(res_state, const char *, int, int, unsigned char *, int);
int res_nsend(res_state, const unsigned char *, int, unsigned char *, int);
int res_ownok(const char *);

# 1 "bsd/rpc/rpcent.h"
void endrpcent(void);
struct rpcent *getrpcbyname(const char *);
struct rpcent *getrpcbynumber(int);
struct rpcent *getrpcent(void);
void setrpcent(int);

# 1 "bsd/signal.h"
int sigblock(int);
int sigsetmask(int);
int sigstack(const struct sigstack *, struct sigstack *);

# 1 "bsd/spawn.h"
int posix_spawn_file_actions_addclosefrom_np(posix_spawn_file_actions_t *, int);

# 1 "bsd/stdlib.h"
uint32_t arc4random(void);
void arc4random_buf(void *, size_t);
uint32_t arc4random_uniform(uint32_t);
int rpmatch(const char *);
int64_t strtoq(const char *, char **, int);
uint64_t strtouq(const char *, char **, int);

# 1 "bsd/time.h"
time_t timelocal(struct tm * const);
int timespec_getres(struct timespec *, int);

# 1 "bsd/ttyent.h"
int endttyent(void);
struct ttyent *getttyent(void);
struct ttyent *getttynam(const char *);
int setttyent(void);

# 1 "bsd/unistd.h"
int close_range(unsigned int, unsigned int, int);
void closefrom(int);
char *getwd(char *);
int revoke(const char *);
int rresvport(int *);
int ruserok(const char *, int, const char *, const char *);
int setlogin(const char *);

# 1 "bsd/wchar.h"
size_t wcslcat(wchar_t *, const wchar_t *, size_t);
size_t wcslcpy(wchar_t *, const wchar_t *, size_t);
wchar_t *wmempcpy(wchar_t * __restrict, const wchar_t * __restrict, size_t);

# 1 "bsd/xlocale/_stdlib.h"
long strtol_l(const char *, char **, int, locale_t);
long long strtoll_l(const char *, char **, int, locale_t);
unsigned long strtoul_l(const char *, char **, int, locale_t);
unsigned long long strtoull_l(const char *, char **, int, locale_t);

# 1 "bsd/xlocale/_time.h"
char *strptime_l(const char * __restrict, const char * __restrict, struct tm * __restrict, locale_t);

# 1 "bsd/xlocale/_wchar.h"
double wcstod_l(const wchar_t * __restrict, wchar_t ** __restrict, locale_t);
float wcstof_l(const wchar_t * __restrict, wchar_t ** __restrict, locale_t);
long wcstol_l(const wchar_t * __restrict, wchar_t ** __restrict, int, locale_t);
long double wcstold_l(const wchar_t * __restrict, wchar_t ** __restrict, locale_t);
long long wcstoll_l(const wchar_t * __restrict, wchar_t ** __restrict, int, locale_t);
unsigned long wcstoul_l(const wchar_t * __restrict, wchar_t ** __restrict, int, locale_t);
unsigned long long wcstoull_l(const wchar_t * __restrict, wchar_t ** __restrict, int, locale_t);
