/*
 * patches/nginx/0004's ngx_http_cfm_read_syn() on made SYNs (make fuzz-syn;
 * tools/fuzz-syn.sh takes the function out of the patched nginx as
 * read_syn.inc). getsockopt() hands it each SYN; the parser copies it into its
 * own buffer, and ASan + UBSan watch every read and write there. Checked for
 * each: the known SYNs' exact values, $cfm_syn's shape, and that $cfm_tcpfp
 * says the same (that half goes with $cfm_tcpfp, NATIVE-FP.md S2).
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>
#include <netinet/tcp.h>
#include <sanitizer/asan_interface.h>

#ifndef TCP_SAVED_SYN
#define TCP_SAVED_SYN  28
#endif

static u_char     pkt[1024];
static socklen_t  pkt_len;
static uint64_t   rnd = 88172645463325252ULL;
static char      *seed;
static u_char    *guarded;
static size_t     guarded_len;


static int
fake_getsockopt(int fd, int level, int name, void *buf, socklen_t *len)
{
    if (pkt_len > *len) {
        *len = pkt_len;
        errno = EINVAL;
        return -1;
    }

    memcpy(buf, pkt, pkt_len);

    /* a read of what the kernel did not write is a finding */
    guarded = (u_char *) buf + pkt_len;
    guarded_len = *len - pkt_len;
    ASAN_POISON_MEMORY_REGION(guarded, guarded_len);

    *len = pkt_len;
    return 0;
}


/* what the function and ngx_string.c need of nginx */

ngx_uint_t             ngx_pagesize = 4096;
volatile ngx_cycle_t  *ngx_cycle;
void *ngx_alloc(size_t size, ngx_log_t *log) { return malloc(size); }
void *ngx_pnalloc(ngx_pool_t *pool, size_t size) { return malloc(size); }
void *ngx_palloc(ngx_pool_t *pool, size_t size) { return malloc(size); }

#define getsockopt  fake_getsockopt
#include "read_syn.inc"
#undef getsockopt


static uint32_t
r(uint32_t n)
{
    rnd ^= rnd << 13;
    rnd ^= rnd >> 7;
    rnd ^= rnd << 17;
    return (uint32_t) (rnd >> 24) % n;
}


static void
fail(const char *why, ngx_http_connection_t *hc)
{
    socklen_t  i;

    printf("FAIL  %s (seed %s)\n  syn   [%.*s]\n  tcpfp [%.*s]\n  SYN   ", why, seed,
           (int) hc->cfm_syn.len, hc->cfm_syn.data,
           (int) hc->cfm_tcpfp.len, hc->cfm_tcpfp.data);
    for (i = 0; i < pkt_len; i++) {
        printf("%02x", pkt[i]);
    }
    printf("\n");
    exit(1);
}


static int
number(char **s, int max, int dash)
{
    char  *p = *s;
    int    n = 0;

    if (dash && *p == '-') {
        *s = p + 1;
        return 1;
    }

    while (*p >= '0' && *p <= '9' && p - *s < 5) {
        n = n * 10 + *p++ - '0';
    }

    if (p == *s || n > max) {
        return 0;
    }

    *s = p;
    return 1;
}


/* OPTIONS/WINDOW/MSS/SCALE/TTL/FLAGS, as CFM's daemon and Lua accept it */

static int
well_formed(char *s)
{
    if (*s == '-') {
        s++;

    } else {
        char  *p = s;

        while (*s && *s != '/') {
            if (*s == 'x') {
                s++;
                if (!number(&s, 255, 0)) {
                    return 0;
                }

            } else if (strchr("mstnwz", *s) == NULL) {
                return 0;

            } else {
                s++;
            }
        }

        if (s == p) {
            return 0;
        }
    }

    return *s++ == '/' && number(&s, 65535, 0)
           && *s++ == '/' && number(&s, 65535, 1)
           && *s++ == '/' && number(&s, 255, 1)
           && *s++ == '/' && number(&s, 255, 0)
           && *s++ == '/' && (!strcmp(s, "d") || !strcmp(s, "e")
                              || !strcmp(s, "de") || !strcmp(s, "-"));
}


/* $cfm_tcpfp, WINDOW_KINDS_MSS_SCALE|TTL|FLAGS, written as $cfm_syn */

static void
relay(char *old, char *out)
{
    char  *win, *kinds, *mss, *ws, *ttl, *fl, *k;

    win = strsep(&old, "_");
    kinds = strsep(&old, "_");
    mss = strsep(&old, "_");
    ws = strsep(&old, "|");
    ttl = strsep(&old, "|");
    fl = old;

    if (fl == NULL) {
        strcpy(out, "(not the older layout)");
        return;
    }

    if (!strcmp(kinds, "00")) {
        *out++ = '-';

    } else {
        while ((k = strsep(&kinds, "-")) != NULL) {
            switch (atoi(k)) {
            case 0: *out++ = 'z'; break;
            case 1: *out++ = 'n'; break;
            case 2: *out++ = 'm'; break;
            case 3: *out++ = 'w'; break;
            case 4: *out++ = 's'; break;
            case 8: *out++ = 't'; break;
            default: out += sprintf(out, "x%s", k);
            }
        }
    }

    sprintf(out, "/%s/%s/%s/%s/%s", win, strcmp(mss, "00") ? mss : "-",
            strcmp(ws, "00") ? ws : "-", ttl, fl);
}


/* reads pkt; want: the exact $cfm_syn, NULL for any. Returns 1 with a value */

static int
check(const char *want)
{
    int                     has;
    char                    syn[512], old[512], again[1024];
    struct sockaddr         sa;
    ngx_listening_t         ls;
    ngx_connection_t        c;
    ngx_http_addr_conf_t    addr;
    ngx_http_connection_t   hc;

    memset(&ls, 0, sizeof(ls));
    memset(&c, 0, sizeof(c));
    memset(&addr, 0, sizeof(addr));
    memset(&hc, 0, sizeof(hc));

    sa.sa_family = AF_INET;
    ls.type = SOCK_STREAM;
    ls.cfm_save_syn = 1;
    c.type = SOCK_STREAM;
    c.listening = &ls;
    c.sockaddr = &sa;
    hc.addr_conf = &addr;

    guarded_len = 0;
    ngx_http_cfm_read_syn(&c, &hc);
    ASAN_UNPOISON_MEMORY_REGION(guarded, guarded_len);

    if (hc.cfm_syn.len >= sizeof(syn) || hc.cfm_tcpfp.len >= sizeof(old)) {
        fail("a value too long", &hc);
    }

    snprintf(syn, sizeof(syn), "%.*s", (int) hc.cfm_syn.len, hc.cfm_syn.data);
    snprintf(old, sizeof(old), "%.*s", (int) hc.cfm_tcpfp.len, hc.cfm_tcpfp.data);
    has = hc.cfm_syn.len != 0;

    if (want != NULL && strcmp(syn, want)) {
        printf("want    [%s]\n", want);
        fail("a known SYN reads otherwise", &hc);
    }

    if (has && (strlen(syn) != hc.cfm_syn.len || !well_formed(syn))) {
        fail("not $cfm_syn's shape", &hc);
    }

    if (has != (hc.cfm_tcpfp.len != 0)) {
        fail("one layout without the other", &hc);
    }

    if (has) {
        relay(old, again);
        if (strcmp(syn, again)) {
            fail("the two layouts differ", &hc);
        }
    }

    free(hc.cfm_syn.data);
    free(hc.cfm_tcpfp.data);
    return has;
}


/* a SYN with these option bytes; ihl: the IPv4 header's length, 0 for IPv6 */

static void
build(int ihl, int ttl, int df, int ecn, int win, const u_char *opt, int n)
{
    int      ip = ihl ? ihl : 40;
    u_char  *t = pkt + ip;

    memset(pkt, 0, sizeof(pkt));

    if (ihl) {
        pkt[0] = 0x40 | (ihl / 4);
        pkt[6] = df ? 0x40 : 0;
        pkt[8] = ttl;
        pkt[9] = IPPROTO_TCP;

    } else {
        pkt[0] = 0x60;
        pkt[6] = IPPROTO_TCP;
        pkt[7] = ttl;
    }

    t[12] = ((20 + n) / 4) << 4;
    t[13] = 0x02 | (ecn ? 0xc0 : 0);
    t[14] = win >> 8;
    t[15] = win;
    memcpy(t + 20, opt, n);
    pkt_len = ip + 20 + n;
}


static const struct {
    const char  *opt;
    int          n, ihl, ttl, df, ecn, win;
    const char  *want;
} known[] = {
    /* Linux, Windows, Apple; IPv6; ECN */
    { "\2\4\5\264\4\2\10\12\0\0\0\1\0\0\0\0\1\3\3\7", 20, 20, 57, 1, 0, 64240, "mstnw/64240/1460/7/57/d" },
    { "\2\4\5\264\1\3\3\10\1\1\4\2", 12, 20, 123, 1, 1, 64240, "mnwnns/64240/1460/8/123/de" },
    { "\2\4\5\264\1\3\3\6\1\1\10\12\0\0\0\1\0\0\0\0\4\2\0\0", 24, 20, 54, 1, 0, 65535, "mnwnntszz/65535/1460/6/54/d" },
    { "\2\4\5\240\4\2\10\12\0\0\0\1\0\0\0\0\1\3\3\7", 20, 0, 57, 1, 0, 64800, "mstnw/64800/1440/7/57/-" },
    { "\2\4\5\264\4\2\10\12\0\0\0\1\0\0\0\0\1\3\3\7", 20, 60, 57, 0, 1, 64240, "mstnw/64240/1460/7/57/e" },
    /* no options; TCP Fast Open; a kind of its own; zeros */
    { "", 0, 20, 240, 0, 0, 1024, "-/1024/-/-/240/-" },
    { "\2\4\5\264\42\2\1\1", 8, 20, 64, 1, 0, 64240, "mx34nn/64240/1460/-/64/d" },
    { "\376\4\1\2\2\4\0\0\3\3\0\0", 12, 20, 0, 0, 0, 0, "x254mwz/0/0/0/0/-" },
    /* malformed: a length of 0, of 1, past the end; no length; the full 40 */
    { "\2\4\5\264\10\0\1\1", 8, 20, 64, 1, 0, 512, "mt/512/1460/-/64/d" },
    { "\2\4\5\264\4\1\1\1", 8, 20, 64, 1, 0, 512, "ms/512/1460/-/64/d" },
    { "\1\1\3\11", 4, 20, 64, 1, 0, 512, "nnw/512/-/-/64/d" },
    { "\1\1\1\2", 4, 20, 64, 1, 0, 512, "nnnm/512/-/-/64/d" },
    { "\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1\1", 40, 20, 64, 1, 0, 1,
      "nnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnnn/1/-/-/64/d" },
};

#define KNOWN  (int) (sizeof(known) / sizeof(known[0]))


static void
load(int i)
{
    build(known[i].ihl, known[i].ttl, known[i].df, known[i].ecn, known[i].win,
          (const u_char *) known[i].opt, known[i].n);
}


/* options that look like options: known kinds more often, lengths mostly right */

static int
options(u_char *o)
{
    static const u_char  kinds[] = { 0, 1, 1, 2, 3, 4, 8, 34 };
    int                  n = 0, kind, len, i;

    while (n < 40 && r(9)) {
        kind = r(6) ? kinds[r(8)] : (int) r(256);
        o[n++] = kind;
        if (kind < 2 || n == 40) {
            continue;
        }

        len = kind == 2 ? 4 : kind == 3 ? 3 : kind == 4 ? 2 : kind == 8 ? 10 : 2 + (int) r(6);
        if (r(12) == 0) {
            len = r(256);
        }

        o[n++] = len;
        for (i = 2; i < len && n < 40; i++) {
            o[n++] = r(256);
        }
    }

    while (n % 4) {
        o[n++] = r(4) ? 0 : 1;
    }

    return n;
}


int
main(int argc, char **argv)
{
    int      i, n;
    long     syns = 0, empty = 0;
    time_t   end;
    u_char   o[44];

    if (argc != 3 || atoi(argv[1]) <= 0) {
        printf("usage: fuzz-syn <seconds> <seed>\n");
        return 2;
    }

    seed = argv[2];

    for (i = 0; i < KNOWN; i++) {
        load(i);
        check(known[i].want);

        /* cut short anywhere, and with every byte after it poisoned */
        for (n = pkt_len - 1; n >= 0; n--) {
            pkt_len = n;
            check(NULL);
        }
    }

    /* larger than the parser's buffer: read to free it, no value */
    load(0);
    pkt_len = 600;
    check("");

    rnd ^= strtoull(seed, NULL, 10) * 0x9e3779b97f4a7c15ULL;
    end = time(NULL) + atoi(argv[1]);

    while (syns % 4096 || time(NULL) < end) {

        switch (r(4)) {

        case 0: /* a real layout, damaged */
            load(r(KNOWN));
            for (i = r(4); i > 0; i--) {
                pkt[r(pkt_len)] = r(256);
            }
            break;

        case 1: /* random bytes for options */
            n = r(11) * 4;
            for (i = 0; i < n; i++) {
                o[i] = r(256);
            }
            build(r(4) ? 20 + 4 * r(11) : 0, r(256), r(2), r(2), r(65536), o, n);
            break;

        default:
            n = options(o);
            build(r(4) ? 20 : 0, r(256), r(2), r(2), r(65536), o, n);
        }

        if (r(20) == 0) {
            pkt_len = r(pkt_len + 1);
        }

        syns++;
        empty += !check(NULL);
    }

    printf("ok %ld syns, %ld empty\n", syns, empty);
    return 0;
}
