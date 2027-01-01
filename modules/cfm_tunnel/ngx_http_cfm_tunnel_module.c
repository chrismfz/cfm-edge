/*
 * cfm_tunnel https://127.0.0.1:2087 [timeout=1h];      (location)
 *
 * A request that is no HTTP after its headers: cPanel's account transfers
 * (NATIVE-PANEL.md, "The tunnel for account transfers"). WHM's transfer tool
 * sends "GET /acctxferrsync/<account>?..." to the server it fetches an account
 * from, and then speaks rsync on the same connection, both ways. CFM's
 * cfm_panel_tunnel.lua did this by sockets of its own.
 *
 * The bytes are carried by nginx's own pump, the one a WebSocket has after its
 * 101 (ngx_http_upstream_process_upgraded), begun as ngx_http_tunnel_module
 * begins it for CONNECT: once the request is sent, without waiting for an
 * answer (ignore_input). This module is made after that one, and adds:
 *
 *  - any method, and a request of our own text: the client's line and headers
 *    as they came, but every address in them is ours, and the connection is
 *    for this one request;
 *  - TLS to the server, which has to be on this machine: its certificate is
 *    not looked at;
 *  - no answer of nginx's in front of the server's;
 *  - a close that loses nothing and is heard at once, and time limits that an
 *    hour of silence does not reach. They are set here, whatever the
 *    configuration says for the location;
 *  - two lines in the log for each transfer, at warn: the edge logs from there.
 */


#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>


#define NGX_HTTP_CFM_TUNNEL_CONNECT  30000
#define NGX_HTTP_CFM_TUNNEL_SILENCE  3600000
#define NGX_HTTP_CFM_TUNNEL_BUFFER   65536
#define NGX_HTTP_CFM_TUNNEL_REQUEST  65536
#define NGX_HTTP_CFM_TUNNEL_LINGER   60000
#define NGX_HTTP_CFM_TUNNEL_LINGERS  300000


typedef struct {
    ngx_http_upstream_conf_t     upstream;
    ngx_str_t                    port;       /* the server's, as text */
} ngx_http_cfm_tunnel_loc_conf_t;


typedef struct {
    ngx_send_pt                  send;       /* the server's connection's own */
    off_t                        taken;      /* by the client, when it last was */
    ngx_msec_t                   at;         /* ... seen to take anything */
    unsigned                     deaf:1;     /* the server takes no more */
} ngx_http_cfm_tunnel_ctx_t;


static ngx_int_t ngx_http_cfm_tunnel_handler(ngx_http_request_t *r);
static ngx_int_t ngx_http_cfm_tunnel_create_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_cfm_tunnel_reinit_request(ngx_http_request_t *r);
static ngx_int_t ngx_http_cfm_tunnel_process_header(ngx_http_request_t *r);
static void ngx_http_cfm_tunnel_abort_request(ngx_http_request_t *r);
static void ngx_http_cfm_tunnel_finalize_request(ngx_http_request_t *r,
    ngx_int_t rc);
static ngx_int_t ngx_http_cfm_tunnel_header_filter(ngx_http_request_t *r);
static ssize_t ngx_http_cfm_tunnel_send(ngx_connection_t *c, u_char *buf,
    size_t size);

static void *ngx_http_cfm_tunnel_create_loc_conf(ngx_conf_t *cf);
static char *ngx_http_cfm_tunnel_merge_loc_conf(ngx_conf_t *cf, void *parent,
    void *child);
static char *ngx_http_cfm_tunnel(ngx_conf_t *cf, ngx_command_t *cmd,
    void *conf);
static ngx_int_t ngx_http_cfm_tunnel_ssl(ngx_conf_t *cf,
    ngx_http_upstream_conf_t *u);
static ngx_int_t ngx_http_cfm_tunnel_init(ngx_conf_t *cf);


static ngx_command_t  ngx_http_cfm_tunnel_commands[] = {

    { ngx_string("cfm_tunnel"),
      NGX_HTTP_LOC_CONF|NGX_CONF_TAKE12,
      ngx_http_cfm_tunnel,
      NGX_HTTP_LOC_CONF_OFFSET,
      0,
      NULL },

      ngx_null_command
};


static ngx_http_module_t  ngx_http_cfm_tunnel_module_ctx = {
    NULL,                                  /* preconfiguration */
    ngx_http_cfm_tunnel_init,              /* postconfiguration */

    NULL,                                  /* create main configuration */
    NULL,                                  /* init main configuration */

    NULL,                                  /* create server configuration */
    NULL,                                  /* merge server configuration */

    ngx_http_cfm_tunnel_create_loc_conf,   /* create location configuration */
    ngx_http_cfm_tunnel_merge_loc_conf     /* merge location configuration */
};


ngx_module_t  ngx_http_cfm_tunnel_module = {
    NGX_MODULE_V1,
    &ngx_http_cfm_tunnel_module_ctx,       /* module context */
    ngx_http_cfm_tunnel_commands,          /* module directives */
    NGX_HTTP_MODULE,                       /* module type */
    NULL,                                  /* init master */
    NULL,                                  /* init module */
    NULL,                                  /* init process */
    NULL,                                  /* init thread */
    NULL,                                  /* exit thread */
    NULL,                                  /* exit process */
    NULL,                                  /* exit master */
    NGX_MODULE_V1_PADDING
};


static ngx_http_output_header_filter_pt  ngx_http_next_header_filter;


/*
 * What says who the client is, or where it came in. cpsrvd believes these of
 * us, so a client's own never go on. Nor does what it says of the connection:
 * that one is ours, for one request. In lower case, as nginx keeps the names.
 */
static ngx_str_t  ngx_http_cfm_tunnel_ours[] = {
    ngx_string("x-real-ip"),
    ngx_string("x-forwarded-for"),
    ngx_string("x-forwarded-host"),
    ngx_string("x-forwarded-port"),
    ngx_string("x-forwarded-proto"),
    ngx_string("x-forwarded-server"),
    ngx_string("cf-connecting-ip"),
    ngx_string("connection"),
    ngx_string("keep-alive"),
    ngx_string("proxy"),
    ngx_string("proxy-connection"),
    ngx_string("x-cfm-panel-port"),
    ngx_null_string
};


static ngx_int_t
ngx_http_cfm_tunnel_handler(ngx_http_request_t *r)
{
    size_t                           n;
    ngx_int_t                        rc;
    ngx_buf_t                       *b;
    ngx_http_upstream_t             *u;
    ngx_http_cfm_tunnel_ctx_t       *ctx;
    ngx_http_cfm_tunnel_loc_conf_t  *tlcf;

    /* a stream of HTTP/2 or 3 has no connection of its own to give away */

    if (r != r->main || r->http_version >= NGX_HTTP_VERSION_20) {
        return NGX_HTTP_VERSION_NOT_SUPPORTED;
    }

    /* HTTP/0.9 has no headers, and ours have to be read */

    if (r->http_version < NGX_HTTP_VERSION_10) {
        return NGX_HTTP_BAD_REQUEST;
    }

    /*
     * Whatever becomes of it, what the client sends from here on is never read
     * as another request.
     */

    r->keepalive = 0;

    /*
     * What came with the headers is the client's first bytes. Left in
     * r->header_in the pump would take them from there, and do three things
     * wrong: use that buffer for what comes next, over the request's line that
     * the log still wants; take it to end where they end, and then carry all
     * the rest in pieces as small as they were, which holds up the worker; and
     * lose what of them the server has not taken when the client closes. So
     * they go where the pump keeps the client's bytes itself.
     */

    n = r->header_in->last - r->header_in->pos;

    b = ngx_create_temp_buf(r->pool, ngx_max(n, NGX_HTTP_CFM_TUNNEL_BUFFER));
    if (b == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    b->last = ngx_cpymem(b->last, r->header_in->pos, n);
    r->header_in->pos = r->header_in->last;

    /*
     * A length, chunks or an "Expect" are the client's to settle with the
     * server: the headers go on, and nginx does not wait for a body.
     */

    r->headers_in.content_length_n = -1;
    r->headers_in.chunked = 0;
    r->headers_in.expect = NULL;

    ctx = ngx_pcalloc(r->pool, sizeof(ngx_http_cfm_tunnel_ctx_t));
    if (ctx == NULL) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    ngx_http_set_ctx(r, ctx, ngx_http_cfm_tunnel_module);

    if (ngx_http_upstream_create(r) != NGX_OK) {
        return NGX_HTTP_INTERNAL_SERVER_ERROR;
    }

    tlcf = ngx_http_get_module_loc_conf(r, ngx_http_cfm_tunnel_module);

    u = r->upstream;

    u->conf = &tlcf->upstream;
    u->from_client = *b;
#if (NGX_HTTP_SSL)
    u->ssl = (tlcf->upstream.ssl != NULL);
#endif

    u->create_request = ngx_http_cfm_tunnel_create_request;
    u->reinit_request = ngx_http_cfm_tunnel_reinit_request;
    u->process_header = ngx_http_cfm_tunnel_process_header;
    u->abort_request = ngx_http_cfm_tunnel_abort_request;
    u->finalize_request = ngx_http_cfm_tunnel_finalize_request;

    rc = ngx_http_read_client_request_body(r, ngx_http_upstream_init);

    if (rc >= NGX_HTTP_SPECIAL_RESPONSE) {
        return rc;
    }

    return NGX_DONE;
}


static ngx_uint_t
ngx_http_cfm_tunnel_is_ours(ngx_table_elt_t *h)
{
    ngx_str_t  *name;

    for (name = ngx_http_cfm_tunnel_ours; name->len; name++) {
        if (h->key.len == name->len
            && ngx_strncasecmp(h->key.data, name->data, name->len) == 0)
        {
            return 1;
        }
    }

    return 0;
}


static ngx_int_t
ngx_http_cfm_tunnel_create_request(ngx_http_request_t *r)
{
    size_t                           len;
    ngx_buf_t                       *b;
    ngx_str_t                        host, proto, *addr;
    ngx_uint_t                       i, pass;
    ngx_chain_t                     *cl;
    ngx_list_part_t                 *part;
    ngx_table_elt_t                 *h;
    ngx_http_cfm_tunnel_loc_conf_t  *tlcf;

    static const char  ours[] =
        "X-Real-IP: %V" CRLF
        "X-Forwarded-For: %V" CRLF
        "X-Forwarded-Host: %V" CRLF
        "X-Forwarded-Port: %V" CRLF
        "X-Forwarded-Proto: %V" CRLF
        "X-Forwarded-Server: %V" CRLF
        "CF-Connecting-IP: %V" CRLF
        "Connection: close" CRLF CRLF;

    tlcf = ngx_http_get_module_loc_conf(r, ngx_http_cfm_tunnel_module);

    addr = &r->connection->addr_text;
    host = r->headers_in.server;

#if (NGX_HTTP_SSL)
    if (r->connection->ssl) {
        ngx_str_set(&proto, "https");
    } else
#endif
    {
        ngx_str_set(&proto, "http");
    }

    len = 0;
    b = NULL;

    /* first how long it gets, then the text */

    for (pass = 0; pass < 2; pass++) {

        if (pass) {

            /*
             * It has to fit into the socket at once: process_header() below
             * says why, and looks whether it did.
             */

            if (len > NGX_HTTP_CFM_TUNNEL_REQUEST) {
                ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                              "[cfm_tunnel] a request of %uz bytes is too long",
                              len);
                return NGX_ERROR;
            }

            b = ngx_create_temp_buf(r->pool, len);
            if (b == NULL) {
                return NGX_ERROR;
            }

            b->last = ngx_cpymem(b->last, r->request_line.data,
                                 r->request_line.len);
            *b->last++ = CR; *b->last++ = LF;

        } else {
            len = r->request_line.len + 2 + sizeof(ours) + 3 * addr->len
                  + 2 * host.len + tlcf->port.len + proto.len;
        }

        part = &r->headers_in.headers.part;
        h = part->elts;

        for (i = 0; /* void */; i++) {

            if (i >= part->nelts) {
                if (part->next == NULL) {
                    break;
                }

                part = part->next;
                h = part->elts;
                i = 0;
            }

            if (ngx_http_cfm_tunnel_is_ours(&h[i])) {
                continue;
            }

            if (pass == 0) {
                len += h[i].key.len + 2 + h[i].value.len + 2;
                continue;
            }

            b->last = ngx_cpymem(b->last, h[i].key.data, h[i].key.len);
            *b->last++ = ':'; *b->last++ = ' ';
            b->last = ngx_cpymem(b->last, h[i].value.data, h[i].value.len);
            *b->last++ = CR; *b->last++ = LF;
        }
    }

    b->last = ngx_slprintf(b->last, b->end, ours, addr, addr, &host,
                           &tlcf->port, &proto, &host, addr);
    b->flush = 1;

    cl = ngx_alloc_chain_link(r->pool);
    if (cl == NULL) {
        return NGX_ERROR;
    }

    cl->buf = b;
    cl->next = NULL;

    r->upstream->request_bufs = cl;

    ngx_log_error(NGX_LOG_WARN, r->connection->log, 0,
                  "[cfm_tunnel] start: to port %V", &tlcf->port);

    return NGX_OK;
}


static ngx_int_t
ngx_http_cfm_tunnel_reinit_request(ngx_http_request_t *r)
{
    return NGX_OK;
}


static ngx_int_t
ngx_http_cfm_tunnel_process_header(ngx_http_request_t *r)
{
    ngx_http_upstream_t  *u;

    u = r->upstream;

    /*
     * Nothing was read (ignore_input): whatever comes from the server leads
     * here. Also while a part of the request is still to be sent (a session
     * ticket of TLS 1.3), and before any of it was (a server that speaks or
     * closes as soon as it is connected to). What is missing never would be
     * sent, and the client's own bytes would stand in its place: in the place
     * of our headers, which say who it is. nginx sets this one, and nothing
     * else does, when all of it went out.
     */

    if (!u->request_body_sent) {
        ngx_log_error(NGX_LOG_ERR, r->connection->log, 0,
                      "[cfm_tunnel] the server was there before the whole "
                      "request went out");
        return NGX_HTTP_UPSTREAM_INVALID_HEADER;
    }

    /* the status is for the log alone */

    u->headers_in.status_n = NGX_HTTP_OK;
    ngx_str_set(&u->headers_in.status_line, "200 OK");

    r->keepalive = 0;
    u->keepalive = 0;
    u->upgrade = 1;

    return NGX_OK;
}


/*
 * To the server. It may have said all it had to and closed, while the client
 * still has some of that to get and sends something itself: nginx's pump ends
 * at the first send that fails, and what it holds for the client is lost. So
 * none fails here. What the server does not take is nobody's, and the pump
 * goes on with what it can still read of the server's. But only while the
 * client takes it: each byte of the client's sets the pump's timers anew, and
 * one that only sends would keep a tunnel that leads nowhere.
 */

static ssize_t
ngx_http_cfm_tunnel_send(ngx_connection_t *c, u_char *buf, size_t size)
{
    ssize_t                     n;
    ngx_http_request_t         *r;
    ngx_http_cfm_tunnel_ctx_t  *ctx;

    r = c->data;
    ctx = ngx_http_get_module_ctx(r, ngx_http_cfm_tunnel_module);

    if (!ctx->deaf) {
        n = ctx->send(c, buf, size);

        if (n != NGX_ERROR) {
            return n;
        }

        ctx->deaf = 1;
        ctx->taken = r->connection->sent;
        ctx->at = ngx_current_msec;

        return size;
    }

    if (ctx->taken != r->connection->sent) {
        ctx->taken = r->connection->sent;
        ctx->at = ngx_current_msec;

    } else if (ngx_current_msec - ctx->at > r->upstream->conf->send_timeout) {
        r->connection->timedout = 1;
        return NGX_ERROR;
    }

    return size;
}


/* The answer's first bytes are the server's own, and its headers are in them. */

static ngx_int_t
ngx_http_cfm_tunnel_header_filter(ngx_http_request_t *r)
{
    ngx_connection_t           *pc;
    ngx_http_cfm_tunnel_ctx_t  *ctx;

    if (r == r->main
        && r->upstream
        && r->upstream->process_header == ngx_http_cfm_tunnel_process_header
        && r->upstream->upgrade
        && r->upstream->peer.connection)
    {
        ctx = ngx_http_get_module_ctx(r, ngx_http_cfm_tunnel_module);
        pc = r->upstream->peer.connection;

        ctx->send = pc->send;
        pc->send = ngx_http_cfm_tunnel_send;

        /*
         * The client's early bytes: where the server speaks first, the pump
         * begins with that, and would send them only with the next ones.
         */

        ngx_post_event(pc->write, &ngx_posted_events);

        r->header_sent = 1;
        return NGX_OK;
    }

    return ngx_http_next_header_filter(r);
}


static void
ngx_http_cfm_tunnel_abort_request(ngx_http_request_t *r)
{
    return;
}


static void
ngx_http_cfm_tunnel_finalize_request(ngx_http_request_t *r, ngx_int_t rc)
{
    off_t                 to, from;
    const char           *who;
    ngx_connection_t     *c, *pc;
    ngx_http_upstream_t  *u;

    u = r->upstream;
    c = r->connection;
    pc = u->peer.connection;

    to = pc ? pc->sent : 0;
    from = u->state ? u->state->bytes_received : 0;

    if (!u->upgrade) {
        who = "it did not begin";

    } else if (pc && pc->read->eof) {
        who = "cPanel's side ended it";

    } else if (c->read->eof) {
        who = "the client's side ended it";

    } else if (c->timedout || rc == NGX_HTTP_GATEWAY_TIME_OUT) {
        who = "nothing moved for too long";

    } else {
        who = "broken off";
    }

    ngx_log_error(NGX_LOG_WARN, c->log, 0,
                  "[cfm_tunnel] done: %s; %O bytes to cPanel, %O from it",
                  who, to, from);
}


static void *
ngx_http_cfm_tunnel_create_loc_conf(ngx_conf_t *cf)
{
    ngx_http_cfm_tunnel_loc_conf_t  *conf;

    /* (zero: no peer but the one, no local address, nothing kept) */

    conf = ngx_pcalloc(cf->pool, sizeof(ngx_http_cfm_tunnel_loc_conf_t));
    if (conf == NULL) {
        return NULL;
    }

    conf->upstream.connect_timeout = NGX_HTTP_CFM_TUNNEL_CONNECT;
    conf->upstream.send_timeout = NGX_HTTP_CFM_TUNNEL_SILENCE;
    conf->upstream.read_timeout = NGX_HTTP_CFM_TUNNEL_SILENCE;
    conf->upstream.buffer_size = NGX_HTTP_CFM_TUNNEL_BUFFER;
    conf->upstream.next_upstream = NGX_CONF_BITMASK_SET
                                   |NGX_HTTP_UPSTREAM_FT_OFF;
    conf->upstream.ignore_input = 1;

    ngx_str_set(&conf->upstream.module, "cfm_tunnel");

    return conf;
}


static char *
ngx_http_cfm_tunnel_merge_loc_conf(ngx_conf_t *cf, void *parent, void *child)
{
    ngx_http_cfm_tunnel_loc_conf_t  *prev = parent;
    ngx_http_cfm_tunnel_loc_conf_t  *conf = child;

    ngx_http_core_loc_conf_t  *clcf;

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

    if (conf->upstream.upstream == NULL) {

        /* an "if" in the location keeps its handler, with a conf of its own */

        if (!clcf->noname || prev->upstream.upstream == NULL) {
            return NGX_CONF_OK;
        }

        *conf = *prev;
    }

    /*
     * The core module's own are merged by now. The client may take as long as
     * the server. And the end: nginx's FIN goes out at once either way, but
     * with lingering_close off a byte of the client's that nobody read has the
     * kernel throw away what the client did not take yet. So has one that comes
     * after nginx stopped listening for it, which by default is soon: a client
     * with a slow disk takes its time over the last megabytes.
     */

    clcf->send_timeout = conf->upstream.send_timeout;
    clcf->lingering_close = NGX_HTTP_LINGERING_ALWAYS;
    clcf->lingering_timeout = NGX_HTTP_CFM_TUNNEL_LINGER;
    clcf->lingering_time = NGX_HTTP_CFM_TUNNEL_LINGERS;

    /* a length is the client's to settle with the server: no 413 of nginx's */

    clcf->client_max_body_size = 0;

    return NGX_CONF_OK;
}


static char *
ngx_http_cfm_tunnel(ngx_conf_t *cf, ngx_command_t *cmd, void *conf)
{
    ngx_http_cfm_tunnel_loc_conf_t  *tlcf = conf;

    ngx_str_t                 *value, s;
    ngx_url_t                  u;
    ngx_uint_t                 ssl;
    ngx_msec_t                 silence;
    struct sockaddr_in        *sin;
    ngx_http_core_loc_conf_t  *clcf;

    if (tlcf->upstream.upstream) {
        return "is duplicate";
    }

    value = cf->args->elts;

    ngx_memzero(&u, sizeof(ngx_url_t));

    if (ngx_strncasecmp(value[1].data, (u_char *) "https://", 8) == 0) {
        ssl = 1;
        u.url.data = value[1].data + 8;
        u.url.len = value[1].len - 8;

    } else if (ngx_strncasecmp(value[1].data, (u_char *) "http://", 7) == 0) {
        ssl = 0;
        u.url.data = value[1].data + 7;
        u.url.len = value[1].len - 7;

    } else {
        return "has no http:// or https://";
    }

    u.no_resolve = 1;

    tlcf->upstream.upstream = ngx_http_upstream_add(cf, &u, 0);
    if (tlcf->upstream.upstream == NULL) {
        return NGX_CONF_ERROR;
    }

    /* its certificate is not looked at, so it has to be this machine */

    if (u.naddrs != 1 || u.no_port || u.addrs[0].sockaddr->sa_family != AF_INET)
    {
        return "needs an address of 127.0.0.0/8 and a port";
    }

    sin = (struct sockaddr_in *) u.addrs[0].sockaddr;

    if ((ntohl(sin->sin_addr.s_addr) >> 24) != 127) {
        return "needs an address of 127.0.0.0/8 and a port";
    }

    tlcf->port = u.port_text;

    if (cf->args->nelts == 3) {

        if (ngx_strncmp(value[2].data, "timeout=", 8) != 0) {
            return "has an unknown parameter";
        }

        s.data = value[2].data + 8;
        s.len = value[2].len - 8;

        silence = ngx_parse_time(&s, 0);
        if (silence == (ngx_msec_t) NGX_ERROR || silence == 0) {
            return "has an invalid timeout";
        }

        tlcf->upstream.send_timeout = silence;
        tlcf->upstream.read_timeout = silence;
    }

    if (ssl) {
#if (NGX_HTTP_SSL)
        if (ngx_http_cfm_tunnel_ssl(cf, &tlcf->upstream) != NGX_OK) {
            return NGX_CONF_ERROR;
        }
#else
        return "needs nginx's TLS";
#endif
    }

    clcf = ngx_http_conf_get_module_loc_conf(cf, ngx_http_core_module);

    clcf->handler = ngx_http_cfm_tunnel_handler;

    return NGX_CONF_OK;
}


#if (NGX_HTTP_SSL)

static ngx_int_t
ngx_http_cfm_tunnel_ssl(ngx_conf_t *cf, ngx_http_upstream_conf_t *u)
{
    ngx_pool_cleanup_t  *cln;

    static ngx_str_t  ciphers = ngx_string("DEFAULT");

    u->ssl = ngx_pcalloc(cf->pool, sizeof(ngx_ssl_t));
    if (u->ssl == NULL) {
        return NGX_ERROR;
    }

    u->ssl->log = cf->log;

    if (ngx_ssl_create(u->ssl, NGX_SSL_TLSv1_2|NGX_SSL_TLSv1_3, NULL)
        != NGX_OK)
    {
        return NGX_ERROR;
    }

    cln = ngx_pool_cleanup_add(cf->pool, 0);
    if (cln == NULL) {
        ngx_ssl_cleanup_ctx(u->ssl);
        return NGX_ERROR;
    }

    cln->handler = ngx_ssl_cleanup_ctx;
    cln->data = u->ssl;

    if (ngx_ssl_ciphers(cf, u->ssl, &ciphers, 0) != NGX_OK) {
        return NGX_ERROR;
    }

    u->ssl_session_reuse = 0;

    return ngx_ssl_client_session_cache(cf, u->ssl, 0);
}

#endif


static ngx_int_t
ngx_http_cfm_tunnel_init(ngx_conf_t *cf)
{
    ngx_http_next_header_filter = ngx_http_top_header_filter;
    ngx_http_top_header_filter = ngx_http_cfm_tunnel_header_filter;

    return NGX_OK;
}
