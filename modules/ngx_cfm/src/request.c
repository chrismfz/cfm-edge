/*
 * What the Rust side must not read itself: the bindings have a request's
 * bit fields two bits off. nginx's own build compiles this, with the flags
 * and headers that the rest of nginx has (config).
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

ngx_uint_t cfm_request_internal(ngx_http_request_t *r);
ngx_int_t cfm_request_read_body(ngx_http_request_t *r,
    ngx_http_client_body_handler_pt read);

/* As the Lua's ngx.req.is_internal(). */
ngx_uint_t
cfm_request_internal(ngx_http_request_t *r)
{
    return r->internal;
}

/*
 * Reads the whole body as the Lua's ngx.req.read_body() does, bit for bit, so
 * that the site gets it the same way: in one buffer, or in a file that nginx
 * removes with the request. NGX_OK: it is there, and "read" was called;
 * NGX_AGAIN: "read" is called when it is, and the handler has to return; an
 * HTTP status: the request ends with it.
 */
ngx_int_t
cfm_request_read_body(ngx_http_request_t *r,
    ngx_http_client_body_handler_pt read)
{
    ngx_int_t  rc;

    r->request_body_in_single_buf = 1;
    r->request_body_in_persistent_file = 1;
    r->request_body_in_clean_file = 1;

    if (r->request_body_in_file_only) {
        r->request_body_file_log_level = 0;
    }

    rc = ngx_http_read_client_request_body(r, read);

    if (rc < NGX_HTTP_SPECIAL_RESPONSE) {
        /* its own count of the request: the phases go on with the one there is */
        r->main->count--;
    }

    return rc;
}
