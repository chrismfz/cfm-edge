/*
 * What the Rust side must not read itself: the bindings have a request's
 * bit fields two bits off. nginx's own build compiles this, with the flags
 * and headers that the rest of nginx has (config).
 */

#include <ngx_config.h>
#include <ngx_core.h>
#include <ngx_http.h>

ngx_uint_t cfm_request_internal(ngx_http_request_t *r);

/* As the Lua's ngx.req.is_internal(). */
ngx_uint_t
cfm_request_internal(ngx_http_request_t *r)
{
    return r->internal;
}
