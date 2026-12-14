/* cfm_body: the C ABI of the streaming request-body scanner (src/ffi.rs). */
#ifndef CFM_BODY_H
#define CFM_BODY_H
#include <stddef.h>

typedef struct CfmBody CfmBody;

CfmBody *cfm_body_new(const unsigned char *ct, size_t ct_len);
void     cfm_body_feed(CfmBody *h, const unsigned char *data, size_t len);
size_t   cfm_body_finish(CfmBody *h, unsigned char *out, size_t cap);
void     cfm_body_free(CfmBody *h);

#endif
