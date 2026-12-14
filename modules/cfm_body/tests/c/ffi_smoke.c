/* Links the staticlib into a C program the way nginx would (-Wl,-E) and
 * feeds a body in two chunks. Exit 0 and the line on stdout, or fail. */
#define _GNU_SOURCE /* memmem */
#include <stdio.h>
#include <string.h>
#include "cfm_body.h"

int main(void) {
    const char *ct = "multipart/form-data; boundary=b";
    const char *a = "--b\r\nContent-Disposition: form-data; name=\"up\"; filename=\"x.jpg\"\r\n\r\n<?p";
    const char *b = "hp system($_GET[1]);\r\n--b--\r\n";
    unsigned char out[512];
    CfmBody *h = cfm_body_new((const unsigned char *)ct, strlen(ct));
    cfm_body_feed(h, (const unsigned char *)a, strlen(a));
    cfm_body_feed(h, (const unsigned char *)b, strlen(b));
    cfm_body_feed(NULL, NULL, 0);
    size_t n = cfm_body_finish(h, out, sizeof out);
    if (n == 0 || n > sizeof out) return 1;
    fwrite(out, 1, n, stdout);
    putchar('\n');
    cfm_body_free(NULL);
    cfm_body_free(cfm_body_new(NULL, 0));
    return memmem(out, n, "!php_tag+system", 15) ? 0 : 2;
}
