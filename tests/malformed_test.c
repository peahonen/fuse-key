/*
 * Stress the bounded header parser with deterministic truncations and mutations, checking
 * canonical reserialization.
 */
#include "fuse_key/format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); exit(1); } } while (0)
int main(void)
{
    /*
     * Start with a structurally valid synthetic header so each mutation has a known
     * baseline.
     */
    struct fk_header header={.count=1,.mode=0600,.sequence=1};
    header.recipients[0].size=256;
    unsigned char original[FK_HEADER_MAX], bytes[FK_HEADER_MAX], encoded[FK_HEADER_MAX];
    size_t length; CHECK(fk_header_encode(&header,original,sizeof(original),&length)==0);
    /* Reject every incomplete header prefix before the randomized cases. */
    for (size_t size=0;size<length;++size) CHECK(fk_header_decode(original,size,&header)!=0);
    /* Use a fixed seed to make all 10,000 malformed-input cases reproducible. */
    uint32_t random=1234567;
    for (size_t iteration=0;iteration<10000;++iteration) {
        /*
         * Reset each case, then flip one to eight bytes to explore combinations of damaged
         * fields.
         */
        memcpy(bytes,original,length);
        for (size_t j=0;j<1+iteration%8;++j) {
            random=random*1664525u+1013904223u; size_t index=random%length;
            random=random*1664525u+1013904223u; bytes[index]^=(unsigned char)(random>>24);
        }
        /*
         * Mix complete inputs with short buffers to exercise length checks as well as
         * field validation.
         */
        size_t size=iteration%3==0 ? iteration%(length+1) : length;
        /*
         * Some mutations remain structurally valid; accepted bytes must re-encode exactly,
         * without normalization or loss.
         */
        if (fk_header_decode(bytes,size,&header)==0) {
            size_t output; CHECK(fk_header_encode(&header,encoded,sizeof(encoded),&output)==0);
            CHECK(output==size && !memcmp(bytes,encoded,size));
        }
    }
    return 0;
}
