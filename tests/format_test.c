/*
 * Check compact-size helpers and v2 header serialization against the structural fixture
 * and malformed inputs.
 */
#include "fuse_key/format.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); exit(1); } } while (0)
int main(void)
{
    /*
     * Cover empty files, a one-byte final block, and the maximum supported size without
     * allocating file contents.
     */
    CHECK(fk_record_length(0,0)==0 && fk_block_length(0,0)==0);
    CHECK(fk_backing_size(0,404)==444);
    CHECK(fk_block_length(FK_BLOCK_SIZE+1,0)==FK_BLOCK_SIZE);
    CHECK(fk_record_length(FK_BLOCK_SIZE+1,1)==45);
    CHECK(fk_backing_size(FK_FILE_MAX,FK_HEADER_MAX)==
          FK_FILE_MAX+FK_HEADER_MAX+44u*fk_block_count(FK_FILE_MAX)+40u);
    /*
     * Construct the fixture header with deterministic UUID and recipient ID, not real
     * cryptographic material.
     */
    unsigned char bytes[FK_HEADER_MAX]; struct fk_header h={.mode=0600,.count=1,.sequence=1}, decoded;
    h.recipients[0].size=256; for (int i=0;i<16;++i) h.uuid[i]=(unsigned char)i;
    for (int i=0;i<32;++i) h.recipients[0].id[i]=(unsigned char)i;
    size_t n; CHECK(fk_header_encode(&h,bytes,sizeof(bytes),&n)==0 && n==404);
    /*
     * Compare every serialized byte with the independent fixture to catch layout or endian
     * changes.
     */
    FILE *f=fopen(FK_FIXTURE,"r"); CHECK(f);
    for (size_t i=0;i<n;++i) { unsigned int x; CHECK(fscanf(f,"%2x",&x)==1 && bytes[i]==x); } fclose(f);
    /* Decoding must reproduce all fields; every shorter prefix must be rejected. */
    CHECK(fk_header_decode(bytes,n,&decoded)==0 && !memcmp(&h,&decoded,sizeof(h)));
    for (size_t i=0;i<n;++i) CHECK(fk_header_decode(bytes,i,&decoded)<0);
    /* Reject an unsupported version and the obsolete v1 magic/version combination. */
    bytes[8]=1; CHECK(fk_header_decode(bytes,n,&decoded)<0); bytes[8]=0;
    bytes[7]='1'; fk_put32(bytes+8,1); CHECK(fk_header_decode(bytes,n,&decoded)<0);
    bytes[7]='2'; fk_put32(bytes+8,2);
    /* Reserved bytes and unbounded wrapped-key lengths must not pass structural validation. */
    bytes[76]=1; CHECK(fk_header_decode(bytes,n,&decoded)<0); bytes[76]=0;
    fk_put32(bytes+112,UINT32_MAX); CHECK(fk_header_decode(bytes,n,&decoded)<0);
    /*
     * Encoding must enforce the plaintext size limit rather than produce an unreadable
     * header.
     */
    h.size=FK_FILE_MAX+1; CHECK(fk_header_encode(&h,bytes,sizeof(bytes),&n)<0);
    /* Signed negative timestamps must survive big endian encode/decode unchanged. */
    h.size=1; h.mtime_sec=-1; CHECK(fk_header_encode(&h,bytes,sizeof(bytes),&n)==0);
    CHECK(fk_header_decode(bytes,n,&decoded)==0 && decoded.mtime_sec==-1 && decoded.size==1);
    /*
     * Exercise deterministic single-byte mutations for parser robustness; acceptance is
     * not authentication.
     */
    for (int i=0;i<5000;++i) { size_t at=(size_t)i%n; unsigned char old=bytes[at]; bytes[at]^=(unsigned char)i; (void)fk_header_decode(bytes,n,&decoded); bytes[at]=old; }
    return 0;
}
