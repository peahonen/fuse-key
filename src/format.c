#include "fuse_key/format.h"
#include <errno.h>
#include <string.h>
void fk_put32(unsigned char *p, uint32_t n) { for (int i=3;i>=0;--i) { p[i]=(unsigned char)n; n>>=8; } }
void fk_put64(unsigned char *p, uint64_t n) { for (int i=7;i>=0;--i) { p[i]=(unsigned char)n; n>>=8; } }
uint32_t fk_get32(const unsigned char *p) { uint32_t n=0; for (int i=0;i<4;++i) n=(n<<8)|p[i]; return n; }
uint64_t fk_get64(const unsigned char *p) { uint64_t n=0; for (int i=0;i<8;++i) n=(n<<8)|p[i]; return n; }
uint64_t fk_block_count(uint64_t size) { return size/FK_BLOCK_SIZE + (size%FK_BLOCK_SIZE!=0); }
size_t fk_block_length(uint64_t size, uint64_t index)
{
    if (index>=fk_block_count(size)) return 0;
    uint64_t remaining=size-index*FK_BLOCK_SIZE;
    return remaining<FK_BLOCK_SIZE ? (size_t)remaining : FK_BLOCK_SIZE;
}
size_t fk_record_length(uint64_t size, uint64_t index)
{ size_t length=fk_block_length(size,index); return length ? length+44u : 0; }
uint64_t fk_backing_size(uint64_t size, size_t header_size)
{ return size+(uint64_t)header_size+44u*fk_block_count(size)+40u; }
static int validate(const struct fk_header *h)
{
    if (!h || !h->count || h->count>16 || h->size>FK_FILE_MAX || !h->sequence ||
        (h->mode & ~0777u) || h->mtime_nsec>=1000000000u) return -EINVAL;
    for (uint32_t i=0;i<h->count;++i) {
        if (h->recipients[i].size<256 || h->recipients[i].size>1024) return -EINVAL;
        for (uint32_t j=0;j<i;++j) if (!memcmp(h->recipients[i].id,h->recipients[j].id,32)) return -EINVAL;
    }
    return 0;
}
int fk_header_length(const unsigned char p[80], size_t *size)
{
    if (!p || !size) return -EINVAL;
    if (memcmp(p,"FKEYS002",8)) return -EBADMSG;
    if (fk_get32(p+8)!=2) return -EPROTONOSUPPORT;
    uint32_t n=fk_get32(p+12);
    if (n<404 || n>FK_HEADER_MAX) return -EBADMSG;
    *size=n; return 0;
}
int fk_header_encode(const struct fk_header *h, unsigned char *out, size_t cap, size_t *size)
{
    int result=validate(h); if (result) return result;
    if (!out || !size) return -EINVAL;
    size_t n=112;
    for (uint32_t i=0;i<h->count;++i) n+=36+h->recipients[i].size;
    if (cap<n) return -ENOSPC;
    memset(out,0,n); memcpy(out,"FKEYS002",8); fk_put32(out+8,2); fk_put32(out+12,(uint32_t)n);
    memcpy(out+16,h->uuid,16); fk_put64(out+32,h->size); fk_put32(out+40,h->mode);
    fk_put64(out+44,(uint64_t)h->mtime_sec); fk_put32(out+52,h->mtime_nsec); fk_put32(out+56,h->count);
    fk_put64(out+60,h->sequence); fk_put64(out+68,fk_block_count(h->size));
    size_t offset=80;
    for (uint32_t i=0;i<h->count;++i) {
        const struct fk_recipient *r=&h->recipients[i]; memcpy(out+offset,r->id,32);
        fk_put32(out+offset+32,r->size); memcpy(out+offset+36,r->wrapped,r->size); offset+=36+r->size;
    }
    memcpy(out+offset,h->mac,32); *size=n; return 0;
}
int fk_header_decode(const unsigned char *data, size_t size, struct fk_header *h)
{
    if (!data || !h) return -EINVAL;
    if (size<80) return -EBADMSG;
    size_t n; int result=fk_header_length(data,&n); if (result) return result;
    if (size!=n || fk_get32(data+76)) return -EBADMSG;
    struct fk_header parsed; memset(&parsed,0,sizeof(parsed));
    memcpy(parsed.uuid,data+16,16); parsed.size=fk_get64(data+32); parsed.mode=fk_get32(data+40);
    uint64_t seconds=fk_get64(data+44);
    parsed.mtime_sec=seconds<=INT64_MAX ? (int64_t)seconds : -1-(int64_t)(UINT64_MAX-seconds);
    parsed.mtime_nsec=fk_get32(data+52); parsed.count=fk_get32(data+56); parsed.sequence=fk_get64(data+60);
    if (!parsed.count || parsed.count>16 || parsed.size>FK_FILE_MAX || fk_get64(data+68)!=fk_block_count(parsed.size)) return -EBADMSG;
    size_t offset=80;
    for (uint32_t i=0;i<parsed.count;++i) {
        if (offset>n-32 || n-32-offset<36) return -EBADMSG;
        struct fk_recipient *r=&parsed.recipients[i]; memcpy(r->id,data+offset,32); r->size=fk_get32(data+offset+32);
        if (r->size<256 || r->size>1024 || r->size>n-32-offset-36) return -EBADMSG;
        memcpy(r->wrapped,data+offset+36,r->size); offset+=36+r->size;
    }
    if (offset!=n-32 || validate(&parsed)) return -EBADMSG;
    memcpy(parsed.mac,data+offset,32); *h=parsed; return 0;
}
