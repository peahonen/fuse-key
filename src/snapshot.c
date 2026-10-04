#include "snapshot.h"
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

int fk_snapshot_write_exact(int fd, const void *data, size_t size, uint64_t offset)
{
    const unsigned char *p=data;
    while (size) {
        ssize_t n=pwrite(fd,p,size,(off_t)offset);
        if (n<0) { if (errno==EINTR) continue; return -errno; }
        if (!n) return -EIO;
        p+=(size_t)n; size-=(size_t)n; offset+=(uint64_t)n;
    }
    return 0;
}

int fk_snapshot_read_exact(int fd, void *data, size_t size, uint64_t offset)
{
    unsigned char *p=data;
    while (size) {
        ssize_t n=pread(fd,p,size,(off_t)offset);
        if (n<0) { if (errno==EINTR) continue; return -errno; }
        if (!n) return -EIO;
        p+=(size_t)n; size-=(size_t)n; offset+=(uint64_t)n;
    }
    return 0;
}

int fk_snapshot_read_block(struct fk_node *n, uint64_t index, unsigned char *plain)
{
    if (n->failed) return -EIO;
    unsigned char record[FK_BLOCK_RECORD];
    int result=fk_snapshot_read_exact(n->fd,record,fk_record_length(n->header.size,index),
                                      n->data_offset+index*FK_BLOCK_RECORD);
    if (!result) result=fk_block_decrypt(&n->header,n->fek,index,record,plain);
    return result ? -EIO : 0;
}

int fk_snapshot_update(struct fk_node *n, struct fk_header *next, const void *data,
                       size_t size, uint64_t offset)
{
    if (n->failed) return -EIO;
    if (n->header.sequence==UINT64_MAX) return -EOVERFLOW;
    next->sequence=n->header.sequence+1;
    int result=fk_header_sign(next,n->fek);
    unsigned char header[FK_HEADER_MAX], record[FK_BLOCK_RECORD], plain[FK_BLOCK_SIZE];
    size_t length=0;
    if (!result) result=fk_header_encode(next,header,sizeof(header),&length);
    if (result) return result;
    /* Recipients are immutable, so block offsets never move. */
    if (length!=n->data_offset) return -EINVAL;
    uint64_t first=fk_block_count(next->size), limit=first;
    if (size) { first=offset/FK_BLOCK_SIZE; limit=(offset+size-1)/FK_BLOCK_SIZE+1; }
    if (next->size!=n->header.size) {
        uint64_t boundary=(next->size<n->header.size ? next->size : n->header.size)/FK_BLOCK_SIZE;
        if (boundary<first) first=boundary;
        limit=fk_block_count(next->size);
    }
    int touched=0;
    for (uint64_t i=first;!result && i<limit;++i) {
        uint64_t base=i*FK_BLOCK_SIZE;
        uint64_t lo=offset>base ? offset : base;
        uint64_t hi=offset+size<base+FK_BLOCK_SIZE ? offset+size : base+FK_BLOCK_SIZE;
        size_t old_length=fk_block_length(n->header.size,i);
        size_t new_length=fk_block_length(next->size,i);
        if (!(size && hi>lo) && old_length==new_length) continue;
        memset(plain,0,sizeof(plain));
        if (old_length) result=fk_snapshot_read_block(n,i,plain);
        if (result) break;
        if (size && hi>lo) memcpy(plain+(size_t)(lo-base),
            (const unsigned char *)data+(size_t)(lo-offset),(size_t)(hi-lo));
        result=fk_block_encrypt(next,n->fek,i,plain,record);
        if (!result) {
            touched=1;
            result=fk_snapshot_write_exact(n->fd,record,fk_record_length(next->size,i),
                                           length+i*FK_BLOCK_RECORD);
        }
    }
    OPENSSL_cleanse(plain,sizeof(plain));
    unsigned char trailer[40]; memcpy(trailer,"FKCOMMIT",8);
    uint64_t end=fk_backing_size(next->size,length);
    if (!result) result=fk_commit_mac(next,n->fek,trailer+8);
    if (!result) {
        touched=1;
        result=fk_snapshot_write_exact(n->fd,header,length,0);
    }
    if (!result) result=fk_snapshot_write_exact(n->fd,trailer,sizeof(trailer),end-40);
    if (!result && ftruncate(n->fd,(off_t)end)<0) result=-errno;
    if (!result && fsync(n->fd)<0) result=-errno;
    if (result) {
        if (touched) n->failed=1;
        return result;
    }
    n->header=*next; n->end=end;
    return 0;
}

int fk_snapshot_load_node(const struct fk_key *key, int fd, struct fk_node *n)
{
    struct stat st;
    if (fstat(fd,&st)<0) return -errno;
    if (st.st_size<80) return -EIO;
    unsigned char bytes[FK_HEADER_MAX], trailer[40], mac[32];
    if (fk_snapshot_read_exact(fd,bytes,80,0)) return -EIO;
    size_t length;
    if (fk_header_length(bytes,&length) ||
        fk_snapshot_read_exact(fd,bytes,length,0) ||
        fk_header_decode(bytes,length,&n->header)) return -EIO;
    uint64_t end=fk_backing_size(n->header.size,length);
    if (end!=(uint64_t)st.st_size ||
        fk_snapshot_read_exact(fd,trailer,40,end-40) || memcmp(trailer,"FKCOMMIT",8)) return -EIO;
    int result=fk_fek_unwrap(&n->header,key,n->fek);
    if (result && result!=-ENOKEY) return -EIO;
    if (!result && (fk_header_verify(&n->header,n->fek) ||
        fk_commit_mac(&n->header,n->fek,mac) || CRYPTO_memcmp(mac,trailer+8,32))) return -EIO;
    n->data_offset=length; n->end=end;
    n->dev=st.st_dev; n->ino=st.st_ino;
    return result;
}
