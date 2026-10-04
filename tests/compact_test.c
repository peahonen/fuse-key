/*
 * Enforce exact v2 backing size and the test-only 5% bound while checking contents, inode
 * identity, and selective block rewrites.
 */
#include "fuse_key/filesystem.h"
#include "fuse_key/crypto.h"
#include "test_keys.h"
#include <fcntl.h>
#include <string.h>

/*
 * After each successful mutation, independently calculate storage size and compare the
 * entire plaintext with the model.
 */
static void verify(struct fk_handle *h, int fd, const unsigned char *expected,
                   size_t size, size_t header_size, size_t threshold, ino_t inode)
{
    struct stat st;
    /*
     * The inode must remain stable: compaction cannot replace backing files and invalidate
     * shared descriptors.
     */
    CHECK(fstat(fd,&st)==0 && st.st_ino==inode);
    CHECK((uint64_t)st.st_size==(uint64_t)size+header_size+
          44u*((size+65535u)/65536u)+40u);
    /*
     * Apply the overhead policy only above the test threshold; production must also accept
     * tiny files.
     */
    if (size>threshold) CHECK((uint64_t)st.st_size*100u<=(uint64_t)size*105u);
    unsigned char *output=malloc(size ? size : 1); CHECK(output);
    CHECK(fk_fs_read(h,output,size,0)==(ssize_t)size && !memcmp(output,expected,size));
    free(output);
}

static void run(const struct test_keys *keys, size_t count)
{
    /* Repeat the same mutation sequence in isolated roots for different recipient counts. */
    char root[]="/tmp/fk-compact-XXXXXX"; CHECK(mkdtemp(root));
    struct fk_config c={.backing=root,.writable=1,.public_count=count,.private_key=keys[0].priv};
    for (size_t i=0;i<count;++i) c.public_keys[i]=keys[i].pub;
    struct fk_fs *fs; struct fk_handle *h;
    CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_create(fs,"/file",0600,O_RDWR,&h)==0);
    char path[256]; snprintf(path,sizeof(path),"%s/file.enc",root);
    int fd=open(path,O_RDONLY); CHECK(fd>=0);
    /* Read the actual header length, since recipient wrapping changes fixed overhead. */
    unsigned char prefix[80]; CHECK(pread(fd,prefix,80,0)==80);
    size_t header_size; CHECK(fk_header_length(prefix,&header_size)==0);
    /*
     * Budget 5% overhead for one/two RSA-2048 recipients or a larger recipient header;
     * sizes are bytes.
     */
    size_t threshold=count<=2 ? 20000u : 21u*(header_size+84u);
    if (threshold<20000u) threshold=20000u;
    size_t capacity=threshold+4u*FK_BLOCK_SIZE;
    unsigned char *expected=calloc(capacity,1); CHECK(expected);
    struct stat st; CHECK(fstat(fd,&st)==0); ino_t inode=st.st_ino;
    /* Empty creation must already occupy exactly one header plus one trailer. */
    verify(h,fd,expected,0,header_size,threshold,inode);
    /*
     * Probe the threshold and both sides of block boundaries to catch padding and block-
     * count mistakes.
     */
    size_t sizes[]={1,threshold,threshold+1,FK_BLOCK_SIZE-1,FK_BLOCK_SIZE,
                    FK_BLOCK_SIZE+1,2u*FK_BLOCK_SIZE-1,2u*FK_BLOCK_SIZE,
                    2u*FK_BLOCK_SIZE+1,3u*FK_BLOCK_SIZE+29};
    size_t current=0;
    for (size_t j=0;j<sizeof(sizes)/sizeof(*sizes);++j) {
        size_t size=sizes[j];
        /*
         * Vary the plaintext pattern between cases so stale ciphertext cannot masquerade
         * as a successful write.
         */
        for (size_t i=0;i<size;++i) expected[i]=(unsigned char)(i*17u+j);
        CHECK(fk_fs_write(h,expected,size,0)==(ssize_t)size);
        current=size>current ? size : current;
        verify(h,fd,expected,current,header_size,threshold,inode);
        /* Explicit shrink as well as write, including maximum recipient headers. */
        CHECK(fk_fs_truncate(fs,"/file",(off_t)size,h)==0); current=size;
        verify(h,fd,expected,current,header_size,threshold,inode);
    }
    /*
     * Save one affected and one unrelated full record for byte-for-byte comparison after
     * small overwrites.
     */
    unsigned char before[FK_BLOCK_RECORD], after[FK_BLOCK_RECORD], rewritten[FK_BLOCK_RECORD];
    CHECK(pread(fd,before,sizeof(before),(off_t)(header_size+FK_BLOCK_RECORD))==(ssize_t)sizeof(before));
    CHECK(pread(fd,rewritten,sizeof(rewritten),(off_t)header_size)==(ssize_t)sizeof(rewritten));
    /* Repeated one-byte writes must keep exact file size and preserve the unrelated record. */
    for (size_t i=0;i<30;++i) {
        expected[7]=(unsigned char)i;
        CHECK(fk_fs_write(h,expected+7,1,7)==1);
        verify(h,fd,expected,current,header_size,threshold,inode);
        CHECK(pread(fd,after,sizeof(after),(off_t)(header_size+FK_BLOCK_RECORD))==(ssize_t)sizeof(after));
        CHECK(!memcmp(before,after,sizeof(before)));
        CHECK(pread(fd,after,sizeof(after),(off_t)header_size)==(ssize_t)sizeof(after));
        /*
         * Nonce bytes begin at record offset 16; every rewrite needs fresh randomness even
         * if the size stays fixed.
         */
        CHECK(memcmp(rewritten+16,after+16,12)); memcpy(rewritten,after,sizeof(after));
    }
    /*
     * Mode and timestamp updates must change metadata without rewriting either saved
     * content record.
     */
    CHECK(fk_fs_chmod(fs,"/file",0640)==0);
    verify(h,fd,expected,current,header_size,threshold,inode);
    struct timespec times[2]={{.tv_nsec=UTIME_OMIT},{.tv_sec=123,.tv_nsec=456}};
    CHECK(fk_fs_utimens(fs,"/file",times)==0);
    verify(h,fd,expected,current,header_size,threshold,inode);
    CHECK(pread(fd,after,sizeof(after),(off_t)header_size)==(ssize_t)sizeof(after));
    CHECK(!memcmp(after,rewritten,sizeof(after)));
    CHECK(pread(fd,after,sizeof(after),(off_t)(header_size+FK_BLOCK_RECORD))==(ssize_t)sizeof(after));
    CHECK(!memcmp(before,after,sizeof(before)));
    /*
     * A write crossing a block boundary must update both affected blocks without
     * disturbing other plaintext.
     */
    CHECK(fk_fs_write(h,"crossing",8,FK_BLOCK_SIZE-3)==8);
    memcpy(expected+FK_BLOCK_SIZE-3,"crossing",8);
    verify(h,fd,expected,current,header_size,threshold,inode);
    /* Shrink, then append incrementally across the partial final block. */
    CHECK(fk_fs_truncate(fs,"/file",FK_BLOCK_SIZE-2,h)==0); current=FK_BLOCK_SIZE-2;
    verify(h,fd,expected,current,header_size,threshold,inode);
    for (size_t i=0;i<12;++i) {
        expected[current]=(unsigned char)i;
        CHECK(fk_fs_write(h,expected+current,1,(off_t)current)==1); ++current;
        verify(h,fd,expected,current,header_size,threshold,inode);
    }
    /*
     * Seek across several blocks and compare against explicit zeros to verify gap
     * materialization and compact extension.
     */
    size_t offset=3u*FK_BLOCK_SIZE+5;
    memset(expected+current,0,offset-current); memcpy(expected+offset,"gap",3);
    CHECK(fk_fs_write(h,"gap",3,(off_t)offset)==3); current=offset+3;
    verify(h,fd,expected,current,header_size,threshold,inode);
    /*
     * Shrink to a short first block, then extend beyond the threshold; discarded data must
     * not reappear.
     */
    CHECK(fk_fs_truncate(fs,"/file",23,h)==0); current=23;
    verify(h,fd,expected,current,header_size,threshold,inode);
    CHECK(fk_fs_truncate(fs,"/file",(off_t)(threshold+1),h)==0);
    memset(expected+current,0,threshold+1-current); current=threshold+1;
    verify(h,fd,expected,current,header_size,threshold,inode);
    /*
     * Closing the last handle discards the FEK; reopen must unwrap it and validate the
     * same persisted contents.
     */
    fk_fs_release(h); CHECK(fk_fs_open(fs,"/file",O_RDWR,&h)==0);
    verify(h,fd,expected,current,header_size,threshold,inode);
    fk_fs_release(h); fk_fs_destroy(fs);
    /* All recipients can independently read the compact file. */
    c.writable=0; c.public_count=0;
    for (size_t i=0;i<count;++i) {
        c.private_key=keys[i].priv;
        CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_open(fs,"/file",O_RDONLY,&h)==0);
        verify(h,fd,expected,current,header_size,threshold,inode);
        fk_fs_release(h); fk_fs_destroy(fs);
    }
    /*
     * Remove per-run buffers, descriptors, and encrypted files before the next recipient
     * configuration.
     */
    free(expected); close(fd); CHECK(unlink(path)==0 && rmdir(root)==0);
}
int main(void)
{
    /*
     * Use distinct RSA recipients, including the maximum count, to cover variable header
     * sizes and independent unwrapping.
     */
    struct test_keys keys[16];
    for (size_t i=0;i<16;++i) test_keys_make(&keys[i]);
    run(keys,1); run(keys,2); run(keys,16);
    /*
     * Delete generated private/public keys so the regression leaves no cryptographic
     * fixtures behind.
     */
    for (size_t i=0;i<16;++i) test_keys_remove(&keys[i]);
    return 0;
}
