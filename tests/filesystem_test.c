/*
 * Exercise encrypted core I/O, shared FEK lifetime, access modes, gaps, and all-or-nothing
 * authenticated reads.
 */
#include "fuse_key/filesystem.h"
#include "fuse_key/crypto.h"
#include "test_keys.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
int main(void)
{
    /*
     * Create a write-mode filesystem with public keys only, so later reopening depends on
     * FEK lifetime.
     */
    struct test_keys keys; test_keys_make(&keys);
    char root[]="/tmp/fk-fs-XXXXXX"; CHECK(mkdtemp(root));
    struct fk_config c={.backing=root,.writable=1,.public_count=1}; c.public_keys[0]=keys.pub;
    struct fk_fs *fs; CHECK(fk_fs_init(&c,&fs)==0); struct fk_handle *h,*other;
    /*
     * Creation succeeds once; collisions and nonexistent parent directories return their
     * specific errors.
     */
    CHECK(fk_fs_create(fs,"/file",0600,O_RDWR,&h)==0);
    CHECK(fk_fs_create(fs,"/file",0600,O_RDWR,&other)==-EEXIST);
    CHECK(fk_fs_create(fs,"/missing/file",0600,O_RDWR,&other)==-ENOENT);
    /*
     * Inspect backing bytes with a separate private key to prove empty creation persisted
     * a signed, wrapped FEK.
     */
    struct fk_backing b; CHECK(fk_backing_init(&b,root)==0);
    int fd=fk_backing_file(&b,"/file",O_RDONLY,0); CHECK(fd>=0);
    unsigned char bytes[404],fek[32]; CHECK(read(fd,bytes,404)==404);
    struct fk_header header; CHECK(fk_header_decode(bytes,sizeof(bytes),&header)==0 && header.size==0);
    struct fk_key private; CHECK(fk_key_load(keys.priv,1,&private)==0);
    CHECK(fk_fek_unwrap(&header,&private,fek)==0 && fk_header_verify(&header,fek)==0);
    /*
     * Append a deterministic pattern across one full block and a partial final block, then
     * compare all plaintext.
     */
    unsigned char input[FK_BLOCK_SIZE+23], output[sizeof(input)];
    for (size_t i=0;i<sizeof(input);++i) input[i]=(unsigned char)i;
    CHECK(fk_fs_write(h,input,100,0)==100);
    CHECK(fk_fs_write(h,input+100,sizeof(input)-100,100)==(ssize_t)(sizeof(input)-100));
    CHECK(fk_fs_read(h,output,sizeof(output),0)==(ssize_t)sizeof(output));
    CHECK(!memcmp(input,output,sizeof(input)));
    /* Independently decode/decrypt the current compact file from its backing bytes. */
    CHECK(pread(fd,bytes,404,0)==404);
    CHECK(fk_header_decode(bytes,sizeof(bytes),&header)==0 && header.size==sizeof(input));
    unsigned char record[FK_BLOCK_RECORD], block[FK_BLOCK_SIZE];
    CHECK(pread(fd,record,sizeof(record),404)==(ssize_t)sizeof(record));
    CHECK(fk_block_decrypt(&header,fek,0,record,block)==0 && !memcmp(block,input,FK_BLOCK_SIZE));
    /*
     * A small overwrite spanning two blocks must preserve every byte outside the written
     * range.
     */
    CHECK(fk_fs_write(h,"boundary",8,FK_BLOCK_SIZE-3)==8);
    memcpy(input+FK_BLOCK_SIZE-3,"boundary",8);
    CHECK(fk_fs_read(h,output,sizeof(output),0)==(ssize_t)sizeof(output) && !memcmp(input,output,sizeof(input)));
    /* Seeking past EOF must synthesize zero plaintext rather than expose stale backing data. */
    CHECK(fk_fs_write(h,"gap",3,2*FK_BLOCK_SIZE+7)==3);
    unsigned char gap[FK_BLOCK_SIZE]; memset(gap,1,sizeof(gap));
    CHECK(fk_fs_read(h,gap,100,FK_BLOCK_SIZE+23)==100);
    for (size_t i=0;i<100;++i) CHECK(gap[i]==0);
    /* Reject writes beyond the format limit and negative offsets before mutation. */
    CHECK(fk_fs_write(h,"x",1,(off_t)FK_FILE_MAX)==-EFBIG);
    CHECK(fk_fs_write(h,"x",1,-1)==-EINVAL);
    fk_key_clear(&private); OPENSSL_cleanse(fek,32); close(fd);
    /*
     * Concurrent handles share the updated bytes and keep the FEK alive when one handle
     * closes.
     */
    CHECK(fk_fs_open(fs,"/file",O_RDWR,&other)==0);
    CHECK(fk_fs_write(other,"shared",6,0)==6);
    CHECK(fk_fs_read(h,output,6,0)==6 && !memcmp(output,"shared",6));
    fk_fs_release(h);
    CHECK(fk_fs_read(other,output,6,0)==6 && !memcmp(output,"shared",6));
    fk_fs_release(other);
    /*
     * After the last handle closes, public keys alone cannot reopen; stat removes visible
     * read permissions.
     */
    CHECK(fk_fs_open(fs,"/file",O_RDONLY,&h)==-ENOKEY);
    struct stat attributes; CHECK(fk_fs_stat(fs,"/file",&attributes)==0 && !(attributes.st_mode&0444));
    fk_fs_destroy(fs);
    /*
     * A matching private key permits persisted reads in read mode while creation and
     * writable opens return EROFS.
     */
    c.writable=0; c.public_count=0; c.private_key=keys.priv; CHECK(fk_fs_init(&c,&fs)==0);
    CHECK(fk_fs_create(fs,"/denied",0600,O_RDWR,&h)==-EROFS);
    CHECK(fk_fs_open(fs,"/file",O_RDWR,&h)==-EROFS);
    CHECK(fk_fs_open(fs,"/file",O_RDONLY,&h)==0);
    CHECK(fk_fs_read(h,output,6,0)==6 && !memcmp(output,"shared",6));
    CHECK(fk_fs_read(h,output,20,2*FK_BLOCK_SIZE+7)==3 && !memcmp(output,"gap",3));
    fk_fs_release(h); fk_fs_destroy(fs);
    /*
     * An unrelated private key must not gain access and must also remove advertised read
     * permissions.
     */
    struct test_keys unmatched; test_keys_make(&unmatched); c.private_key=unmatched.priv;
    CHECK(fk_fs_init(&c,&fs)==0);
    CHECK(fk_fs_open(fs,"/file",O_RDONLY,&h)==-ENOKEY);
    CHECK(fk_fs_stat(fs,"/file",&attributes)==0 && !(attributes.st_mode&0444));
    fk_fs_destroy(fs); test_keys_remove(&unmatched);
    /*
     * Restore the matching key, then corrupt the final block tag while leaving the
     * header/trailer valid.
     */
    c.private_key=keys.priv; CHECK(fk_fs_init(&c,&fs)==0);
    fd=fk_backing_file(&b,"/file",O_RDWR,0); CHECK(fd>=0);
    struct stat disk; CHECK(fstat(fd,&disk)==0);
    unsigned char corrupted=0xff;
    CHECK(pwrite(fd,&corrupted,1,disk.st_size-41)==1); close(fd);
    CHECK(fk_fs_open(fs,"/file",O_RDONLY,&h)==0);
    /*
     * Open checks metadata, while the damaged block fails on read without changing any
     * output byte.
     */
    memset(output,0xaa,sizeof(output)); CHECK(fk_fs_read(h,output,10,2*FK_BLOCK_SIZE)==-EIO);
    for (size_t i=0;i<sizeof(output);++i) CHECK(output[i]==0xaa);
    /*
     * A read spanning valid earlier blocks and the damaged final block must expose none of
     * the earlier plaintext.
     */
    size_t corrupt_size=2*FK_BLOCK_SIZE+10;
    unsigned char *whole=malloc(corrupt_size); CHECK(whole); memset(whole,0xaa,corrupt_size);
    CHECK(fk_fs_read(h,whole,corrupt_size,0)==-EIO);
    for (size_t i=0;i<corrupt_size;++i) CHECK(whole[i]==0xaa);
    free(whole);
    fk_fs_release(h); fk_fs_destroy(fs);
    /* Release all handles, descriptors, and generated backing/key fixtures. */
    CHECK(unlinkat(b.fd,"file.enc",0)==0); fk_backing_close(&b); CHECK(rmdir(root)==0);
    test_keys_remove(&keys); return 0;
}
