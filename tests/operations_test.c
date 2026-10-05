/*
 * Verify metadata persistence, truncation zero-fill, namespace errors, and live handles
 * across rename, replacement, and unlink.
 */

#include "fuse_key/filesystem.h"
#include "test_keys.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
int main(void)
{
    /*
     * Initialize a writable filesystem with a private key so persisted files can be
     * reopened after destruction.
     */
    struct test_keys keys; test_keys_make(&keys);
    char root[]="/tmp/fk-ops-XXXXXX"; CHECK(mkdtemp(root));
    struct fk_config c={.backing=root,.writable=1,.public_count=1,.private_key=keys.priv,
                        .power_loss_protection=1};
    c.public_keys[0]=keys.pub;
    struct fk_fs *fs; CHECK(fk_fs_init(&c,&fs)==0);
    /*
     * Build nested directories and a file, then reject a directory/file visible-name
     * collision.
     */
    CHECK(fk_fs_mkdir(fs,"/nested",0700)==0);
    CHECK(fk_fs_mkdir(fs,"/nested/sub",0700)==0);
    struct fk_handle *h,*truncated; CHECK(fk_fs_create(fs,"/nested/sub/file",0640,O_RDWR,&h)==0);
    CHECK(fk_fs_write(h,"metadata",8,0)==8);
    CHECK(fk_fs_mkdir(fs,"/nested/sub/file",0700)==-EEXIST);
    /*
     * Stat must expose plaintext size and mode; chmod/mtime updates must preserve file
     * contents.
     */
    struct stat st; CHECK(fk_fs_stat(fs,"/nested/sub/file",&st)==0 && st.st_size==8 && (st.st_mode&0777)==0640);
    CHECK(fk_fs_chmod(fs,"/nested/sub/file",0600)==0);
    struct timespec times[2]={{0,UTIME_OMIT},{12345,123456789}};
    CHECK(fk_fs_utimens(fs,"/nested/sub/file",times)==0);
    CHECK(fk_fs_stat(fs,"/nested/sub/file",&st)==0 && (st.st_mode&0777)==0600 && st.st_mtim.tv_sec==12345 && st.st_mtim.tv_nsec==123456789);
    char output[8]; CHECK(fk_fs_read(h,output,8,0)==8 && !memcmp(output,"metadata",8));
    fk_fs_release(h); fk_fs_destroy(fs);
    /*
     * Reinitialize the filesystem to ensure file metadata survived closing all handles and
     * in-memory state.
     */
    CHECK(fk_fs_init(&c,&fs)==0);
    CHECK(fk_fs_stat(fs,"/nested/sub/file",&st)==0 && st.st_size==8 && st.st_mtim.tv_sec==12345);
    /*
     * Directory metadata uses POSIX operations; reject invalid nanoseconds rather than
     * persisting them.
     */
    CHECK(fk_fs_chmod(fs,"/nested",0750)==0);
    CHECK(fk_fs_stat(fs,"/nested",&st)==0 && (st.st_mode&0777)==0750);
    CHECK(fk_fs_utimens(fs,"/nested",times)==0);
    times[1].tv_nsec=-1; CHECK(fk_fs_utimens(fs,"/nested",times)==-EINVAL);
    /* Shrink and re-extend a partial second block; discarded bytes must return as zeros. */
    CHECK(fk_fs_open(fs,"/nested/sub/file",O_RDWR,&h)==0);
    unsigned char large[65536+20]; memset(large,0x55,sizeof(large));
    CHECK(fk_fs_write(h,large,sizeof(large),0)==(ssize_t)sizeof(large));
    CHECK(fk_fs_truncate(fs,NULL,65536+2,h)==0);
    CHECK(fk_fs_truncate(fs,NULL,65536+20,h)==0);
    CHECK(fk_fs_read(h,large,sizeof(large),0)==(ssize_t)sizeof(large));
    for (size_t i=65536+2;i<sizeof(large);++i) CHECK(large[i]==0);
    /*
     * Repeat shrink/extend within the first block to check discarded data cannot reappear
     * at smaller sizes.
     */
    CHECK(fk_fs_truncate(fs,NULL,3,h)==0);
    CHECK(fk_fs_truncate(fs,NULL,100,h)==0);
    CHECK(fk_fs_read(h,large,100,0)==100);
    for (size_t i=3;i<100;++i) CHECK(large[i]==0);
    /*
     * Reject negative lengths, support empty truncation, and permit a path-based no-op
     * truncate.
     */
    CHECK(fk_fs_truncate(fs,NULL,-1,h)==-EINVAL);
    CHECK(fk_fs_truncate(fs,NULL,0,h)==0);
    CHECK(fk_fs_write(h,"metadata",8,0)==8);
    CHECK(fk_fs_truncate(fs,"/nested/sub/file",8,NULL)==0);
    /*
     * Rename removes the old path while an already open handle continues reading the same
     * file.
     */
    CHECK(fk_fs_rename(fs,"/nested/sub/file","/nested/renamed",0)==0);
    CHECK(fk_fs_stat(fs,"/nested/sub/file",&st)==-ENOENT);
    CHECK(fk_fs_read(h,output,8,0)==8 && !memcmp(output,"metadata",8));
    CHECK(fk_fs_write(h,"metadata",8,0)==8);
    CHECK(fk_fs_open(fs,"/nested/renamed",O_RDONLY,&truncated)==0);
    CHECK(fk_fs_read(truncated,output,8,0)==8 && !memcmp(output,"metadata",8));
    fk_fs_release(truncated);
    /*
     * Create an open destination so replacement behavior can be checked against its old
     * inode.
     */
    struct fk_handle *replacement; CHECK(fk_fs_create(fs,"/nested/target",0600,O_RDWR,&replacement)==0);
    CHECK(fk_fs_write(replacement,"old",3,0)==3);
    /*
     * O_TRUNC must immediately expose an empty file through shared handles before data is
     * restored.
     */
    CHECK(fk_fs_open(fs,"/nested/target",O_RDWR|O_TRUNC,&truncated)==0);
    CHECK(fk_fs_read(truncated,output,3,0)==0); fk_fs_release(truncated);
    CHECK(fk_fs_write(replacement,"old",3,0)==3);
    /*
     * NOREPLACE rejects a collision; normal replacement leaves the old destination handle
     * readable.
     */
    CHECK(fk_fs_rename(fs,"/nested/renamed","/nested/target",1)==-EEXIST);
    CHECK(fk_fs_rename(fs,"/nested/renamed","/nested/target",0)==0);
    CHECK(fk_fs_read(replacement,output,3,0)==3 && !memcmp(output,"old",3));
    fk_fs_release(replacement);
    /* Reject replacing a directory with a file; unlink then leaves open file I/O functional. */
    CHECK(fk_fs_rename(fs,"/nested/target","/nested/sub",0)==-EISDIR);
    CHECK(fk_fs_unlink(fs,"/nested/target")==0);
    CHECK(fk_fs_write(h,"open",4,0)==4);
    CHECK(fk_fs_read(h,output,4,0)==4 && !memcmp(output,"open",4));
    fk_fs_release(h);
    /*
     * Directories require rmdir, nonempty removal fails, and directory rename preserves
     * removability.
     */
    CHECK(fk_fs_unlink(fs,"/nested/sub")==-EISDIR);
    CHECK(fk_fs_rmdir(fs,"/nested")==-ENOTEMPTY);
    CHECK(fk_fs_rename(fs,"/nested/sub","/nested/moved",0)==0);
    CHECK(fk_fs_create(fs,"/nested/moved/inside",0600,O_RDWR,&h)==0);
    CHECK(fk_fs_write(h,"data",4,0)==4);
    CHECK(fk_fs_rename(fs,"/nested/moved","/nested/again",0)==0);
    CHECK(fk_fs_write(h,"more",4,0)==4);
    CHECK(fk_fs_open(fs,"/nested/again/inside",O_RDONLY,&truncated)==0);
    CHECK(fk_fs_read(truncated,output,4,0)==4 && !memcmp(output,"more",4));
    fk_fs_release(truncated); fk_fs_release(h);
    CHECK(fk_fs_unlink(fs,"/nested/again/inside")==0);
    CHECK(fk_fs_rmdir(fs,"/nested/again")==0);
    CHECK(fk_fs_rmdir(fs,"/nested")==0);
    /* Close the filesystem and remove temporary backing storage and RSA keys. */
    fk_fs_destroy(fs);
    CHECK(rmdir(root)==0); test_keys_remove(&keys); return 0;
}
