/*
 * Call FUSE callbacks directly to verify handle translation, direct I/O, and descriptor
 * operations after namespace changes.
 */
/*
 * Include the adapter with its entrypoint renamed so static callbacks can be tested
 * without a kernel mount.
 */
#define main fk_adapter_entrypoint
#include "../src/fuse_main.c"
#undef main
#include "test_keys.h"
#include <fcntl.h>
int main(void)
{
    /*
     * Initialize a real encrypted core behind the callbacks using temporary RSA keys and
     * backing storage.
     */
    struct test_keys keys; test_keys_make(&keys);
    char root[]="/tmp/fk-adapter-XXXXXX"; CHECK(mkdtemp(root));
    struct fk_config c={.backing=root,.writable=1,.public_count=1,.private_key=keys.priv}; c.public_keys[0]=keys.pub;
    CHECK(fk_fs_init(&c,&filesystem)==0);
    /*
     * Directory handles must survive rename and support null-path getattr/chmod via their
     * retained descriptor.
     */
    CHECK(directory_mkdir("/dir",0700)==0);
    struct fuse_file_info directory={0}; CHECK(directory_opendir("/dir",&directory)==0);
    CHECK(file_rename("/dir","/moved",0)==0);
    struct stat dir_stat; CHECK(file_getattr(NULL,&dir_stat,&directory)==0 && S_ISDIR(dir_stat.st_mode));
    CHECK(file_chmod(NULL,0750,&directory)==0);
    CHECK(file_rename("/moved","/dir",0)==0);
    CHECK(file_release(NULL,&directory)==0);
    /*
     * Creation must attach a handle and enable direct I/O; a second open must see the
     * first handle's writes.
     */
    struct fuse_file_info file={.flags=O_RDWR}, other={.flags=O_RDWR};
    CHECK(file_create("/dir/file",0600,&file)==0 && file.fh && file.direct_io);
    CHECK(file_write("/dir/file","adapter",7,0,&file)==7);
    CHECK(file_open("/dir/file",&other)==0);
    char buffer[8]; CHECK(file_read("/dir/file",buffer,7,0,&other)==7 && !memcmp(buffer,"adapter",7));
    /*
     * Rename and unlink remove the pathname while the file handle continues to support
     * metadata operations.
     */
    CHECK(file_rename("/dir/file","/renamed",0)==0 && file_unlink("/renamed")==0);
    struct stat st; CHECK(file_getattr("/renamed",&st,&file)==0 && st.st_size==7);
    /*
     * Descriptor mode and nanosecond mtime changes must be visible through descriptor
     * getattr after unlink.
     */
    CHECK(file_chmod("/renamed",0640,&file)==0);
    struct timespec times[2]={{0,UTIME_OMIT},{42,123}};
    CHECK(file_utimens("/renamed",times,&file)==0);
    CHECK(file_getattr("/renamed",&st,&file)==0 && (st.st_mode&0777)==0640 && st.st_mtim.tv_sec==42);
    /* Truncation through one callback must update the other open handle's reads. */
    CHECK(file_truncate("/renamed",2,&file)==0);
    CHECK(file_read("/renamed",buffer,7,0,&other)==2 && !memcmp(buffer,"ad",2));
    /*
     * Flush and fsync must delegate successfully to the retained backing descriptor even
     * without a live pathname.
     */
    CHECK(file_flush("/renamed",&file)==0 && file_fsync("/renamed",1,&file)==0);
    /*
     * Release both handles before removing the parent directory and deleting temporary
     * key/backing storage.
     */
    CHECK(file_release("/renamed",&other)==0 && file_release("/renamed",&file)==0);
    CHECK(directory_rmdir("/dir")==0);
    fk_fs_destroy(filesystem); CHECK(rmdir(root)==0); test_keys_remove(&keys); return 0;
}
