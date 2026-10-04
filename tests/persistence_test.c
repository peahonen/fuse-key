/*
 * Inject backing I/O failures to check fail-closed shared nodes, exclusive ownership,
 * concurrent writes, and strict v2 reopen validation.
 */
#include "fuse_key/filesystem.h"
#include "fuse_key/crypto.h"
#include "test_keys.h"
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>

/*
 * Linker wrappers default to real I/O; each test enables a bounded write or a one-shot
 * sync/truncate failure.
 */
static int write_budget=-1, sync_fail=0, truncate_fail=0;
ssize_t __real_pwrite(int fd, const void *data, size_t size, off_t offset);
int __real_fsync(int fd);
int __real_ftruncate(int fd, off_t size);
/*
 * Return genuine short writes up to a byte budget, then ENOSPC, to test partial overwrites
 * rather than only immediate errors.
 */
ssize_t __wrap_pwrite(int fd, const void *data, size_t size, off_t offset)
{
    if (write_budget==0) { errno=ENOSPC; return -1; }
    if (write_budget>0) {
        if (size>(size_t)write_budget) size=(size_t)write_budget;
        write_budget-=(int)size;
    }
    return __real_pwrite(fd,data,size,offset);
}
/* Consume the failure once so cleanup and later validation can use real fsync. */
int __wrap_fsync(int fd)
{
    if (sync_fail) { --sync_fail; errno=EIO; return -1; }
    return __real_fsync(fd);
}
/* Fail the size-finalization step independently of earlier block/header/trailer writes. */
int __wrap_ftruncate(int fd, off_t size)
{
    if (truncate_fail) { --truncate_fail; errno=EIO; return -1; }
    return __real_ftruncate(fd,size);
}
struct worker { struct fk_handle *handle; off_t offset; unsigned char value; };
/*
 * Repeat writes from separate handles; O_APPEND cases use the live EOF despite the worker
 * offset.
 */
static void *write_thread(void *opaque)
{
    struct worker *w=opaque;
    for (int i=0;i<10;++i) CHECK(fk_fs_write(w->handle,&w->value,1,w->offset)==1);
    return NULL;
}
int main(void)
{
    /* Set up temporary keys and storage with private-key reopening enabled. */
    struct test_keys keys; test_keys_make(&keys);
    char root[]="/tmp/fk-persistence-XXXXXX"; CHECK(mkdtemp(root));
    struct fk_config c={.backing=root,.writable=1,.public_count=1,.private_key=keys.priv}; c.public_keys[0]=keys.pub;
    struct fk_fs *fs, *conflict; CHECK(fk_fs_init(&c,&fs)==0);
    /*
     * A second cooperating instance must receive EBUSY instead of concurrently owning the
     * same backing root.
     */
    CHECK(fk_fs_init(&c,&conflict)==-EBUSY);
    struct fk_handle *h,*other;
    /*
     * Creation interrupted during its header write must remove the incomplete file from
     * the visible namespace.
     */
    write_budget=20; CHECK(fk_fs_create(fs,"/failed",0600,O_RDWR,&h)==-ENOSPC); write_budget=-1;
    struct stat st; CHECK(fk_fs_stat(fs,"/failed",&st)==-ENOENT);
    /* Creation sync failure also cleans up rather than exposing an uncommitted empty file. */
    sync_fail=1; CHECK(fk_fs_create(fs,"/failed",0600,O_RDWR,&h)==-EIO);
    CHECK(fk_fs_stat(fs,"/failed",&st)==-ENOENT);
    char output[16];
    struct fk_handle *shared;
    /* A failure at any overwrite stage poisons every handle, including reads. */
    /*
     * For six plaintext bytes, a record is 50 bytes and the header is 404: fail within
     * record, header, trailer, truncate, or sync.
     */
    int budgets[]={10,50+20,50+404+10,-1,-1};
    for (size_t i=0;i<sizeof(budgets)/sizeof(budgets[0]);++i) {
        CHECK(fk_fs_create(fs,"/broken",0600,O_RDWR,&h)==0);
        CHECK(fk_fs_write(h,"before",6,0)==6);
        CHECK(fk_fs_open(fs,"/broken",O_RDWR,&shared)==0);
        /*
         * Open a second handle before injection to prove failure state belongs to the
         * shared node.
         */
        write_budget=budgets[i];
        if (i==3) truncate_fail=1;
        if (i==4) sync_fail=1;
        CHECK(fk_fs_write(h,"after!",6,0)==(i<3 ? -ENOSPC : -EIO));
        write_budget=-1;
        /*
         * Every shared-handle read, mutation, and sync must now fail with EIO, including
         * zero-length and no-op requests.
         */
        CHECK(fk_fs_read(shared,output,6,0)==-EIO);
        CHECK(fk_fs_read(shared,output,0,100)==-EIO);
        CHECK(fk_fs_write(shared,"retry",5,0)==-EIO);
        CHECK(fk_fs_truncate(fs,"/broken",0,shared)==-EIO);
        CHECK(fk_fs_truncate(fs,"/broken",6,shared)==-EIO);
        CHECK(fk_fs_chmod(fs,"/broken",0644)==-EIO);
        struct timespec omitted[2]={{.tv_nsec=UTIME_OMIT},{.tv_nsec=UTIME_OMIT}};
        CHECK(fk_fs_handle_utimens(shared,omitted)==-EIO);
        CHECK(fk_fs_write(shared,NULL,0,0)==-EIO);
        CHECK(fk_fs_sync(shared,0)==-EIO && fk_fs_sync(shared,1)==-EIO);
        fk_fs_release(shared); fk_fs_release(h);
        /*
         * Release all handles, then validate the current disk bytes without assuming
         * rollback to the earlier plaintext.
         */
        int reopened=fk_fs_open(fs,"/broken",O_RDWR,&h);
        if (i<3) {
            CHECK(reopened==0 || reopened==-EIO);
            if (!reopened) {
                /*
                 * The first ten rewritten bytes are unchanged index/generation prefix
                 * bytes; later partial writes can invalidate block authentication.
                 */
                if (i==0) CHECK(fk_fs_read(h,output,6,0)==6 && !memcmp(output,"before",6));
                else CHECK(fk_fs_read(h,output,6,0)==-EIO);
                fk_fs_release(h);
            }
        }
        /*
         * Truncate/fsync failed after complete same-size bytes were written: reopen may
         * validate the new state despite the earlier error.
         */
        else {
            CHECK(reopened==0);
            CHECK(fk_fs_read(h,output,6,0)==6 && !memcmp(output,"after!",6));
            fk_fs_release(h);
        }
        CHECK(fk_fs_unlink(fs,"/broken")==0);
    }
    /*
     * Use a fresh healthy node for explicit sync and concurrency checks so injected
     * overwrite failures do not contaminate them.
     */
    CHECK(fk_fs_create(fs,"/file",0600,O_RDWR,&h)==0);
    CHECK(fk_fs_write(h,"before",6,0)==6);
    /*
     * An explicit sync error is reported, but unlike a failed update it does not poison
     * subsequent sync requests.
     */
    sync_fail=1; CHECK(fk_fs_sync(h,0)==-EIO); CHECK(fk_fs_sync(h,0)==0);
    CHECK(fk_fs_sync(h,1)==0);
    CHECK(fk_fs_open(fs,"/file",O_RDWR,&other)==0);
    /*
     * Concurrent fixed-offset writes must preserve both bytes; serializing shared state
     * prevents lost updates.
     */
    struct worker workers[2]={{h,0,'a'},{other,1,'b'}}; pthread_t threads[2];
    CHECK(pthread_create(&threads[0],NULL,write_thread,&workers[0])==0);
    CHECK(pthread_create(&threads[1],NULL,write_thread,&workers[1])==0);
    CHECK(pthread_join(threads[0],NULL)==0 && pthread_join(threads[1],NULL)==0);
    CHECK(fk_fs_read(h,output,2,0)==2 && !memcmp(output,"ab",2));
    fk_fs_release(other); fk_fs_release(h);
    /*
     * Concurrent O_APPEND handles must use the current EOF and produce twenty bytes
     * without overwriting each other.
     */
    CHECK(fk_fs_create(fs,"/append",0600,O_RDWR|O_APPEND,&h)==0);
    CHECK(fk_fs_open(fs,"/append",O_RDWR|O_APPEND,&other)==0);
    workers[0].handle=h; workers[1].handle=other;
    CHECK(pthread_create(&threads[0],NULL,write_thread,&workers[0])==0);
    CHECK(pthread_create(&threads[1],NULL,write_thread,&workers[1])==0);
    CHECK(pthread_join(threads[0],NULL)==0 && pthread_join(threads[1],NULL)==0);
    char appended[20]; CHECK(fk_fs_read(h,appended,sizeof(appended),0)==20);
    /*
     * Scheduling is nondeterministic, so verify per-writer counts rather than assuming an
     * append order.
     */
    int a=0,b=0; for (size_t i=0;i<sizeof(appended);++i) { a+=appended[i]=='a'; b+=appended[i]=='b'; }
    CHECK(a==10 && b==10);
    fk_fs_release(other); fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/append")==0);
    fk_fs_destroy(fs);
    char path[256]; snprintf(path,sizeof(path),"%s/file.enc",root);
    int fd=open(path,O_RDWR); CHECK(fd>=0); CHECK(fstat(fd,&st)==0);
    /* Extra tails are rejected without recovery or truncation. */
    CHECK(pwrite(fd,"tail",4,st.st_size)==4); close(fd);
    CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_open(fs,"/file",O_RDWR,&h)==-EIO);
    fk_fs_destroy(fs);
    fd=open(path,O_RDWR); CHECK(fd>=0);
    CHECK(ftruncate(fd,st.st_size)==0);
    /*
     * Tamper with size and block count together; reject the forged header rather than
     * accept missing records or recover older state.
     */
    unsigned char size_bytes[8]; fk_put64(size_bytes,2*FK_BLOCK_SIZE);
    CHECK(pwrite(fd,size_bytes,8,32)==8);
    fk_put64(size_bytes,2); CHECK(pwrite(fd,size_bytes,8,68)==8); close(fd);
    CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_open(fs,"/file",O_RDONLY,&h)==-EIO); fk_fs_destroy(fs);
    /*
     * Remove corrupted backing storage and generated keys once all filesystem instances
     * are closed.
     */
    CHECK(unlink(path)==0 && rmdir(root)==0); test_keys_remove(&keys); return 0;
}
