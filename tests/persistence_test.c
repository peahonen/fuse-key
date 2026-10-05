/*
 * Inject backing I/O failures and process termination at publication boundaries to
 * check retained committed content, exclusive ownership, and reopen validation.
 */
#include "fuse_key/filesystem.h"
#include "fuse_key/crypto.h"
#include "test_keys.h"
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <pthread.h>
#include <string.h>
#include <sys/wait.h>

/*
 * Linker wrappers default to real I/O; each test enables a bounded write or a one-shot
 * sync/truncate failure.
 */
static int write_budget=-1, sync_fail=0, truncate_fail=0;
static int crash_stage=-1, crash_sync_count=0;
static int count_writes=0;
static uint64_t counted_write_bytes=0;
ssize_t __real_pwrite(int fd, const void *data, size_t size, off_t offset);
int __real_fsync(int fd);
int __real_ftruncate(int fd, off_t size);
/* Fail writes or terminate at a chosen journal durability boundary. */
ssize_t __wrap_pwrite(int fd, const void *data, size_t size, off_t offset)
{
    if (write_budget==0) { errno=ENOSPC; return -1; }
    if (write_budget>0) {
        if (size>(size_t)write_budget) size=(size_t)write_budget;
        write_budget-=(int)size;
    }
    ssize_t written=__real_pwrite(fd,data,size,offset);
    if (count_writes && written>0) counted_write_bytes+=(uint64_t)written;
    if (crash_stage==0) _exit(0);
    return written;
}
/* Consume the failure once so cleanup and later validation can use real fsync. */
int __wrap_fsync(int fd)
{
    if (sync_fail) { --sync_fail; errno=EIO; return -1; }
    int result=__real_fsync(fd);
    if (result==0 && crash_stage>0 && ++crash_sync_count==crash_stage) _exit(0);
    return result;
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
static int hidden_transaction_count(const char *root)
{
    DIR *directory=opendir(root); CHECK(directory);
    int count=0; struct dirent *item;
    while ((item=readdir(directory)))
        if (!strncmp(item->d_name,".fk-tmp-",8) || !strncmp(item->d_name,".fk-journal-",12)) ++count;
    closedir(directory); return count;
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
    /* The default mode retains direct in-place v2 writes and a stable backing inode. */
    CHECK(fk_fs_create(fs,"/fast",0600,O_RDWR,&h)==0);
    size_t large_size=2u*1024u*1024u;
    unsigned char *large=calloc(large_size,1); CHECK(large);
    CHECK(fk_fs_write(h,large,large_size,0)==(ssize_t)large_size);
    char fast_path[256]; snprintf(fast_path,sizeof(fast_path),"%s/fast.enc",root);
    int fast_fd=open(fast_path,O_RDONLY); CHECK(fast_fd>=0);
    struct stat fast_before,fast_after; CHECK(fstat(fast_fd,&fast_before)==0);
    counted_write_bytes=0; count_writes=1;
    CHECK(fk_fs_write(h,"new",3,7*FK_BLOCK_SIZE)==3);
    count_writes=0;
    CHECK(counted_write_bytes<100000);
    struct stat st; CHECK(stat(fast_path,&fast_after)==0 && fast_after.st_ino==fast_before.st_ino);
    CHECK(hidden_transaction_count(root)==0);
    close(fast_fd); fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/fast")==0); free(large);
    fk_fs_destroy(fs);
    c.power_loss_protection=1;
    CHECK(fk_fs_init(&c,&fs)==0);
    CHECK(fk_fs_create(fs,"/protected-large",0600,O_RDWR,&h)==0);
    large=calloc(large_size,1); CHECK(large);
    CHECK(fk_fs_write(h,large,large_size,0)==(ssize_t)large_size);
    char protected_path[256]; snprintf(protected_path,sizeof(protected_path),"%s/protected-large.enc",root);
    int protected_fd=open(protected_path,O_RDONLY); CHECK(protected_fd>=0);
    struct stat protected_before,protected_after;
    CHECK(fstat(protected_fd,&protected_before)==0);
    counted_write_bytes=0; count_writes=1;
    CHECK(fk_fs_write(h,"x",1,7*FK_BLOCK_SIZE)==1);
    count_writes=0;
    CHECK(counted_write_bytes<200000 && counted_write_bytes<large_size/10);
    CHECK(fstat(protected_fd,&protected_after)==0 && protected_after.st_ino==protected_before.st_ino);
    CHECK(hidden_transaction_count(root)==0);
    close(protected_fd); fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/protected-large")==0); free(large);
    /* Sequential small protected appends write each full encrypted block once. */
    CHECK(fk_fs_create(fs,"/sequential",0600,O_RDWR,&h)==0);
    size_t sequential_size=1024u*1024u;
    unsigned char *sequential=malloc(sequential_size); CHECK(sequential);
    for (size_t i=0;i<sequential_size;++i) sequential[i]=(unsigned char)(i*17u);
    counted_write_bytes=0; count_writes=1;
    for (size_t offset=0;offset<sequential_size;offset+=10000) {
        size_t amount=sequential_size-offset; if (amount>10000) amount=10000;
        CHECK(fk_fs_write(h,sequential+offset,amount,(off_t)offset)==(ssize_t)amount);
    }
    struct stat sequential_stat; CHECK(fk_fs_handle_stat(h,&sequential_stat)==0);
    CHECK(sequential_stat.st_size==(off_t)sequential_size);
    CHECK(fk_fs_sync(h,0)==0); count_writes=0;
    CHECK(counted_write_bytes<sequential_size+100000);
    unsigned char sample[64];
    CHECK(fk_fs_read(h,sample,sizeof(sample),(off_t)(sequential_size-sizeof(sample)))==(ssize_t)sizeof(sample));
    CHECK(!memcmp(sample,sequential+sequential_size-sizeof(sample),sizeof(sample)));
    free(sequential); fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/sequential")==0);
    /*
     * Creation interrupted during its header write must leave no final file.
     */
    write_budget=20; CHECK(fk_fs_create(fs,"/failed",0600,O_RDWR,&h)==-ENOSPC); write_budget=-1;
    CHECK(fk_fs_stat(fs,"/failed",&st)==-ENOENT);
    /* Creation sync failure also cleans up rather than exposing an uncommitted empty file. */
    sync_fail=1; CHECK(fk_fs_create(fs,"/failed",0600,O_RDWR,&h)==-EIO);
    CHECK(fk_fs_stat(fs,"/failed",&st)==-ENOENT);
    char output[16];
    struct fk_handle *shared;
    /* Journaling failures either retain the old version or recover a committed new one. */
    int budgets[]={10,70,200,700,-1,-1};
    for (size_t i=0;i<sizeof(budgets)/sizeof(budgets[0]);++i) {
        CHECK(fk_fs_create(fs,"/broken",0600,O_RDWR,&h)==0);
        CHECK(fk_fs_write(h,"before",6,0)==6);
        CHECK(fk_fs_sync(h,0)==0);
        CHECK(fk_fs_open(fs,"/broken",O_RDWR,&shared)==0);
        write_budget=budgets[i];
        if (i==4) truncate_fail=1;
        if (i==5) sync_fail=1;
        CHECK(fk_fs_write(h,"after!",6,0)==(i<4 ? -ENOSPC : -EIO));
        write_budget=-1;
        fk_fs_release(shared); fk_fs_release(h); fk_fs_destroy(fs);
        CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_open(fs,"/broken",O_RDWR,&h)==0);
        CHECK(fk_fs_read(h,output,6,0)==6);
        CHECK(!memcmp(output,i==4 ? "after!" : "before",6));
        fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/broken")==0);
    }
    /* Terminate updates after each journal/data sync and verify mount recovery. */
    CHECK(fk_fs_mkdir(fs,"/nested",0700)==0);
    char nested_path[256]; snprintf(nested_path,sizeof(nested_path),"%s/nested",root);
    for (int stage=0;stage<=5;++stage) {
        CHECK(fk_fs_create(fs,"/nested/cut",0600,O_RDWR,&h)==0);
        CHECK(fk_fs_write(h,"before",6,0)==6);
        fk_fs_release(h); fk_fs_destroy(fs);
        pid_t child=fork(); CHECK(child>=0);
        if (child==0) {
            struct fk_fs *writer; struct fk_handle *opened;
            if (fk_fs_init(&c,&writer) || fk_fs_open(writer,"/nested/cut",O_RDWR,&opened)) _exit(2);
            crash_sync_count=0; crash_stage=stage;
            (void)fk_fs_write(opened,"after!",6,0);
            _exit(3);
        }
        int status; CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
        struct fk_config recovery=c;
        if (stage==3) recovery.power_loss_protection=0;
        CHECK(fk_fs_init(&recovery,&fs)==0 && fk_fs_open(fs,"/nested/cut",O_RDWR,&h)==0);
        CHECK(hidden_transaction_count(nested_path)==0);
        CHECK(fk_fs_read(h,output,6,0)==6);
        CHECK(!memcmp(output,stage>=4 ? "after!" : "before",6));
        fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/nested/cut")==0);
    }
    CHECK(fk_fs_rmdir(fs,"/nested")==0);
    /* Shrink and extension transactions recover the old or committed logical length. */
    for (int shape=1;shape<=2;++shape) for (int stage=3;stage<=4;++stage) {
        CHECK(fk_fs_create(fs,"/shape",0600,O_RDWR,&h)==0);
        CHECK(fk_fs_write(h,"before",6,0)==6);
        fk_fs_release(h); fk_fs_destroy(fs);
        pid_t child=fork(); CHECK(child>=0);
        if (child==0) {
            struct fk_fs *writer; struct fk_handle *opened;
            if (fk_fs_init(&c,&writer) || fk_fs_open(writer,"/shape",O_RDWR,&opened)) _exit(2);
            crash_sync_count=0; crash_stage=stage;
            (void)fk_fs_truncate(writer,"/shape",shape==1 ? 3 : 10,opened);
            _exit(3);
        }
        int status; CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
        CHECK(fk_fs_init(&c,&fs)==0 && fk_fs_open(fs,"/shape",O_RDWR,&h)==0);
        struct stat shape_stat; CHECK(fk_fs_handle_stat(h,&shape_stat)==0);
        off_t expected_size=stage==3 ? 6 : shape==1 ? 3 : 10;
        CHECK(shape_stat.st_size==expected_size);
        CHECK(fk_fs_read(h,output,sizeof(output),0)==expected_size);
        CHECK(!memcmp(output,"before",expected_size<6 ? (size_t)expected_size : 6));
        if (expected_size==10) for (size_t i=6;i<10;++i) CHECK(output[i]==0);
        fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/shape")==0);
    }
    /* Protected first creation is published only after its empty file is synced. */
    for (int stage=0;stage<=2;++stage) {
        fk_fs_destroy(fs);
        pid_t child=fork(); CHECK(child>=0);
        if (child==0) {
            struct fk_fs *writer; struct fk_handle *created;
            if (fk_fs_init(&c,&writer)) _exit(2);
            crash_sync_count=0; crash_stage=stage;
            (void)fk_fs_create(writer,"/new",0600,O_RDWR,&created);
            _exit(3);
        }
        int status; CHECK(waitpid(child,&status,0)==child && WIFEXITED(status) && WEXITSTATUS(status)==0);
        CHECK(fk_fs_init(&c,&fs)==0);
        CHECK(hidden_transaction_count(root)==0);
        if (stage<2) CHECK(fk_fs_stat(fs,"/new",&st)==-ENOENT);
        else {
            CHECK(fk_fs_open(fs,"/new",O_RDONLY,&h)==0);
            CHECK(fk_fs_read(h,output,1,0)==0);
            fk_fs_release(h); CHECK(fk_fs_unlink(fs,"/new")==0);
        }
    }
    /* Use a fresh node for explicit sync and concurrency checks. */
    CHECK(fk_fs_create(fs,"/file",0600,O_RDWR,&h)==0);
    CHECK(fk_fs_write(h,"before",6,0)==6);
    /*
     * An explicit sync error is reported without poisoning subsequent sync requests.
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
