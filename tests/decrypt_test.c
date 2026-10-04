/*
 * Exercise the standalone CLI on real core-generated v2 files. Successful
 * conversion preserves plaintext/metadata and removes the source; failures
 * must keep encrypted input and never publish partial plaintext.
 */
#include "fuse_key/filesystem.h"
#include "fuse_key/decrypt.h"
#include "test_keys.h"
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/wait.h>

static const char *executable;
static char root[]="/tmp/fk-decrypt-XXXXXX";
static struct test_keys keys[3];
static unsigned char plaintext[2*65536+17];

/* Construct through the filesystem core so the CLI is tested against production
 * wrapping, serialization, block encryption, and authenticated metadata. */
static void create_file(const char *name, size_t size)
{
    struct fk_config c={.backing=root,.writable=1,.public_count=2};
    c.public_keys[0]=keys[0].pub; c.public_keys[1]=keys[1].pub;
    struct fk_fs *fs; struct fk_handle *h;
    CHECK(fk_fs_init(&c,&fs)==0);
    CHECK(fk_fs_create(fs,name,0640,O_RDWR,&h)==0);
    if (size) CHECK(fk_fs_write(h,plaintext,size,0)==(ssize_t)size);
    struct timespec times[2]={{.tv_nsec=UTIME_OMIT},{.tv_sec=12345,.tv_nsec=123456789}};
    CHECK(fk_fs_handle_utimens(h,times)==0);
    fk_fs_release(h); fk_fs_destroy(fs);
}

/* Run the built binary, including argument parsing and key loading; relative
 * input names are resolved in the fixture directory, not the build directory. */
static int invoke_args(char *const args[])
{
    pid_t pid=fork(); CHECK(pid>=0);
    if (!pid) {
        CHECK(chdir(root)==0);
        int quiet=open("/dev/null",O_WRONLY); CHECK(quiet>=0);
        CHECK(dup2(quiet,STDERR_FILENO)>=0); close(quiet);
        execv(executable,args);
        _exit(127);
    }
    int status; CHECK(waitpid(pid,&status,0)==pid && WIFEXITED(status));
    return WEXITSTATUS(status);
}

static int invoke(const char *key, const char *input)
{
    char *args[]={(char *)executable,"--private-key",(char *)key,"--",(char *)input,NULL};
    return invoke_args(args);
}

/* Check the exact output and stored metadata; EOF rules out accidental padding. */
static void verify_plain_file(const char *name, size_t size)
{
    char path[256]; snprintf(path,sizeof(path),"%s/%s",root,name);
    int fd=open(path,O_RDONLY); CHECK(fd>=0);
    struct stat st; CHECK(fstat(fd,&st)==0 && st.st_size==(off_t)size && (st.st_mode&0777)==0640);
    CHECK(st.st_mtim.tv_sec==12345 && st.st_mtim.tv_nsec==123456789);
    unsigned char output[sizeof(plaintext)]; size_t done=0;
    while (done<size) {
        ssize_t n=read(fd,output+done,size-done); CHECK(n>0); done+=(size_t)n;
    }
    CHECK(!memcmp(output,plaintext,size));
    CHECK(read(fd,output,1)==0); close(fd);
    CHECK(unlink(path)==0);
}

static void verify_output(const char *name, size_t size)
{
    verify_plain_file(name,size);
    char path[256]; snprintf(path,sizeof(path),"%s/%s.enc",root,name);
    CHECK(access(path,F_OK)<0 && errno==ENOENT);
}

/* Authentication and key failures must leave the source, with no final output.
 * rmdir at the end also catches abandoned temporary files. */
static void verify_failure(const char *key, const char *name)
{
    char path[256]; snprintf(path,sizeof(path),"%s.enc",name);
    CHECK(invoke(key,path)==1);
    snprintf(path,sizeof(path),"%s/%s",root,name);
    CHECK(access(path,F_OK)<0 && errno==ENOENT);
    snprintf(path,sizeof(path),"%s/%s.enc",root,name);
    CHECK(access(path,F_OK)==0 && unlink(path)==0);
}

/* Flip a chosen backing byte while unmounted to isolate structural, metadata,
 * trailer, and late-block authentication rejection. */
static void corrupt(const char *name, off_t offset)
{
    char path[256]; snprintf(path,sizeof(path),"%s/%s.enc",root,name);
    int fd=open(path,O_RDWR); CHECK(fd>=0);
    struct stat st; CHECK(fstat(fd,&st)==0);
    if (offset<0) offset+=st.st_size;
    unsigned char byte; CHECK(pread(fd,&byte,1,offset)==1); byte^=1;
    CHECK(pwrite(fd,&byte,1,offset)==1); close(fd);
}

#ifdef FK_DECRYPT_FAULTS
/* Test output-write, output-sync, publication, and source-unlink errors without
 * depending on disk exhaustion or root-sensitive directory permissions. */
static int write_fail, sync_fail, link_fail, unlink_fail;
ssize_t __real_pwrite(int fd, const void *data, size_t size, off_t offset);
int __real_fsync(int fd);
int __real_linkat(int olddir, const char *old, int newdir, const char *new, int flags);
int __real_unlinkat(int directory, const char *name, int flags);
ssize_t __wrap_pwrite(int fd, const void *data, size_t size, off_t offset)
{
    if (write_fail && !--write_fail) { errno=ENOSPC; return -1; }
    return __real_pwrite(fd,data,size,offset);
}
int __wrap_fsync(int fd)
{
    if (sync_fail && !--sync_fail) { errno=EIO; return -1; }
    return __real_fsync(fd);
}
int __wrap_linkat(int olddir, const char *old, int newdir, const char *new, int flags)
{
    if (link_fail) { link_fail=0; errno=EIO; return -1; }
    return __real_linkat(olddir,old,newdir,new,flags);
}
int __wrap_unlinkat(int directory, const char *name, int flags)
{
    if (unlink_fail && !strcmp(name,"fault.enc")) { unlink_fail=0; errno=EACCES; return -1; }
    return __real_unlinkat(directory,name,flags);
}
static void fault_cases(void)
{
    struct fk_key key; CHECK(fk_key_load(keys[0].priv,1,&key)==0);
    char path[256], output[256];
    snprintf(path,sizeof(path),"%s/fault.enc",root);
    snprintf(output,sizeof(output),"%s/fault",root);
    for (int i=0;i<5;++i) {
        create_file("/fault",sizeof(plaintext));
        /* Failure before publication leaves no output; later failures preserve
         * a complete output as well as input, so cleanup cannot lose both. */
        if (i==0) write_fail=2;
        if (i==1) sync_fail=1;
        if (i==2) link_fail=1;
        if (i==3) sync_fail=2;
        if (i==4) unlink_fail=1;
        CHECK(fk_decrypt_file(&key,path)==(i==0 ? -ENOSPC : i==4 ? -EACCES : -EIO));
        CHECK(access(path,F_OK)==0);
        if (i<3) CHECK(access(output,F_OK)<0 && errno==ENOENT);
        else verify_plain_file("fault",sizeof(plaintext));
        CHECK(unlink(path)==0);
    }
    fk_key_clear(&key);
}
#endif

int main(int argc, char *argv[])
{
    CHECK(argc==2); executable=argv[1]; CHECK(mkdtemp(root));
    for (size_t i=0;i<3;++i) test_keys_make(&keys[i]);
    for (size_t i=0;i<sizeof(plaintext);++i) plaintext[i]=(unsigned char)(i*19u);
    /* Cover empty, compact partial, exact full, and multiblock files. Use the
     * second recipient as well as the first to verify both wrapped FEKs work. */
    size_t sizes[]={0,23,65536,sizeof(plaintext)};
    for (size_t i=0;i<4;++i) {
        create_file("/file with spaces",sizes[i]);
        CHECK(invoke(keys[i%2].priv,"file with spaces.enc")==0);
        verify_output("file with spaces",sizes[i]);
    }
    /* Parsing errors must be distinguished from conversion failures, and help
     * must work without keys or a FUSE mount. */
    char *help[]={(char *)executable,"--help",NULL};
    char *missing[]={(char *)executable,NULL};
    char *incomplete[]={(char *)executable,"--private-key",keys[0].priv,"--",NULL};
    CHECK(invoke_args(help)==0 && invoke_args(missing)==2 && invoke_args(incomplete)==2);
    /* Batch conversion keeps processing after one missing file but reports an
     * overall failure. Nested absolute paths and -- delimiter names also work. */
    char nested[256], absolute[256]; snprintf(nested,sizeof(nested),"%s/nested",root);
    CHECK(mkdir(nested,0700)==0);
    create_file("/nested/absolute",23);
    snprintf(absolute,sizeof(absolute),"%s/nested/absolute.enc",root);
    CHECK(invoke(keys[0].priv,absolute)==0); verify_output("nested/absolute",23);
    CHECK(rmdir(nested)==0);
    create_file("/-dash",23); create_file("/batch",65536);
    char *batch[]={(char *)executable,"--private-key",keys[0].priv,"--","-dash.enc","absent.enc","batch.enc",NULL};
    CHECK(invoke_args(batch)==1); verify_output("-dash",23); verify_output("batch",65536);
    /* Missing/unmatched keys cannot produce plaintext or remove encrypted input. */
    create_file("/wrong-key",23); verify_failure(keys[2].priv,"wrong-key");
    create_file("/missing-key",23); verify_failure("/no/such/private-key","missing-key");
    /* Header, trailer, and final-block damage fail before final publication,
     * even though earlier blocks have already decrypted into temporary output. */
    create_file("/header",23); corrupt("header",40); verify_failure(keys[0].priv,"header");
    create_file("/trailer",23); corrupt("trailer",-1); verify_failure(keys[0].priv,"trailer");
    create_file("/late-block",sizeof(plaintext)); corrupt("late-block",-41);
    verify_failure(keys[0].priv,"late-block");
    create_file("/v1",23);
    char obsolete[256]; snprintf(obsolete,sizeof(obsolete),"%s/v1.enc",root);
    int obsolete_fd=open(obsolete,O_RDWR); CHECK(obsolete_fd>=0);
    unsigned char version1[4]={0,0,0,1};
    CHECK(pwrite(obsolete_fd,"FKEYS001",8,0)==8);
    CHECK(pwrite(obsolete_fd,version1,4,8)==4); close(obsolete_fd);
    verify_failure(keys[0].priv,"v1");
    /* Truncated records and tails with inconsistent lengths must fail closed. */
    create_file("/short",23);
    char short_path[256]; snprintf(short_path,sizeof(short_path),"%s/short.enc",root);
    int short_fd=open(short_path,O_RDWR); CHECK(short_fd>=0);
    CHECK(ftruncate(short_fd,90)==0); close(short_fd);
    verify_failure(keys[0].priv,"short");
    /* An output collision, including a dangling symlink, must never be replaced. */
    create_file("/collision",23);
    char path[256], source[256]; snprintf(path,sizeof(path),"%s/collision",root);
    snprintf(source,sizeof(source),"%s/collision.enc",root);
    int fd=open(path,O_CREAT|O_EXCL|O_RDWR,0600); CHECK(fd>=0);
    CHECK(write(fd,"existing",8)==8);
    CHECK(invoke(keys[0].priv,"collision.enc")==1);
    char marker[8]; CHECK(pread(fd,marker,8,0)==8 && !memcmp(marker,"existing",8)); close(fd);
    CHECK(access(source,F_OK)==0 && unlink(path)==0);
    CHECK(symlink("missing-target",path)==0);
    CHECK(invoke(keys[0].priv,"collision.enc")==1);
    struct stat st; CHECK(lstat(path,&st)==0 && S_ISLNK(st.st_mode));
    CHECK(unlink(path)==0 && unlink(source)==0);
    /* Reject source symlinks/hardlinks and wrong suffixes before conversion. */
    create_file("/original",23);
    snprintf(path,sizeof(path),"%s/alias.enc",root);
    snprintf(source,sizeof(source),"%s/original.enc",root);
    CHECK(symlink("original.enc",path)==0);
    CHECK(invoke(keys[0].priv,"alias.enc")==1 && access(source,F_OK)==0);
    CHECK(unlink(path)==0 && link(source,path)==0);
    CHECK(invoke(keys[0].priv,"alias.enc")==1 && access(source,F_OK)==0);
    CHECK(unlink(path)==0);
    CHECK(invoke(keys[0].priv,"original")==1 && access(source,F_OK)==0);
    CHECK(unlink(source)==0);
#ifdef FK_DECRYPT_FAULTS
    fault_cases();
#endif
    /* Empty directory removal proves successful and failed conversions left no
     * plaintext temporary files behind. Remove every generated key as well. */
    CHECK(rmdir(root)==0);
    for (size_t i=0;i<3;++i) test_keys_remove(&keys[i]);
    return 0;
}
