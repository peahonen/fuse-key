/*
 * Verify .enc path mapping and directory listings while preventing traversal, symlink
 * escapes, and hardlink access.
 */
#include "fuse_key/backing.h"
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"%d: %s\n",__LINE__,#x); exit(1); } } while (0)
struct listing { char names[8][256]; size_t count, capacity, cookie; };
/* Copy emitted names and remember the resume cookie; a full collector requests pagination. */
static int collect(void *opaque, const char *name, size_t cookie)
{
    struct listing *l=opaque;
    if (l->count==l->capacity) return 1;
    strcpy(l->names[l->count++],name); l->cookie=cookie; return 0;
}
int main(void)
{
    /* Use an isolated backing root and create a nested file through the public path API. */
    char temp[]="/tmp/fk-path-XXXXXX"; CHECK(mkdtemp(temp));
    struct fk_backing b; CHECK(fk_backing_init(&b,temp)==0);
    CHECK(mkdirat(b.fd,"nested",0700)==0);
    int fd=fk_backing_file(&b,"/nested/movie",O_CREAT|O_EXCL|O_RDWR,0600); CHECK(fd>=0); close(fd);
    /*
     * Check the physical suffix mapping independently of the descriptor returned by
     * creation.
     */
    struct stat st; CHECK(fstatat(b.fd,"nested/movie.enc",&st,0)==0);
    /*
     * Reject relative paths, dot components, and empty components before they can escape
     * the root.
     */
    const char *bad[]={"relative","/../escape","/nested/../escape","//a","/nested/","/./a"};
    for (size_t i=0;i<sizeof(bad)/sizeof(*bad);++i) CHECK(fk_backing_file(&b,bad[i],O_RDONLY,0)<0);
    /* An intermediate directory symlink must not redirect creation outside backing storage. */
    CHECK(symlinkat("/tmp",b.fd,"escape")==0);
    CHECK(fk_backing_file(&b,"/escape/a",O_CREAT|O_RDWR,0600)<0);
    /* A final-component symlink must not expose an unrelated host file. */
    CHECK(symlinkat("/etc/passwd",b.fd,"link.enc")==0);
    CHECK(fk_backing_file(&b,"/link",O_RDONLY,0)<0);
    /*
     * Create a nonsuffixed file to verify listings hide it and the symlinks while keeping
     * real directories.
     */
    int ignored=openat(b.fd,"ignored",O_CREAT|O_RDWR,0600); CHECK(ignored>=0); close(ignored);
    struct listing l={.capacity=8}; CHECK(fk_backing_list(&b,"/",0,collect,&l)==0);
    CHECK(l.count==3 && !strcmp(l.names[2],"nested"));
    /*
     * Resume after dot entries, strip the encrypted suffix, and confirm the returned
     * cookie marks the end.
     */
    l=(struct listing){.capacity=1}; CHECK(fk_backing_list(&b,"/nested",2,collect,&l)==0);
    CHECK(l.count==1 && !strcmp(l.names[0],"movie") && l.cookie==3);
    CHECK(fk_backing_list(&b,"/nested",3,collect,&l)==0 && l.count==1);
    /* A missing directory must report an error rather than an empty successful listing. */
    CHECK(fk_backing_list(&b,"/missing",0,collect,&l)<0);
    unlinkat(b.fd,"ignored",0);
    /*
     * Hardlinks could alias mutable encrypted state, so opening a multiply linked file
     * must fail.
     */
    CHECK(linkat(b.fd,"nested/movie.enc",b.fd,"hard.enc",0)==0);
    CHECK(fk_backing_file(&b,"/hard",O_RDWR,0)==-EPERM);
    CHECK(unlinkat(b.fd,"hard.enc",0)==0);
    /* Remove every temporary entry and close the backing-root descriptor. */
    unlinkat(b.fd,"link.enc",0); unlinkat(b.fd,"escape",0);
    unlinkat(b.fd,"nested/movie.enc",0); unlinkat(b.fd,"nested",AT_REMOVEDIR);
    fk_backing_close(&b); CHECK(rmdir(temp)==0);
    return 0;
}
