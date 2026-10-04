#include "fuse_key/backing.h"
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
int fk_backing_init(struct fk_backing *b, const char *root)
{
    if (!b || !root) return -EINVAL;
    b->fd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    return b->fd < 0 ? -errno : 0;
}
void fk_backing_close(struct fk_backing *b)
{
    if (b && b->fd >= 0) { close(b->fd); b->fd = -1; }
}
int fk_backing_parent(struct fk_backing *b, const char *path, int enc, char name[256])
{
    if (!b || !path || path[0] != '/' || !path[1] || !name) return -EINVAL;
    int fd = openat(b->fd, ".", O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (fd < 0) return -errno;
    const char *p = path + 1;
    for (;;) {
        const char *slash = strchr(p, '/');
        size_t n = slash ? (size_t)(slash - p) : strlen(p);
        if (!n || (n == 1 && p[0] == '.') || (n == 2 && !memcmp(p,"..",2))) {
            close(fd); return -EINVAL;
        }
        if (n > (enc && !slash ? 251u : 255u)) { close(fd); return -ENAMETOOLONG; }
        memcpy(name, p, n); name[n] = 0;
        if (!slash) {
            if (enc) memcpy(name + n, ".enc", 5);
            return fd;
        }
        int next = openat(fd, name, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        int error = errno; close(fd);
        if (next < 0) return -error;
        fd = next; p = slash + 1;
    }
}
int fk_backing_directory(struct fk_backing *b, const char *path)
{
    if (!b || !path) return -EINVAL;
    if (!strcmp(path,"/")) {
        int fd = openat(b->fd,".",O_RDONLY | O_DIRECTORY | O_CLOEXEC);
        return fd < 0 ? -errno : fd;
    }
    char name[256]; int parent = fk_backing_parent(b,path,0,name);
    if (parent < 0) return parent;
    int fd = openat(parent,name,O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    int error = errno; close(parent); return fd < 0 ? -error : fd;
}
int fk_backing_file(struct fk_backing *b, const char *path, int flags, mode_t mode)
{
    char name[256]; int parent = fk_backing_parent(b,path,1,name);
    if (parent < 0) return parent;
    int fd = openat(parent,name,flags | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,mode);
    int error = errno; close(parent);
    if (fd < 0) return -error;
    struct stat st;
    if (fstat(fd,&st) < 0) { error = errno; close(fd); return -error; }
    if (!S_ISREG(st.st_mode) || st.st_nlink != 1) { close(fd); return -EPERM; }
    return fd;
}

#include <dirent.h>
static int compare_names(const void *a, const void *b)
{
    return strcmp(*(char *const *)a, *(char *const *)b);
}
int fk_backing_list_open(int directory, size_t offset, fk_directory_emit emit, void *context)
{
    if (!emit) return -EINVAL;
    int fd=openat(directory,".",O_RDONLY|O_DIRECTORY|O_CLOEXEC);
    if (fd<0) return -errno;
    DIR *dir = fdopendir(fd);
    if (!dir) { int e=errno; close(fd); return -e; }
    char **names = NULL; size_t count=0; int result=0;
    struct dirent *entry;
    for (;;) {
        errno=0; entry=readdir(dir);
        if (!entry) { if (errno) result=-errno; break; }
        const char *name=entry->d_name;
        if (!strcmp(name,".") || !strcmp(name,"..")) continue;
        struct stat st;
        if (fstatat(fd,name,&st,AT_SYMLINK_NOFOLLOW)<0) { result=-errno; break; }
        size_t n=strlen(name);
        if (S_ISREG(st.st_mode) && st.st_nlink==1 && n>4 && !strcmp(name+n-4,".enc")) n-=4;
        else if (!S_ISDIR(st.st_mode)) continue;
        char *copy=malloc(n+1);
        if (!copy) { result=-ENOMEM; break; }
        memcpy(copy,name,n); copy[n]=0;
        char **grown=realloc(names,(count+1)*sizeof(*names));
        if (!grown) { free(copy); result=-ENOMEM; break; }
        names=grown; names[count++]=copy;
    }
    closedir(dir);
    if (!result) {
        if (count>1) qsort(names,count,sizeof(*names),compare_names);
        for (size_t i=1;i<count;++i) if (!strcmp(names[i-1],names[i])) result=-EIO;
    }
    if (!result) {
        size_t total=count+2;
        for (size_t i=offset;i<total;++i) {
            const char *name=i==0 ? "." : i==1 ? ".." : names[i-2];
            if (emit(context,name,i+1)) break;
        }
    }
    for (size_t i=0;i<count;++i) free(names[i]);
    free(names); return result;
}

int fk_backing_list(struct fk_backing *b, const char *path, size_t offset,
                    fk_directory_emit emit, void *context)
{
    int fd=fk_backing_directory(b,path);
    if (fd<0) return fd;
    int result=fk_backing_list_open(fd,offset,emit,context);
    close(fd); return result;
}
