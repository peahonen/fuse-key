#include "snapshot.h"
#include <errno.h>
#include <fcntl.h>
#include <openssl/rand.h>
#include <openssl/evp.h>
#include <stdio.h>
#include <string.h>
#include <dirent.h>
#include <ctype.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>

int fk_snapshot_staging_file(int parent, char name[33])
{
    unsigned char random[12];
    for (int attempt=0;attempt<8;++attempt) {
        if (RAND_bytes(random,sizeof(random))!=1) return -EIO;
        memcpy(name,".fk-tmp-",8);
        for (size_t i=0;i<sizeof(random);++i)
            (void)snprintf(name+8+2*i,3,"%02x",random[i]);
        int fd=openat(parent,name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
        if (fd>=0) return fd;
        if (errno!=EEXIST) return -errno;
    }
    return -EEXIST;
}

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

#define FK_JOURNAL_FIXED 52u
#define FK_JOURNAL_FOOTER 40u
struct fk_journal_entry { uint64_t offset; uint32_t length; };

static int digest_init(EVP_MD_CTX **ctx)
{
    *ctx=EVP_MD_CTX_new();
    return !*ctx || EVP_DigestInit_ex(*ctx,EVP_sha256(),NULL)!=1 ? -EIO : 0;
}
static int digest_update(EVP_MD_CTX *ctx, const void *data, size_t size)
{ return EVP_DigestUpdate(ctx,data,size)==1 ? 0 : -EIO; }
static int digest_final(EVP_MD_CTX *ctx, unsigned char digest[32])
{
    unsigned int size=0;
    return EVP_DigestFinal_ex(ctx,digest,&size)==1 && size==32 ? 0 : -EIO;
}
static void journal_name(const unsigned char uuid[16], char name[45])
{
    memcpy(name,".fk-journal-",12);
    for (size_t i=0;i<16;++i) (void)snprintf(name+12+2*i,3,"%02x",uuid[i]);
}
static int journal_write_digest(int fd, EVP_MD_CTX *digest, const void *bytes,
                                size_t size, uint64_t *offset)
{
    int result=digest_update(digest,bytes,size);
    if (!result) result=fk_snapshot_write_exact(fd,bytes,size,*offset);
    if (!result) *offset+=(uint64_t)size;
    return result;
}
static int journal_save_range(int journal, int source, EVP_MD_CTX *digest,
                              uint64_t offset, uint32_t length, uint64_t *position)
{
    unsigned char descriptor[12], buffer[8192];
    fk_put64(descriptor,offset); fk_put32(descriptor+8,length);
    int result=journal_write_digest(journal,digest,descriptor,sizeof(descriptor),position);
    for (uint32_t done=0;!result && done<length;) {
        size_t count=length-done;
        if (count>sizeof(buffer)) count=sizeof(buffer);
        result=fk_snapshot_read_exact(source,buffer,count,offset+done);
        if (!result) result=journal_write_digest(journal,digest,buffer,count,position);
        done+=(uint32_t)count;
    }
    OPENSSL_cleanse(buffer,sizeof(buffer));
    return result;
}

static int journal_prepare(struct fk_node *n, uint64_t new_end,
                           const struct fk_journal_entry *entries, uint32_t count,
                           int *journal_fd, char name[45], unsigned char digest_out[32],
                           uint64_t *body_end)
{
    journal_name(n->header.uuid,name);
    int fd=openat(n->parent_fd,name,O_CREAT|O_EXCL|O_RDWR|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -errno;
    unsigned char fixed[FK_JOURNAL_FIXED]={0};
    memcpy(fixed,"FKJNL001",8); memcpy(fixed+8,n->header.uuid,16);
    fk_put64(fixed+24,n->end); fk_put64(fixed+32,new_end);
    fixed[40]=(unsigned char)(strlen(n->name)>>8); fixed[41]=(unsigned char)strlen(n->name);
    fk_put32(fixed+42,count); fk_put32(fixed+48,(uint32_t)n->data_offset);
    EVP_MD_CTX *digest=NULL;
    int result=digest_init(&digest); uint64_t position=0;
    if (!result) result=journal_write_digest(fd,digest,fixed,sizeof(fixed),&position);
    if (!result) result=journal_write_digest(fd,digest,n->name,strlen(n->name),&position);
    for (uint32_t i=0;!result && i<count;++i)
        result=journal_save_range(fd,n->fd,digest,entries[i].offset,entries[i].length,&position);
    if (!result) result=digest_final(digest,digest_out);
    EVP_MD_CTX_free(digest);
    unsigned char footer[FK_JOURNAL_FOOTER];
    memcpy(footer,"FKJPREP1",8); memcpy(footer+8,digest_out,32);
    if (!result) result=fk_snapshot_write_exact(fd,footer,sizeof(footer),position);
    if (!result && fsync(fd)<0) result=-errno;
    if (!result && fsync(n->parent_fd)<0) result=-errno;
    if (result) {
        close(fd); (void)unlinkat(n->parent_fd,name,0); (void)fsync(n->parent_fd);
        return result;
    }
    *journal_fd=fd; *body_end=position; return 0;
}

static int restore_journal(int parent, int journal, int target, uint64_t body_end,
                           uint32_t count, uint64_t old_end)
{
    uint64_t position=FK_JOURNAL_FIXED;
    unsigned char fixed[FK_JOURNAL_FIXED];
    int result=fk_snapshot_read_exact(journal,fixed,sizeof(fixed),0);
    uint16_t name_length=(uint16_t)(((uint16_t)fixed[40]<<8)|fixed[41]);
    position+=name_length;
    unsigned char descriptor[12], buffer[8192];
    for (uint32_t i=0;!result && i<count;++i) {
        result=fk_snapshot_read_exact(journal,descriptor,sizeof(descriptor),position);
        if (result) break;
        uint64_t offset=fk_get64(descriptor); uint32_t length=fk_get32(descriptor+8);
        position+=sizeof(descriptor);
        for (uint32_t done=0;!result && done<length;) {
            size_t chunk=length-done; if (chunk>sizeof(buffer)) chunk=sizeof(buffer);
            result=fk_snapshot_read_exact(journal,buffer,chunk,position+done);
            if (!result) result=fk_snapshot_write_exact(target,buffer,chunk,offset+done);
            done+=(uint32_t)chunk;
        }
        position+=length;
    }
    OPENSSL_cleanse(buffer,sizeof(buffer));
    if (!result && position!=body_end) result=-EIO;
    if (!result && ftruncate(target,(off_t)old_end)<0) result=-errno;
    if (!result && fsync(target)<0) result=-errno;
    (void)parent;
    return result;
}

static int committed_file_valid(int fd, uint64_t end, const unsigned char uuid[16])
{
    unsigned char prefix[80], trailer[40], bytes[FK_HEADER_MAX];
    struct fk_header header;
    size_t length=0;
    if (fk_snapshot_read_exact(fd,prefix,sizeof(prefix),0) ||
        fk_header_length(prefix,&length) || fk_snapshot_read_exact(fd,bytes,length,0) ||
        fk_header_decode(bytes,length,&header) || memcmp(header.uuid,uuid,16) ||
        fk_backing_size(header.size,length)!=end ||
        fk_snapshot_read_exact(fd,trailer,sizeof(trailer),end-40) ||
        memcmp(trailer,"FKCOMMIT",8)) return 0;
    return 1;
}

static int recover_journal(int parent, const char *journal_path)
{
    int journal=openat(parent,journal_path,O_RDWR|O_NOFOLLOW|O_CLOEXEC);
    if (journal<0) return -errno;
    struct stat js={0};
    int result=fstat(journal,&js)<0 ? -errno : 0;
    if (!result && (!S_ISREG(js.st_mode) || js.st_nlink!=1)) result=-EIO;
    unsigned char fixed[FK_JOURNAL_FIXED]={0};
    if (!result && js.st_size<(off_t)sizeof(fixed)) {
        close(journal); if (unlinkat(parent,journal_path,0)<0) return -errno;
        return fsync(parent)<0 ? -errno : 0;
    }
    if (!result) result=fk_snapshot_read_exact(journal,fixed,sizeof(fixed),0);
    if (!result && memcmp(fixed,"FKJNL001",8)) result=-EIO;
    uint16_t name_length=(uint16_t)(((uint16_t)fixed[40]<<8)|fixed[41]);
    uint32_t count=fk_get32(fixed+42), header_length=fk_get32(fixed+48);
    uint64_t old_end=fk_get64(fixed+24), new_end=fk_get64(fixed+32);
    if (!result && (!name_length || name_length>255 || count<2 ||
        count>(uint64_t)js.st_size/12u ||
        header_length<112 || header_length>FK_HEADER_MAX || old_end<40+header_length ||
        old_end>(uint64_t)FK_FILE_MAX+FK_HEADER_MAX+44*fk_block_count(FK_FILE_MAX)+40 ||
        new_end<40+header_length ||
        new_end>(uint64_t)FK_FILE_MAX+FK_HEADER_MAX+44*fk_block_count(FK_FILE_MAX)+40)) result=-EIO;
    if (!result && (uint64_t)js.st_size<FK_JOURNAL_FIXED+(uint64_t)name_length) {
        close(journal); if (unlinkat(parent,journal_path,0)<0) return -errno;
        return fsync(parent)<0 ? -errno : 0;
    }
    char target_name[256]={0};
    if (!result) result=fk_snapshot_read_exact(journal,target_name,name_length,FK_JOURNAL_FIXED);
    if (!result) {
        target_name[name_length]=0;
        if (memchr(target_name,'/',name_length) || !strcmp(target_name,".") ||
            !strcmp(target_name,"..") || name_length<4 ||
            memcmp(target_name+name_length-4,".enc",4)) result=-EIO;
    }
    uint64_t body_end=FK_JOURNAL_FIXED+(uint64_t)name_length;
    EVP_MD_CTX *digest=NULL;
    if (!result) result=digest_init(&digest);
    unsigned char buffer[8192], descriptor[12]; int incomplete=0;
    if (!result) result=digest_update(digest,fixed,sizeof(fixed));
    if (!result) result=digest_update(digest,target_name,name_length);
    for (uint32_t i=0;!result && i<count;++i) {
        if (body_end+sizeof(descriptor)>(uint64_t)js.st_size) { incomplete=1; break; }
        result=fk_snapshot_read_exact(journal,descriptor,sizeof(descriptor),body_end);
        if (result) break;
        uint64_t offset=fk_get64(descriptor); uint32_t length=fk_get32(descriptor+8);
        if (!length || offset>old_end || (uint64_t)length>old_end-offset) { result=-EIO; break; }
        if (body_end+sizeof(descriptor)+(uint64_t)length>(uint64_t)js.st_size) { incomplete=1; break; }
        result=digest_update(digest,descriptor,sizeof(descriptor));
        body_end+=sizeof(descriptor);
        for (uint32_t done=0;!result && done<length;) {
            size_t chunk=length-done; if (chunk>sizeof(buffer)) chunk=sizeof(buffer);
            result=fk_snapshot_read_exact(journal,buffer,chunk,body_end+done);
            if (!result) result=digest_update(digest,buffer,chunk);
            done+=(uint32_t)chunk;
        }
        body_end+=length;
    }
    unsigned char checksum[32]={0}, footer[FK_JOURNAL_FOOTER];
    if (!result) result=digest_final(digest,checksum);
    EVP_MD_CTX_free(digest);
    if (!result && !incomplete) {
        unsigned char descriptor0[12], header_bytes[FK_HEADER_MAX];
        uint64_t header_data=FK_JOURNAL_FIXED+(uint64_t)name_length+sizeof(descriptor0);
        struct fk_header old_header; size_t decoded_length=0;
        result=fk_snapshot_read_exact(journal,descriptor0,sizeof(descriptor0),
                                      FK_JOURNAL_FIXED+(uint64_t)name_length);
        if (!result && (fk_get64(descriptor0)!=0 || fk_get32(descriptor0+8)!=header_length)) result=-EIO;
        if (!result) result=fk_snapshot_read_exact(journal,header_bytes,header_length,header_data);
        if (!result && (fk_header_length(header_bytes,&decoded_length) ||
            decoded_length!=header_length || fk_header_decode(header_bytes,header_length,&old_header) ||
            memcmp(old_header.uuid,fixed+8,16) || fk_backing_size(old_header.size,header_length)!=old_end))
            result=-EIO;
    }
    int prepared=0, committed=0;
    if (!result && !incomplete && (uint64_t)js.st_size>=body_end+FK_JOURNAL_FOOTER) {
        result=fk_snapshot_read_exact(journal,footer,sizeof(footer),body_end);
        if (!result && !memcmp(footer,"FKJPREP1",8)) {
            if (CRYPTO_memcmp(footer+8,checksum,32)) result=-EIO;
            else prepared=1;
        }
    }
    if (!result && !incomplete && prepared && (uint64_t)js.st_size==body_end+2*FK_JOURNAL_FOOTER) {
        result=fk_snapshot_read_exact(journal,footer,sizeof(footer),body_end+FK_JOURNAL_FOOTER);
        if (!result && memcmp(footer,"FKJCOMT1",8)) result=-EIO;
        if (!result && CRYPTO_memcmp(footer+8,checksum,32)) result=-EIO;
        if (!result) committed=1;
    }
    if (!result && prepared && (uint64_t)js.st_size>body_end+2*FK_JOURNAL_FOOTER) result=-EIO;
    if (!result && prepared) {
        char expected_name[45];
        journal_name(fixed+8,expected_name);
        if (strcmp(expected_name,journal_path)) result=-EIO;
        int target=-1;
        if (!result) {
            target=openat(parent,target_name,O_RDWR|O_NOFOLLOW|O_CLOEXEC);
            if (target<0) result=-errno;
        }
        if (!result) {
            struct stat target_stat;
            if (fstat(target,&target_stat)<0) result=-errno;
            else if (!S_ISREG(target_stat.st_mode) || target_stat.st_nlink!=1) result=-EIO;
        }
        if (!result && committed) {
            if (!committed_file_valid(target,new_end,fixed+8)) result=-EIO;
            if (!result && ftruncate(target,(off_t)new_end)<0) result=-errno;
            if (!result && fsync(target)<0) result=-errno;
        } else if (!result) {
            result=restore_journal(parent,journal,target,body_end,count,old_end);
        }
        if (target>=0) close(target);
    }
    OPENSSL_cleanse(checksum,sizeof(checksum)); OPENSSL_cleanse(buffer,sizeof(buffer));
    close(journal);
    if (result) return result;
    if (unlinkat(parent,journal_path,0)<0) return -errno;
    return fsync(parent)<0 ? -errno : 0;
}

static int journal_entry_name(const char *name)
{
    if (strlen(name)!=44 || memcmp(name,".fk-journal-",12)) return 0;
    for (size_t i=12;i<44;++i) if (!isxdigit((unsigned char)name[i])) return 0;
    return 1;
}
static int staging_entry_name(const char *name)
{
    if (strlen(name)!=32 || memcmp(name,".fk-tmp-",8)) return 0;
    for (size_t i=8;i<32;++i) if (!isxdigit((unsigned char)name[i])) return 0;
    return 1;
}
static int recover_directory(int directory)
{
    int copy=dup(directory);
    if (copy<0) return -errno;
    DIR *dir=fdopendir(copy);
    if (!dir) { int error=-errno; close(copy); return error; }
    struct dirent *item; int result=0;
    for (;;) {
        errno=0; item=readdir(dir);
        if (!item) { if (errno) result=-errno; break; }
        if (!strcmp(item->d_name,".") || !strcmp(item->d_name,"..")) continue;
        struct stat st;
        if (fstatat(directory,item->d_name,&st,AT_SYMLINK_NOFOLLOW)<0) { result=-errno; break; }
        if (journal_entry_name(item->d_name) && S_ISREG(st.st_mode)) {
            result=recover_journal(directory,item->d_name);
            if (result) break;
        } else if (staging_entry_name(item->d_name) && S_ISREG(st.st_mode) && st.st_nlink==1) {
            if (unlinkat(directory,item->d_name,0)<0 || fsync(directory)<0) {
                result=-errno; break;
            }
        } else if (S_ISDIR(st.st_mode)) {
            int child=openat(directory,item->d_name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
            if (child<0) { result=-errno; break; }
            result=recover_directory(child); close(child);
            if (result) break;
        }
    }
    closedir(dir); return result;
}
int fk_snapshot_recover(int backing_fd)
{ return backing_fd<0 ? -EINVAL : recover_directory(backing_fd); }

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
                       size_t size, uint64_t offset, int power_loss_protection)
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
    uint64_t new_end=fk_backing_size(next->size,length);
    int journaled=power_loss_protection && n->parent_fd>=0;
    uint64_t old_count=fk_block_count(n->header.size);
    uint32_t entries_count=3;
    for (uint64_t i=first;i<limit;++i) {
        uint64_t base=i*FK_BLOCK_SIZE;
        uint64_t lo=offset>base ? offset : base;
        uint64_t hi=offset+size<base+FK_BLOCK_SIZE ? offset+size : base+FK_BLOCK_SIZE;
        if (((size && hi>lo) || fk_block_length(n->header.size,i)!=fk_block_length(next->size,i)) &&
            i<old_count) ++entries_count;
    }
    struct fk_journal_entry *entries=NULL;
    int journal_fd=-1; char journal_path[45]={0}; unsigned char journal_hash[32]={0};
    uint64_t journal_body_end=0;
    if (journaled) {
        entries=calloc(entries_count,sizeof(*entries));
        if (!entries) return -ENOMEM;
        uint32_t at=0;
        entries[at++]=(struct fk_journal_entry){0,(uint32_t)n->data_offset};
        entries[at++]=(struct fk_journal_entry){n->end-40,40};
        uint64_t new_trailer=new_end-40;
        if (new_trailer<n->end) {
            uint64_t available=n->end-new_trailer;
            entries[at++]=(struct fk_journal_entry){new_trailer,(uint32_t)(available<40 ? available : 40)};
        }
        for (uint64_t i=first;i<limit;++i) {
            uint64_t base=i*FK_BLOCK_SIZE;
            uint64_t lo=offset>base ? offset : base;
            uint64_t hi=offset+size<base+FK_BLOCK_SIZE ? offset+size : base+FK_BLOCK_SIZE;
            size_t old_length=fk_record_length(n->header.size,i);
            size_t new_length=fk_record_length(next->size,i);
            if (((size && hi>lo) || old_length!=new_length) && old_length)
                entries[at++]=(struct fk_journal_entry){length+i*FK_BLOCK_RECORD,(uint32_t)old_length};
        }
        entries_count=at;
        result=journal_prepare(n,new_end,entries,entries_count,&journal_fd,journal_path,
                               journal_hash,&journal_body_end);
        if (result) { free(entries); return result; }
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
    if (!result) result=fk_commit_mac(next,n->fek,trailer+8);
    if (!result) {
        touched=1;
        result=fk_snapshot_write_exact(n->fd,header,length,0);
    }
    if (!result) result=fk_snapshot_write_exact(n->fd,trailer,sizeof(trailer),new_end-40);
    if (!result && !journaled && ftruncate(n->fd,(off_t)new_end)<0) result=-errno;
    if (!result && fsync(n->fd)<0) result=-errno;
    if (!result && journaled) {
        unsigned char commit[FK_JOURNAL_FOOTER];
        memcpy(commit,"FKJCOMT1",8); memcpy(commit+8,journal_hash,32);
        result=fk_snapshot_write_exact(journal_fd,commit,sizeof(commit),journal_body_end+FK_JOURNAL_FOOTER);
        if (!result && fsync(journal_fd)<0) result=-errno;
        if (!result && ftruncate(n->fd,(off_t)new_end)<0) result=-errno;
        if (!result && fsync(n->fd)<0) result=-errno;
    }
    if (result) {
        if (journaled) { n->failed=1; close(journal_fd); free(entries); }
        else if (touched) n->failed=1;
        return result;
    }
    n->header=*next; n->end=new_end;
    if (journaled) {
        close(journal_fd); free(entries);
        if (unlinkat(n->parent_fd,journal_path,0)<0) { n->failed=1; return -errno; }
        if (fsync(n->parent_fd)<0) { n->failed=1; return -errno; }
    }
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
