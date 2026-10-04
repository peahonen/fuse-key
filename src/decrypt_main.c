#include "fuse_key/decrypt.h"
#include <stdio.h>
#include <string.h>

static void usage(const char *program)
{
    fprintf(stderr,"usage: %s --private-key URI [--] FILE.enc [FILE.enc ...]\n",program);
}
int main(int argc, char *argv[])
{
    if (argc==2 && !strcmp(argv[1],"--help")) { usage(argv[0]); return 0; }
    if (argc<4 || strcmp(argv[1],"--private-key")) { usage(argv[0]); return 2; }
    int first=3;
    if (!strcmp(argv[first],"--")) ++first;
    if (first==argc) { usage(argv[0]); return 2; }
    struct fk_key key;
    int result=fk_key_load(argv[2],1,&key);
    if (result) { fprintf(stderr,"private key: %s\n",strerror(-result)); return 1; }
    int status=0;
    for (int i=first;i<argc;++i) {
        result=fk_decrypt_file(&key,argv[i]);
        if (result) { fprintf(stderr,"%s: %s\n",argv[i],strerror(-result)); status=1; }
    }
    fk_key_clear(&key);
    return status;
}
