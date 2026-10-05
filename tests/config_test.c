/*
 * Validate mode and key-option parsing before mounting; incomplete or conflicting
 * arguments must fail.
 */
#include "fuse_key/config.h"
#include <stdio.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr,"line %d: %s\n",__LINE__,#x); exit(1); } } while (0)
int main(void)
{
    /* Build argument arrays directly so parser behavior is independent of shell quoting. */
    struct fk_config c;
    char *valid[] = {"fk","--backing","/tmp","--mode","write","--public-key","one","--public-key","two","-f","--power-loss-protection","/mnt"};
    /* Write mode accepts multiple recipients, foreground operation, and optional journaling. */
    CHECK(fk_config_parse(12,valid,&c)==0 && c.public_count==2 && c.writable &&
          c.foreground && c.power_loss_protection);
    /*
     * Every truncated required-argument prefix must fail instead of producing a partial
     * configuration.
     */
    for (int n=1;n<9;++n) CHECK(fk_config_parse(n,valid,&c)<0);
    /* Read mode requires a private key and must disable mutations. */
    char *read[] = {"fk","--backing","/tmp","--mode","read","--private-key","key","/mnt"};
    CHECK(fk_config_parse(8,read,&c)==0 && !c.writable && !c.power_loss_protection);
    char *read_with_protection[]={"fk","--backing","/tmp","--mode","read","--private-key","key","--power-loss-protection","/mnt"};
    CHECK(fk_config_parse(9,read_with_protection,&c)<0);
    /* Reject unknown modes rather than silently selecting a default. */
    read[4]="bad"; CHECK(fk_config_parse(8,read,&c)<0); read[4]="read";
    /* A public key cannot satisfy read mode because it cannot unwrap an existing FEK. */
    read[5]="--public-key"; CHECK(fk_config_parse(8,read,&c)<0);
    /* Reject conflicting singleton modes and an empty invocation. */
    char *dup[]={"fk","--mode","write","--mode","read","/mnt"};
    CHECK(fk_config_parse(6,dup,&c)<0);
    CHECK(fk_config_parse(0,NULL,&c)<0);
    return 0;
}
