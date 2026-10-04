#include "fuse_key/crypto.h"
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <errno.h>
#include <string.h>
int fk_fek_generate(unsigned char fek[32])
{
    if (!fek) return -EINVAL;
    if (RAND_priv_bytes(fek,32)!=1) { OPENSSL_cleanse(fek,32); return -EIO; }
    return 0;
}
static EVP_PKEY_CTX *wrap_context(EVP_PKEY *pkey, int decrypt)
{
    EVP_PKEY_CTX *ctx=EVP_PKEY_CTX_new_from_pkey(NULL,pkey,NULL);
    if (!ctx) return NULL;
    int result=decrypt ? EVP_PKEY_decrypt_init(ctx) : EVP_PKEY_encrypt_init(ctx);
    if (result<=0 || EVP_PKEY_CTX_set_rsa_padding(ctx,RSA_PKCS1_OAEP_PADDING)<=0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md_name(ctx,"SHA256",NULL)<=0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md_name(ctx,"SHA256",NULL)<=0) {
        EVP_PKEY_CTX_free(ctx); return NULL;
    }
    return ctx;
}
int fk_fek_wrap(const unsigned char fek[32], const struct fk_key *keys, size_t count, struct fk_header *h)
{
    if (!fek || !keys || !h || !count || count>16) return -EINVAL;
    h->count=0;
    for (size_t i=0;i<count;++i) {
        if (!keys[i].pkey) return -ENOKEY;
        for (size_t j=0;j<i;++j) if (!memcmp(keys[i].id,keys[j].id,32)) return -EINVAL;
        EVP_PKEY_CTX *ctx=wrap_context(keys[i].pkey,0);
        if (!ctx) return -EIO;
        struct fk_recipient *r=&h->recipients[i]; size_t n=sizeof(r->wrapped);
        int result=EVP_PKEY_encrypt(ctx,r->wrapped,&n,fek,32);
        EVP_PKEY_CTX_free(ctx);
        if (result!=1 || n<256 || n>1024) { ERR_clear_error(); return -EIO; }
        memcpy(r->id,keys[i].id,32); r->size=(uint32_t)n; ++h->count;
    }
    return 0;
}
int fk_fek_unwrap(const struct fk_header *h, const struct fk_key *key, unsigned char fek[32])
{
    if (!h || !fek || h->count>16) return -EINVAL;
    OPENSSL_cleanse(fek,32);
    if (!key || !key->pkey || !key->private_key) return -ENOKEY;
    for (uint32_t i=0;i<h->count;++i) {
        const struct fk_recipient *r=&h->recipients[i];
        if (memcmp(r->id,key->id,32)) continue;
        if (r->size>1024) return -EBADMSG;
        EVP_PKEY_CTX *ctx=wrap_context(key->pkey,1); if (!ctx) return -EIO;
        unsigned char temporary[1024]; size_t n=sizeof(temporary);
        int result=EVP_PKEY_decrypt(ctx,temporary,&n,r->wrapped,r->size);
        EVP_PKEY_CTX_free(ctx);
        if (result==1 && n==32) memcpy(fek,temporary,32);
        OPENSSL_cleanse(temporary,sizeof(temporary)); ERR_clear_error();
        return result==1 && n==32 ? 0 : -EBADMSG;
    }
    return -ENOKEY;
}

static int header_digest(const struct fk_header *h, const unsigned char fek[32], int commit, unsigned char mac[32])
{
    unsigned char data[FK_HEADER_MAX+6]; size_t n;
    if (!h || !fek || !mac) return -EINVAL;
    size_t prefix=commit ? 6u : 0u;
    if (commit) memcpy(data,"commit",6);
    int result=fk_header_encode(h,data+prefix,FK_HEADER_MAX,&n); if (result) return result;
    size_t size=0;
    if (!commit) n-=32;
    return EVP_Q_mac(NULL,"HMAC",NULL,"SHA256",NULL,fek,32,data,n+prefix,mac,32,&size) && size==32 ? 0 : -EIO;
}
int fk_header_sign(struct fk_header *h, const unsigned char fek[32])
{ return h ? header_digest(h,fek,0,h->mac) : -EINVAL; }
int fk_header_verify(const struct fk_header *h, const unsigned char fek[32])
{
    unsigned char mac[32]; int result=header_digest(h,fek,0,mac);
    return result ? result : CRYPTO_memcmp(mac,h->mac,32) ? -EBADMSG : 0;
}
int fk_commit_mac(const struct fk_header *h, const unsigned char fek[32], unsigned char mac[32])
{ return header_digest(h,fek,1,mac); }
static void block_aad(const struct fk_header *h, uint64_t index, uint64_t generation, unsigned char aad[48])
{
    memcpy(aad,"FKBLOCK2",8); memcpy(aad+8,h->uuid,16); fk_put64(aad+24,index);
    fk_put64(aad+32,generation); fk_put64(aad+40,fk_block_length(h->size,index));
}
int fk_block_encrypt(const struct fk_header *h, const unsigned char fek[32], uint64_t index,
                     const unsigned char plain[FK_BLOCK_SIZE], unsigned char record[FK_BLOCK_RECORD])
{
    if (!h || !fek || !plain || !record || index>=fk_block_count(h->size)) return -EINVAL;
    size_t length=fk_block_length(h->size,index);
    if (!h->sequence) return -EINVAL;
    unsigned char aad[48]; block_aad(h,index,h->sequence,aad);
    fk_put64(record,index); fk_put64(record+8,h->sequence);
    if (RAND_bytes(record+16,12)!=1) return -EIO;
    EVP_CIPHER *cipher=EVP_CIPHER_fetch(NULL,"AES-256-GCM",NULL);
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(); int n=0,tail=0,result=-EIO;
    if (ctx && cipher && EVP_EncryptInit_ex2(ctx,cipher,fek,record+16,NULL)==1 &&
        EVP_EncryptUpdate(ctx,NULL,&n,aad,48)==1 &&
        EVP_EncryptUpdate(ctx,record+28,&n,plain,(int)length)==1 && n==(int)length &&
        EVP_EncryptFinal_ex(ctx,record+28+n,&tail)==1 && tail==0 &&
        EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_GET_TAG,16,record+28+length)==1) result=0;
    EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(cipher); return result;
}
int fk_block_decrypt(const struct fk_header *h, const unsigned char fek[32], uint64_t index,
                     const unsigned char record[FK_BLOCK_RECORD], unsigned char plain[FK_BLOCK_SIZE])
{
    if (!h || !fek || !plain || !record || index>=fk_block_count(h->size)) return -EINVAL;
    if (fk_get64(record)!=index || !fk_get64(record+8) || fk_get64(record+8)>h->sequence) return -EBADMSG;
    size_t length=fk_block_length(h->size,index);
    unsigned char aad[48], temporary[FK_BLOCK_SIZE];
    block_aad(h,index,fk_get64(record+8),aad);
    EVP_CIPHER *cipher=EVP_CIPHER_fetch(NULL,"AES-256-GCM",NULL);
    EVP_CIPHER_CTX *ctx=EVP_CIPHER_CTX_new(); int n=0,tail=0,result=-EBADMSG;
    if (ctx && cipher && EVP_DecryptInit_ex2(ctx,cipher,fek,record+16,NULL)==1 &&
        EVP_DecryptUpdate(ctx,NULL,&n,aad,48)==1 &&
        EVP_DecryptUpdate(ctx,temporary,&n,record+28,(int)length)==1 && n==(int)length &&
        EVP_CIPHER_CTX_ctrl(ctx,EVP_CTRL_GCM_SET_TAG,16,(void *)(record+28+length))==1 &&
        EVP_DecryptFinal_ex(ctx,temporary+n,&tail)==1 && tail==0) {
        memcpy(plain,temporary,length);
        memset(plain+length,0,FK_BLOCK_SIZE-length); result=0;
    }
    OPENSSL_cleanse(temporary,sizeof(temporary)); EVP_CIPHER_CTX_free(ctx); EVP_CIPHER_free(cipher);
    ERR_clear_error(); return result;
}
