/*
 * Verify recipient FEK wrapping, header integrity, and full/partial AES-GCM block
 * authentication without leaking failed output.
 */
#include "fuse_key/crypto.h"
#include "test_keys.h"
#include <errno.h>
#include <string.h>
int main(void)
{
    /*
     * Use two recipients and a third unrelated key to cover successful and unavailable-key
     * unwrapping.
     */
    struct test_keys paths[3]; struct fk_key pub[3],priv[3];
    for (int i=0;i<3;++i) { test_keys_make(&paths[i]); CHECK(fk_key_load(paths[i].pub,0,&pub[i])==0); CHECK(fk_key_load(paths[i].priv,1,&priv[i])==0); }
    /*
     * Generate one FEK, wrap it for both recipients, and require each private key to
     * recover identical bytes.
     */
    unsigned char fek[32],out[32]; struct fk_header h={0};
    CHECK(fk_fek_generate(fek)==0); CHECK(fk_fek_wrap(fek,pub,2,&h)==0 && h.count==2);
    for (int i=0;i<2;++i) CHECK(fk_fek_unwrap(&h,&priv[i],out)==0 && !memcmp(fek,out,32));
    /*
     * An unmatched key returns ENOKEY and clears the output instead of leaving previous
     * key material.
     */
    CHECK(fk_fek_unwrap(&h,&priv[2],out)==-ENOKEY);
    for (int i=0;i<32;++i) CHECK(out[i]==0);
    /*
     * Sign a complete header; changes to permissions or wrapped keys must invalidate its
     * MAC.
     */
    h.size=FK_BLOCK_SIZE; h.sequence=1; h.mode=0600;
    CHECK(fk_header_sign(&h,fek)==0 && fk_header_verify(&h,fek)==0);
    h.mode^=1; CHECK(fk_header_verify(&h,fek)==-EBADMSG); h.mode^=1;
    h.recipients[1].wrapped[0]^=1; CHECK(fk_header_verify(&h,fek)==-EBADMSG); h.recipients[1].wrapped[0]^=1;
    /*
     * Round-trip a full block and encrypt it again to check fresh nonces for identical
     * plaintext.
     */
    unsigned char plain[FK_BLOCK_SIZE],decoded[FK_BLOCK_SIZE],record[FK_BLOCK_RECORD],second[FK_BLOCK_RECORD];
    memset(plain,0x42,sizeof(plain)); CHECK(fk_block_encrypt(&h,fek,0,plain,record)==0);
    CHECK(fk_block_encrypt(&h,fek,0,plain,second)==0 && memcmp(record+16,second+16,12));
    CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==0 && !memcmp(plain,decoded,sizeof(plain)));
    /*
     * Tamper with index, generation, nonce, ciphertext, and tag one at a time; failure
     * must preserve the caller buffer.
     */
    size_t tamper[]={0,8,16,28,FK_BLOCK_RECORD-1};
    for (size_t i=0;i<sizeof(tamper)/sizeof(*tamper);++i) {
        record[tamper[i]]^=1; memset(decoded,0x7a,sizeof(decoded));
        CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG);
        for (size_t j=0;j<sizeof(decoded);++j) CHECK(decoded[j]==0x7a);
        record[tamper[i]]^=1;
    }
    /*
     * Bind ciphertext to file identity so a record cannot be transplanted under another
     * UUID.
     */
    h.uuid[0]^=1; CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG); h.uuid[0]^=1;
    /* Older untouched generations survive metadata updates, but not future/zero ones. */
    ++h.sequence; h.mode=0644; CHECK(fk_header_sign(&h,fek)==0);
    CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==0);
    fk_put64(record+8,0); CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG);
    fk_put64(record+8,3); CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG);
    fk_put64(record+8,1);
    /*
     * Partial records store only 23 ciphertext bytes plus overhead; successful decrypt
     * zeroes the unused plaintext tail.
     */
    h.size=23; CHECK(fk_header_sign(&h,fek)==0);
    CHECK(fk_block_encrypt(&h,fek,0,plain,record)==0);
    CHECK(fk_record_length(h.size,0)==67);
    CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==0 && !memcmp(plain,decoded,23));
    for (size_t i=23;i<sizeof(decoded);++i) CHECK(decoded[i]==0);
    /* The compact final tag must authenticate just as strictly as a full-block tag. */
    record[66]^=1; CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG); record[66]^=1;
    /*
     * Even a newly signed header cannot reinterpret old ciphertext with a different
     * authenticated block length.
     */
    ++h.size; CHECK(fk_header_sign(&h,fek)==0);
    CHECK(fk_block_decrypt(&h,fek,0,record,decoded)==-EBADMSG);
    --h.size;
    /*
     * Damage the matching wrapped FEK to verify OAEP integrity failure is distinct from an
     * unavailable key.
     */
    h.recipients[0].wrapped[0]^=1; CHECK(fk_fek_unwrap(&h,&priv[0],out)==-EBADMSG);
    /* Release temporary keys and explicitly cleanse the retained FEK. */
    for (int i=0;i<3;++i) { fk_key_clear(&pub[i]); fk_key_clear(&priv[i]); test_keys_remove(&paths[i]); }
    OPENSSL_cleanse(fek,32); return 0;
}
