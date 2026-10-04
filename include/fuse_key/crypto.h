#ifndef FK_CRYPTO_H
#define FK_CRYPTO_H
#include "fuse_key/keys.h"
#include "fuse_key/format.h"
int fk_fek_generate(unsigned char fek[32]);
int fk_fek_wrap(const unsigned char fek[32], const struct fk_key *keys, size_t count, struct fk_header *header);
int fk_fek_unwrap(const struct fk_header *header, const struct fk_key *key, unsigned char fek[32]);
int fk_header_sign(struct fk_header *header, const unsigned char fek[32]);
int fk_header_verify(const struct fk_header *header, const unsigned char fek[32]);
int fk_commit_mac(const struct fk_header *header, const unsigned char fek[32], unsigned char mac[32]);
/* Buffers have maximum capacity; serialize only fk_record_length bytes.
 * Decryption zeroes the unused plaintext tail after successful authentication. */
int fk_block_encrypt(const struct fk_header *header, const unsigned char fek[32], uint64_t index,
                     const unsigned char plain[FK_BLOCK_SIZE], unsigned char record[FK_BLOCK_RECORD]);
int fk_block_decrypt(const struct fk_header *header, const unsigned char fek[32], uint64_t index,
                     const unsigned char record[FK_BLOCK_RECORD], unsigned char plain[FK_BLOCK_SIZE]);
#endif
