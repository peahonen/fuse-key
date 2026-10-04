#ifndef FK_FORMAT_H
#define FK_FORMAT_H
#include <stdint.h>
#include <stddef.h>
#define FK_BLOCK_SIZE 65536u
#define FK_BLOCK_RECORD 65580u /* Maximum record size; final record may be shorter. */
#define FK_HEADER_MAX (80u + 16u * (36u + 1024u) + 32u)
#define FK_FILE_MAX (UINT64_C(1)<<40)
struct fk_recipient { unsigned char id[32]; uint32_t size; unsigned char wrapped[1024]; };
struct fk_header {
    unsigned char uuid[16];
    uint64_t size, sequence;
    uint32_t mode;
    int64_t mtime_sec;
    uint32_t mtime_nsec, count;
    struct fk_recipient recipients[16];
    unsigned char mac[32];
};
void fk_put32(unsigned char *p, uint32_t n);
void fk_put64(unsigned char *p, uint64_t n);
uint32_t fk_get32(const unsigned char *p);
uint64_t fk_get64(const unsigned char *p);
uint64_t fk_block_count(uint64_t size);
/* Lengths for validated plaintext sizes; invalid block indices return zero. */
size_t fk_block_length(uint64_t size, uint64_t index);
size_t fk_record_length(uint64_t size, uint64_t index);
uint64_t fk_backing_size(uint64_t size, size_t header_size);
int fk_header_encode(const struct fk_header *h, unsigned char *out, size_t capacity, size_t *size);
int fk_header_decode(const unsigned char *data, size_t size, struct fk_header *h);
/* Validate fixed prefix before allocating; returns total bounded header length. */
int fk_header_length(const unsigned char prefix[80], size_t *size);
#endif
