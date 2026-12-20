/*
 * =============================================================================
 *  aes128.h - AES-128 (FIPS-197) and the ECB, CBC and CTR modes (NIST SP 800-38A)
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *
 *  WHAT IS THIS FOR?
 *  It is the AES implementation used by the PC SIMULATION. The ESP32 does NOT
 *  use this file: there, encryption is done by the hardware AES accelerator,
 *  through the ESP-IDF library (esp_aes.h).
 *
 *  It was written following the standard, instead of using a library, for two
 *  reasons:
 *    1. So that the simulation builds on any PC with just gcc (without installing
 *       OpenSSL).
 *    2. To show what AES does inside (useful for the theoretical background).
 *
 *  Why it can be trusted:
 *    - test_aes.c tests it with the official FIPS-197 and
 *      NIST SP 800-38A vectors (ECB, CBC and CTR).
 *    - verify_with_openssl.py encrypts the same signal with OpenSSL and compares
 *      byte by byte.
 *  It is NOT meant for real use: it is not protected against side-channel attacks
 *  (for example, measuring timing or power consumption while it encrypts).
 *
 *  The mode functions have the same shape as those of esp_aes.h in
 *  ESP-IDF (esp_aes_crypt_cbc / esp_aes_crypt_ctr), so moving to the firmware
 *  means replacing one call with the other.
 * =============================================================================
 */
#ifndef AES128_H
#define AES128_H

#include <stddef.h>
#include <stdint.h>

#define AES_BLOCK_SIZE 16   /* bytes per block: AES always works on 128 bits */

/* Context: the 11 round keys (the original key + 10 derived ones). */
typedef struct {
    uint8_t round_keys[176];
} aes128_ctx;

/* Expands the 16-byte key (key expansion of FIPS-197, section 5.2). */
void aes128_init(aes128_ctx *ctx, const uint8_t key[16]);

/* Encrypts / decrypts ONE 16-byte block. Input and output may be the same buffer. */
void aes128_encrypt_block(const aes128_ctx *ctx, const uint8_t in[16], uint8_t out[16]);
void aes128_decrypt_block(const aes128_ctx *ctx, const uint8_t in[16], uint8_t out[16]);

/*
 * ECB: each block is encrypted separately with the same key.
 * len must be a multiple of 16 (returns -1 if it is not, 0 on success).
 * Only used as a COUNTEREXAMPLE: equal blocks give equal ciphertexts.
 */
int aes128_ecb_encrypt(const aes128_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len);
int aes128_ecb_decrypt(const aes128_ctx *ctx, const uint8_t *in, uint8_t *out, size_t len);

/*
 * CBC: each block is mixed (XOR) with the previous encrypted block before
 * encrypting it. len must be a multiple of 16 (returns -1 if it is not).
 * iv is UPDATED: on return it holds the last encrypted block, so it can be
 * called block by block (which is what the transmitter does with each group of
 * 8 samples).
 */
int aes128_cbc_encrypt(const aes128_ctx *ctx, uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len);
int aes128_cbc_decrypt(const aes128_ctx *ctx, uint8_t iv[16],
                       const uint8_t *in, uint8_t *out, size_t len);

/*
 * CTR: a COUNTER is encrypted and the result (the "keystream") is XORed with
 * the data. len can be anything, even 2 bytes (one sample): that is why it
 * allows encrypting sample by sample. Encrypting and decrypting are the same operation.
 *   counter:      counter block; it is incremented (big-endian, 128 bits) every
 *                 time a keystream block is used up.
 *   stream_block: keystream of the current block.
 *   pos:          how many bytes of the current keystream block were already used (0..15).
 *                 Starts at 0.
 */
void aes128_ctr(const aes128_ctx *ctx, uint8_t counter[16], uint8_t stream_block[16], size_t *pos,
                const uint8_t *in, uint8_t *out, size_t len);

#endif /* AES128_H */
