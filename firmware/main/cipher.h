/*
 * =============================================================================
 *  cipher.h - Transmitter and receiver of the link: AES-128 in CTR or CBC
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *
 *  It is the same logic as simulation/cipher_sim.c (tx_sample and rx_byte).
 *  The only thing that changes is the AES calls: instead of aes128.c (the AES
 *  of the simulation) it uses the ESP-IDF library, which encrypts with the
 *  ESP32 HARDWARE AES ACCELERATOR (aes/esp_aes.h):
 *
 *      simulation (aes128.c)        firmware (ESP-IDF, in hardware)
 *      aes128_ctr()            ->   esp_aes_crypt_ctr()
 *      aes128_cbc_encrypt()    ->   esp_aes_crypt_cbc(..., ESP_AES_ENCRYPT, ...)
 *      aes128_cbc_decrypt()    ->   esp_aes_crypt_cbc(..., ESP_AES_DECRYPT, ...)
 *
 *  The functions have the same shape: the counter, the keystream and the
 *  position (CTR) and the previous block (CBC) are kept by each endpoint, and
 *  the library updates them on every call.
 *
 *  Each endpoint (transmitter and receiver) has ITS OWN state and its own
 *  copy of the key, as if they were two separate devices: the receiver only
 *  sees the bytes that arrive on RX2.
 *
 *  Format of a sample on the wire: 2 bytes, least significant byte
 *  first (little-endian, as it is stored in the ESP32 memory). 8 samples
 *  are 16 bytes, exactly one AES block: CBC needs no padding.
 * =============================================================================
 */
#ifndef CIPHER_H
#define CIPHER_H

#include <stddef.h>
#include <stdint.h>

#include "aes/esp_aes.h"     /* ESP-IDF library: hardware AES */

#define BYTES_PER_SAMPLE     2
#define AES_BLOCK            16                                  /* bytes     */
#define SAMPLES_PER_BLOCK    (AES_BLOCK / BYTES_PER_SAMPLE)      /* 8 samples */

/* ADC samples are 12 bits wide: a decrypted word greater than this
 * cannot come from the ADC (the receiver uses this to notice that it lost
 * sync). */
#define MAX_SAMPLE           4095

/* The accelerator reads and writes 32 bits at a time: everything passed to the
 * library must be aligned to 4 bytes (otherwise the ESP32 resets
 * with a "LoadStoreAlignment" error). */
#define ALIGNED4             __attribute__((aligned(4)))

typedef enum {
    CIPHER_NONE = 0,   /* plain (unencrypted): the sample travels as is  */
    CIPHER_CTR  = 1,   /* AES-128 CTR: sample by sample (2 bytes)        */
    CIPHER_CBC  = 2,   /* AES-128 CBC: blocks of 8 samples (16 bytes)    */
} cipher_t;

/* State of one endpoint of the link (transmitter or receiver). */
typedef struct {
    cipher_t        mode;
    esp_aes_context aes;                     /* the key, for the library                    */
    uint8_t  counter[16]      ALIGNED4;      /* CTR: next counter block (nonce_counter)     */
    uint8_t  stream_block[16] ALIGNED4;      /* CTR: keystream of the current block (stream_block) */
    size_t   pos;                            /* CTR: keystream bytes already used (nc_off)  */
    uint8_t  iv[16]           ALIGNED4;      /* CBC: last encrypted block (the IV at start) */
    uint8_t  block[16]        ALIGNED4;      /* accumulated bytes (TX: samples; RX: received) */
    uint8_t  out[16]          ALIGNED4;      /* CBC: block returned by the library          */
    uint8_t  fill;                           /* how many bytes are in 'block'               */
    uint32_t errors;                         /* library calls that returned an error        */
} endpoint_t;

/* Short name ("CTR", "CBC", "plain") and description for the console. */
const char *cipher_name(cipher_t mode);
const char *cipher_description(cipher_t mode);

/*
 * Prepares an endpoint for a new session. The transmitter and the receiver are
 * initialized with the SAME values:
 *   key               AES-128 key (16 bytes)
 *   initial_counter   first CTR counter block (ignored in the other modes)
 *   iv                CBC initialization vector (ignored in the other modes)
 */
void endpoint_init(endpoint_t *e, cipher_t mode, const uint8_t key[16],
                   const uint8_t initial_counter[16], const uint8_t iv[16]);

/*
 * TRANSMITTER: one ADC sample goes in and 0, 2 or 16 bytes come out for the UART.
 *   CTR / plain: always 2 bytes (sent as soon as the sample is taken).
 *   CBC: 0 bytes while the block is being collected; 16 bytes with the eighth sample.
 * Returns how many bytes it wrote to 'out' (which has room for 16).
 */
size_t tx_sample(endpoint_t *tx, uint16_t sample, uint8_t out[AES_BLOCK]);

/*
 * RECEIVER: one byte from the UART goes in. When it completes a sample (CTR,
 * plain) or a block (CBC), it decrypts. Returns how many samples came out
 * (0, 1 or 8) and writes them to:
 *   samples   the decrypted sample (must be equal to the ADC sample)
 *   words     the 16-bit word as it travelled on the wire (eavesdrop mode)
 */
int rx_byte(endpoint_t *rx, uint8_t byte,
            uint16_t samples[SAMPLES_PER_BLOCK], uint16_t words[SAMPLES_PER_BLOCK]);

/* Encrypts ONE 16-byte block with the key (bare AES-128, with
 * esp_aes_crypt_ecb). Used to build the IV of each CBC session.
 * NOTE: this is not encrypting the signal in ECB mode (that is not in the firmware); it is
 * the single-block AES operation, which the library calls "ecb".
 * Returns 0 on success. */
int encrypt_one_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16]);

/*
 * Self-test with official vectors, going through tx_sample() and rx_byte()
 * (the same path as the signal) and through the hardware AES:
 *   - FIPS-197 C.1 (one block, encryption and decryption)
 *   - NIST SP 800-38A F.5.1 (CTR) and F.2.1 (CBC): 4 blocks = 32 samples
 * Returns the number of checks that failed (0 = all good).
 */
int cipher_self_test(void);

#endif /* CIPHER_H */
