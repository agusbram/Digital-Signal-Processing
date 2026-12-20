/*
 * =============================================================================
 *  cipher.c - Transmitter and receiver of the link: AES-128 in CTR or CBC
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *  See cipher.h. Derived from simulation/cipher_sim.c.
 *
 *  All the encryption is done by the ESP-IDF library with the hardware AES
 *  accelerator (aes/esp_aes.h). The modes are those of NIST SP 800-38A:
 *
 *    CTR:  keystream  = AES(T1) || AES(T2) || ...  (T = counter)
 *          ciphertext = sample XOR keystream       (2 bytes per sample)
 *          -> esp_aes_crypt_ctr() computes a new keystream block ONCE
 *             every 8 samples; in the other 7 it only does the XOR.
 *
 *    CBC:  C_i = AES(P_i XOR C_(i-1)),  C_0 = IV    (16 bytes = 8 samples)
 *          P_i = AES^-1(C_i) XOR C_(i-1)
 *          -> esp_aes_crypt_cbc() with one block per call; the IV passed to it
 *             is updated with the last encrypted block.
 * =============================================================================
 */
#include <string.h>

#include "sdkconfig.h"
#include "cipher.h"

#if !CONFIG_MBEDTLS_HARDWARE_AES
#error "Hardware AES is not enabled: idf.py menuconfig -> Component config -> mbedTLS -> Enable hardware AES acceleration (or CONFIG_MBEDTLS_HARDWARE_AES=y in sdkconfig.defaults)"
#endif

const char *cipher_name(cipher_t mode)
{
    switch (mode) {
    case CIPHER_CTR: return "CTR";
    case CIPHER_CBC: return "CBC";
    default:         return "plain";
    }
}

const char *cipher_description(cipher_t mode)
{
    switch (mode) {
    case CIPHER_CTR: return "AES-128 CTR (sample by sample)";
    case CIPHER_CBC: return "AES-128 CBC (blocks of 8 samples)";
    default:         return "plain, unencrypted (samples travel in the clear)";
    }
}

/* Two little-endian bytes -> 16-bit word */
static uint16_t le16(const uint8_t *b)
{
    return (uint16_t)(b[0] | (b[1] << 8));
}

/* ------------------------------------------------------------------------- */
/* Transmitter and receiver (the ones from simulation/cipher_sim.c)          */
/* ------------------------------------------------------------------------- */

void endpoint_init(endpoint_t *e, cipher_t mode, const uint8_t key[16],
                   const uint8_t initial_counter[16], const uint8_t iv[16])
{
    memset(e, 0, sizeof(*e));
    e->mode = mode;
    esp_aes_init(&e->aes);
    if (esp_aes_setkey(&e->aes, key, 128) != 0) {
        e->errors++;
    }
    memcpy(e->counter, initial_counter, 16);
    memcpy(e->iv, iv, 16);
    e->pos = 0;
    e->fill = 0;
}

size_t tx_sample(endpoint_t *tx, uint16_t sample, uint8_t out[AES_BLOCK])
{
    /* little-endian, the same as in the ESP32 memory */
    const uint8_t b[2] = { (uint8_t)(sample & 0xFF), (uint8_t)(sample >> 8) };

    if (tx->mode == CIPHER_NONE) {
        out[0] = b[0];
        out[1] = b[1];
        return BYTES_PER_SAMPLE;
    }

    if (tx->mode == CIPHER_CTR) {
        /* CTR: encrypt and send RIGHT AWAY. No need to wait for anything. */
        if (esp_aes_crypt_ctr(&tx->aes, BYTES_PER_SAMPLE, &tx->pos, tx->counter, tx->stream_block,
                              b, out) != 0) {
            tx->errors++;
        }
        return BYTES_PER_SAMPLE;
    }

    /* CBC: accumulate until a 16-byte block is complete */
    tx->block[tx->fill++] = b[0];
    tx->block[tx->fill++] = b[1];
    if (tx->fill < AES_BLOCK) {
        return 0;                        /* nothing goes out the UART yet */
    }
    tx->fill = 0;
    if (esp_aes_crypt_cbc(&tx->aes, ESP_AES_ENCRYPT, AES_BLOCK, tx->iv, tx->block,
                          tx->out) != 0) {
        tx->errors++;
    }
    memcpy(out, tx->out, AES_BLOCK);
    return AES_BLOCK;
}

int rx_byte(endpoint_t *rx, uint8_t byte,
            uint16_t samples[SAMPLES_PER_BLOCK], uint16_t words[SAMPLES_PER_BLOCK])
{
    uint8_t plain[AES_BLOCK] ALIGNED4;

    rx->block[rx->fill++] = byte;

    if (rx->mode != CIPHER_CBC) {
        /* CTR and plain: one sample comes out every 2 bytes */
        if (rx->fill < BYTES_PER_SAMPLE) {
            return 0;
        }
        rx->fill = 0;
        if (rx->mode == CIPHER_CTR) {
            /* In CTR, decrypting is the same operation as encrypting */
            if (esp_aes_crypt_ctr(&rx->aes, BYTES_PER_SAMPLE, &rx->pos, rx->counter, rx->stream_block,
                                  rx->block, plain) != 0) {
                rx->errors++;
            }
        } else {
            plain[0] = rx->block[0];
            plain[1] = rx->block[1];
        }
        words[0] = le16(rx->block);
        samples[0] = le16(plain);
        return 1;
    }

    /* CBC: wait for the whole block (16 bytes = 8 samples) */
    if (rx->fill < AES_BLOCK) {
        return 0;
    }
    rx->fill = 0;
    if (esp_aes_crypt_cbc(&rx->aes, ESP_AES_DECRYPT, AES_BLOCK, rx->iv, rx->block,
                          plain) != 0) {
        rx->errors++;
    }
    for (int k = 0; k < SAMPLES_PER_BLOCK; k++) {
        words[k] = le16(&rx->block[2 * k]);
        samples[k] = le16(&plain[2 * k]);
    }
    return SAMPLES_PER_BLOCK;
}

int encrypt_one_block(const uint8_t key[16], const uint8_t in[16], uint8_t out[16])
{
    esp_aes_context aes;
    uint8_t in_buf[AES_BLOCK] ALIGNED4;
    uint8_t out_buf[AES_BLOCK] ALIGNED4;

    memcpy(in_buf, in, AES_BLOCK);
    esp_aes_init(&aes);
    int r = esp_aes_setkey(&aes, key, 128);
    if (r == 0) {
        r = esp_aes_crypt_ecb(&aes, ESP_AES_ENCRYPT, in_buf, out_buf);
    }
    esp_aes_free(&aes);
    memcpy(out, out_buf, AES_BLOCK);
    return r;
}

/* ------------------------------------------------------------------------- */
/* Self-test with official vectors                                           */
/* ------------------------------------------------------------------------- */

/* FIPS-197, Appendix C.1: one block with the key 000102...0f */
static const uint8_t FIPS_KEY[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t FIPS_PLAINTEXT[16] = {
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77,
    0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff
};
static const uint8_t FIPS_CIPHERTEXT[16] = {
    0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30,
    0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4, 0xc5, 0x5a
};

/* NIST SP 800-38A, F.5.1 (CTR) and F.2.1 (CBC): same key and plaintext */
static const uint8_t NIST_KEY[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};
static const uint8_t NIST_PLAINTEXT[64] = {
    0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96,
    0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93, 0x17, 0x2a,
    0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c,
    0x9e, 0xb7, 0x6f, 0xac, 0x45, 0xaf, 0x8e, 0x51,
    0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
    0xe5, 0xfb, 0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef,
    0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
    0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10
};
static const uint8_t NIST_COUNTER[16] = {
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
};
static const uint8_t NIST_CTR[64] = {
    0x87, 0x4d, 0x61, 0x91, 0xb6, 0x20, 0xe3, 0x26,
    0x1b, 0xef, 0x68, 0x64, 0x99, 0x0d, 0xb6, 0xce,
    0x98, 0x06, 0xf6, 0x6b, 0x79, 0x70, 0xfd, 0xff,
    0x86, 0x17, 0x18, 0x7b, 0xb9, 0xff, 0xfd, 0xff,
    0x5a, 0xe4, 0xdf, 0x3e, 0xdb, 0xd5, 0xd3, 0x5e,
    0x5b, 0x4f, 0x09, 0x02, 0x0d, 0xb0, 0x3e, 0xab,
    0x1e, 0x03, 0x1d, 0xda, 0x2f, 0xbe, 0x03, 0xd1,
    0x79, 0x21, 0x70, 0xa0, 0xf3, 0x00, 0x9c, 0xee
};
static const uint8_t NIST_IV[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t NIST_CBC[64] = {
    0x76, 0x49, 0xab, 0xac, 0x81, 0x19, 0xb2, 0x46,
    0xce, 0xe9, 0x8e, 0x9b, 0x12, 0xe9, 0x19, 0x7d,
    0x50, 0x86, 0xcb, 0x9b, 0x50, 0x72, 0x19, 0xee,
    0x95, 0xdb, 0x11, 0x3a, 0x91, 0x76, 0x78, 0xb2,
    0x73, 0xbe, 0xd6, 0xb8, 0xe3, 0xc1, 0x74, 0x3b,
    0x71, 0x16, 0xe6, 0x9e, 0x22, 0x22, 0x95, 0x16,
    0x3f, 0xf1, 0xca, 0xa1, 0x68, 0x1f, 0xac, 0x09,
    0x12, 0x0e, 0xca, 0x30, 0x75, 0x86, 0xe1, 0xa7
};

#define TEST_SAMPLES  (sizeof(NIST_PLAINTEXT) / BYTES_PER_SAMPLE)   /* 32 */

/* A single block: encrypt and decrypt with the library. */
static int test_block(void)
{
    esp_aes_context aes;
    uint8_t in_buf[AES_BLOCK] ALIGNED4;
    uint8_t out_buf[AES_BLOCK] ALIGNED4;
    int failures = 0;

    esp_aes_init(&aes);
    if (esp_aes_setkey(&aes, FIPS_KEY, 128) != 0) {
        return 1;
    }
    memcpy(in_buf, FIPS_PLAINTEXT, AES_BLOCK);
    if (esp_aes_crypt_ecb(&aes, ESP_AES_ENCRYPT, in_buf, out_buf) != 0 ||
        memcmp(out_buf, FIPS_CIPHERTEXT, AES_BLOCK) != 0) {
        failures++;
    }
    memcpy(in_buf, FIPS_CIPHERTEXT, AES_BLOCK);
    if (esp_aes_crypt_ecb(&aes, ESP_AES_DECRYPT, in_buf, out_buf) != 0 ||
        memcmp(out_buf, FIPS_PLAINTEXT, AES_BLOCK) != 0) {
        failures++;
    }
    esp_aes_free(&aes);
    return failures;
}

/* The 64 NIST bytes as 32 samples: the transmitter must output 'expected',
 * and the receiver, fed with 'expected', must give back the samples. */
static int test_mode(cipher_t mode, const uint8_t expected[64])
{
    endpoint_t tx;
    endpoint_t rx;
    uint8_t channel[64];
    size_t nb = 0;
    int failures = 0;

    endpoint_init(&tx, mode, NIST_KEY, NIST_COUNTER, NIST_IV);
    endpoint_init(&rx, mode, NIST_KEY, NIST_COUNTER, NIST_IV);

    /* Transmitter: the samples come in one at a time, as from the ADC */
    for (size_t k = 0; k < TEST_SAMPLES; k++) {
        uint8_t send_buf[AES_BLOCK];
        size_t n = tx_sample(&tx, le16(&NIST_PLAINTEXT[2 * k]), send_buf);
        if (nb + n > sizeof(channel)) {
            return failures + 1;
        }
        memcpy(channel + nb, send_buf, n);
        nb += n;
    }
    if (nb != sizeof(channel) || memcmp(channel, expected, sizeof(channel)) != 0) {
        failures++;
    }

    /* Receiver: the bytes arrive one at a time */
    size_t received = 0;
    for (size_t i = 0; i < sizeof(channel); i++) {
        uint16_t samples[SAMPLES_PER_BLOCK];
        uint16_t words[SAMPLES_PER_BLOCK];
        int m = rx_byte(&rx, expected[i], samples, words);
        for (int j = 0; j < m; j++) {
            if (received >= TEST_SAMPLES) {
                return failures + 1;
            }
            if (samples[j] != le16(&NIST_PLAINTEXT[2 * received]) ||
                words[j] != le16(&expected[2 * received])) {
                failures++;
            }
            received++;
        }
    }
    if (received != TEST_SAMPLES) {
        failures++;
    }
    if (tx.errors != 0 || rx.errors != 0) {
        failures++;
    }
    esp_aes_free(&tx.aes);
    esp_aes_free(&rx.aes);
    return failures;
}

int cipher_self_test(void)
{
    int failures = test_block();
    failures += test_mode(CIPHER_CTR, NIST_CTR);
    failures += test_mode(CIPHER_CBC, NIST_CBC);
    failures += test_mode(CIPHER_NONE, NIST_PLAINTEXT);   /* plain: passes through as is */
    return failures;
}
