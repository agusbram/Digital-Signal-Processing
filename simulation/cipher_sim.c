/*
 * =============================================================================
 *  cipher_sim.c - PC simulation of the signal encryption chain
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *
 *  WHAT IT SIMULATES (the same thing the ESP32 does, but on the PC)
 *
 *    signal.h  (what the ADC would read: one 12-bit sample every 125 us)
 *        |
 *        v
 *    TRANSMITTER: AES-128 encryption
 *        - CTR: each sample is encrypted and sent as soon as it arrives (2 bytes)
 *        - CBC: 8 samples are collected (16 bytes = 1 block) and the block is encrypted
 *        - ECB: like CBC but without chaining (only as a counterexample)
 *        |
 *        v
 *    "UART2": a byte buffer that acts as the wire between TX2 (GPIO17) and
 *             RX2 (GPIO16). A copy with ONE flipped bit is also built,
 *             to see how a channel error propagates in each mode.
 *        |
 *        v
 *    RECEIVER: decryption and conversion to the DAC code (8 bits)
 *        - normal mode:    decrypted sample, scaled from 12 to 8 bits
 *        - eavesdrop mode: the encrypted word goes straight to the DAC (high byte)
 *
 *  The transmitter and the receiver each have their own state (CTR
 *  counter, previous CBC block), as on the ESP32: the receiver only sees the
 *  bytes that arrive through the channel.
 *
 *  It includes the signal from a .h file, processes it sample by sample and writes the
 *  result to a column text file, which the analysis scripts read
 *  afterwards.
 *
 *  USAGE
 *    ./cipher_sim <prefix>
 *    e.g.: ./cipher_sim results/tone
 *         -> results/tone_ctr.txt, results/tone_cbc.txt, results/tone_ecb.txt
 *
 *  COLUMNS OF EACH FILE (one row per sample)
 *    n              sample index
 *    t              time [s] = n / fs
 *    x              original ADC sample (0..4095)
 *    c              16-bit word that travels over the UART in place of
 *                   sample n (bytes 2n and 2n+1 of the channel, little-endian)
 *    y              decrypted sample (must be equal to x)
 *    y_err          decrypted sample when one bit was flipped in the channel
 *    dac_normal     DAC code in normal mode (0..255)
 *    dac_eavesdrop  DAC code in eavesdrop mode (0..255)
 *    dac_err        DAC code in normal mode, with the flipped bit
 * =============================================================================
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#include "aes128.h"
#include "signal.h"

/* ------------------------------------------------------------------------- */
/* Encryption parameters                                                     */
/* ------------------------------------------------------------------------- */
/*
 * Key, IV and initial counter: the ones from the NIST SP 800-38A examples, fixed
 * so that the simulation is reproducible.
 * In the real system the key is loaded into the device and the IV / initial
 * counter are generated with the hardware RNG (esp_random()) in each session.
 * With CTR, the same counter must NEVER be used twice with the same key.
 * If these values change, change them in verify_with_openssl.py too.
 */
static const uint8_t KEY[16] = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6,
    0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c
};
static const uint8_t IV_CBC[16] = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f
};
static const uint8_t CTR_COUNTER[16] = {
    0xf0, 0xf1, 0xf2, 0xf3, 0xf4, 0xf5, 0xf6, 0xf7,
    0xf8, 0xf9, 0xfa, 0xfb, 0xfc, 0xfd, 0xfe, 0xff
};

/* ------------------------------------------------------------------------- */
/* Error injected into the channel                                           */
/* ------------------------------------------------------------------------- */
/* Bit 3 of the high byte of sample 1000 is flipped, that is, bit 11 of
 * the word (worth 2048, half the ADC range: the error is clearly visible). Sample
 * 1000 is a multiple of 8, so it is the first one of an AES block. */
#define ERROR_SAMPLE 1000
#define ERROR_BIT    3

/* ------------------------------------------------------------------------- */

#define BYTES_PER_SAMPLE    2                                   /* uint16_t      */
#define SAMPLES_PER_BLOCK   (AES_BLOCK_SIZE / BYTES_PER_SAMPLE) /* 8 samples     */
#define N_BYTES             (SIGNAL_LEN * BYTES_PER_SAMPLE)

#if (SIGNAL_LEN % SAMPLES_PER_BLOCK) != 0
#error "SIGNAL_LEN must be a multiple of 8 (whole blocks, no padding)"
#endif
#if ERROR_SAMPLE >= SIGNAL_LEN
#error "ERROR_SAMPLE is outside the signal"
#endif

typedef enum { MODE_CTR = 0, MODE_CBC, MODE_ECB } cipher_mode_t;

static const char *MODE_NAME[]  = { "ctr", "cbc", "ecb" };
static const char *MODE_TITLE[] = {
    "CTR (sample by sample)",
    "CBC (blocks of 8 samples)",
    "ECB (blocks of 8 samples, counterexample)"
};

/* State of one endpoint of the link (transmitter or receiver). */
typedef struct {
    cipher_mode_t mode;
    aes128_ctx    aes;
    uint8_t       iv[16];            /* CBC: last encrypted block                   */
    uint8_t       counter[16];       /* CTR: counter block                          */
    uint8_t       stream_block[16];  /* CTR: keystream of the current block         */
    size_t        pos;               /* CTR: keystream bytes already used           */
    uint8_t       block[16];         /* accumulated bytes (sample or block)         */
    int           fill;              /* how many bytes are in 'block'               */
} endpoint_t;

static void endpoint_init(endpoint_t *e, cipher_mode_t mode)
{
    memset(e, 0, sizeof(*e));
    e->mode = mode;
    aes128_init(&e->aes, KEY);
    memcpy(e->iv, IV_CBC, 16);
    memcpy(e->counter, CTR_COUNTER, 16);
    e->pos = 0;
    e->fill = 0;
}

/*
 * TRANSMITTER: one ADC sample goes in and 0, 2 or 16 bytes go out to the channel.
 * Returns how many bytes it wrote to 'channel'.
 */
static size_t tx_sample(endpoint_t *tx, uint16_t sample, uint8_t *channel)
{
    /* little-endian, the same as in the ESP32 memory */
    uint8_t b[2] = { (uint8_t)(sample & 0xFF), (uint8_t)(sample >> 8) };

    if (tx->mode == MODE_CTR) {
        /* CTR: encrypt and send RIGHT AWAY. No need to wait for anything. */
        aes128_ctr(&tx->aes, tx->counter, tx->stream_block, &tx->pos, b, channel, 2);
        return 2;
    }

    /* CBC / ECB: accumulate until a 16-byte block is complete */
    tx->block[tx->fill++] = b[0];
    tx->block[tx->fill++] = b[1];
    if (tx->fill < AES_BLOCK_SIZE) {
        return 0;                    /* nothing goes out the UART yet */
    }
    tx->fill = 0;
    if (tx->mode == MODE_CBC) {
        aes128_cbc_encrypt(&tx->aes, tx->iv, tx->block, channel, AES_BLOCK_SIZE);
    } else {
        aes128_ecb_encrypt(&tx->aes, tx->block, channel, AES_BLOCK_SIZE);
    }
    return AES_BLOCK_SIZE;
}

/*
 * RECEIVER: one byte from the channel goes in. When a sample (CTR) or a block
 * (CBC/ECB) is complete, it decrypts and writes the samples to 'out'.
 * Returns how many samples it wrote (0, 1 or 8).
 */
static int rx_byte(endpoint_t *rx, uint8_t byte, uint16_t *out)
{
    uint8_t plain[16];

    rx->block[rx->fill++] = byte;

    if (rx->mode == MODE_CTR) {
        if (rx->fill < BYTES_PER_SAMPLE) {
            return 0;
        }
        rx->fill = 0;
        aes128_ctr(&rx->aes, rx->counter, rx->stream_block, &rx->pos, rx->block, plain, 2);
        out[0] = (uint16_t)(plain[0] | (plain[1] << 8));
        return 1;
    }

    if (rx->fill < AES_BLOCK_SIZE) {
        return 0;
    }
    rx->fill = 0;
    if (rx->mode == MODE_CBC) {
        aes128_cbc_decrypt(&rx->aes, rx->iv, rx->block, plain, AES_BLOCK_SIZE);
    } else {
        aes128_ecb_decrypt(&rx->aes, rx->block, plain, AES_BLOCK_SIZE);
    }
    for (int k = 0; k < SAMPLES_PER_BLOCK; k++) {
        out[k] = (uint16_t)(plain[2 * k] | (plain[2 * k + 1] << 8));
    }
    return SAMPLES_PER_BLOCK;
}

/* ------------------------------------------------------------------------- */
/* Conversion to the 8-bit DAC code                                          */
/* ------------------------------------------------------------------------- */

/* Normal mode: 12 bits -> 8 bits, with saturation (same as the firmware). */
static uint8_t dac_normal(uint16_t y)
{
    int out = (int)((float)y * (255.0f / 4095.0f) + 0.5f);
    if (out < 0) {
        out = 0;
    }
    if (out > 255) {
        out = 255;
    }
    return (uint8_t)out;
}

/* Eavesdrop mode: the encrypted word (16 bits) goes to the DAC keeping only
 * the most significant byte, which is how a 16-bit sample is played on
 * an 8-bit DAC. (If the normal-mode computation were used, since the encrypted
 * word almost always exceeds 4095, the DAC would be saturated at 255.) */
static uint8_t dac_eavesdrop(uint16_t c)
{
    return (uint8_t)(c >> 8);
}

/* ------------------------------------------------------------------------- */
/* Complete simulation of one mode                                           */
/* ------------------------------------------------------------------------- */

static int simulate_mode(cipher_mode_t mode, const char *prefix)
{
    static uint8_t  channel[N_BYTES];
    static uint8_t  channel_err[N_BYTES];
    static uint16_t y[SIGNAL_LEN];
    static uint16_t y_err[SIGNAL_LEN];

    endpoint_t tx, rx, rx_err;
    endpoint_init(&tx, mode);
    endpoint_init(&rx, mode);
    endpoint_init(&rx_err, mode);

    /* 1) Transmitter: samples come in one at a time, in order, as from the ADC */
    size_t nb = 0;
    int samples_held = 0;            /* maximum number of samples held before sending */
    int pending = 0;
    for (int n = 0; n < SIGNAL_LEN; n++) {
        size_t emitted = tx_sample(&tx, adc_signal[n], channel + nb);
        nb += emitted;
        pending = (emitted == 0) ? pending + 1 : 0;
        if (pending + 1 > samples_held) {
            samples_held = pending + 1;
        }
    }
    if (nb != N_BYTES) {
        fprintf(stderr, "Error: expected %d bytes in the channel but got %zu\n", N_BYTES, nb);
        return 1;
    }

    /* 2) Channel: the ideal wire (exact copy) and the wire with one flipped bit */
    memcpy(channel_err, channel, N_BYTES);
    channel_err[ERROR_SAMPLE * BYTES_PER_SAMPLE + 1] ^= (uint8_t)(1u << ERROR_BIT);

    /* 3) Receivers: the bytes arrive one at a time, in the same order */
    int ny = 0;
    int ny_err = 0;
    for (size_t i = 0; i < nb; i++) {
        ny     += rx_byte(&rx, channel[i], y + ny);
        ny_err += rx_byte(&rx_err, channel_err[i], y_err + ny_err);
    }
    if (ny != SIGNAL_LEN || ny_err != SIGNAL_LEN) {
        fprintf(stderr, "Error: the receiver recovered %d samples (expected %d)\n", ny, SIGNAL_LEN);
        return 1;
    }

    /* 4) Checks */
    int differences = 0;
    int affected = 0, first = -1, last = -1;
    for (int n = 0; n < SIGNAL_LEN; n++) {
        if (y[n] != adc_signal[n]) {
            differences++;
        }
        if (y_err[n] != adc_signal[n]) {
            affected++;
            if (first < 0) {
                first = n;
            }
            last = n;
        }
    }

    /* 5) Output file */
    char name[512];
    snprintf(name, sizeof(name), "%s_%s.txt", prefix, MODE_NAME[mode]);
    FILE *fp = fopen(name, "w");
    if (fp == NULL) {
        fprintf(stderr, "Error: could not create %s\n", name);
        return 1;
    }
    fprintf(fp, "# signal=%s mode=%s fs=%d\n", SIGNAL_TYPE, MODE_NAME[mode], FS_HZ);
    fprintf(fp, "# n t x c y y_err dac_normal dac_eavesdrop dac_err\n");
    for (int n = 0; n < SIGNAL_LEN; n++) {
        uint16_t c = (uint16_t)(channel[2 * n] | (channel[2 * n + 1] << 8));
        fprintf(fp, "%d %.6f %u %u %u %u %u %u %u\n",
                n, (double)n / FS_HZ,
                (unsigned)adc_signal[n], (unsigned)c, (unsigned)y[n], (unsigned)y_err[n],
                (unsigned)dac_normal(y[n]), (unsigned)dac_eavesdrop(c),
                (unsigned)dac_normal(y_err[n]));
    }
    fclose(fp);

    /* 6) Console summary */
    printf("\nMode %s\n", MODE_TITLE[mode]);
    printf("  bytes over the UART     : %zu (%d per sample, no padding)\n",
           nb, BYTES_PER_SAMPLE);
    printf("  samples per send        : %d (the TX collects %d sample%s before sending)\n",
           samples_held, samples_held, samples_held == 1 ? "" : "s");
    printf("  decrypted == original   : %s (%d differences in %d samples)\n",
           differences == 0 ? "YES" : "NO", differences, SIGNAL_LEN);
    printf("  1-bit error in channel  : sample %d, bit %d of the word\n",
           ERROR_SAMPLE, 8 + ERROR_BIT);
    if (affected > 0) {
        printf("      affected samples    : %d (from %d to %d)\n", affected, first, last);
    } else {
        printf("      affected samples    : 0\n");
    }
    printf("  file                    : %s\n", name);

    return differences == 0 ? 0 : 1;
}

int main(int argc, char *argv[])
{
    const char *prefix = (argc > 1) ? argv[1] : "results/sim";

    printf("Simulation of the chain ADC -> AES-128 -> UART2 -> decryption -> DAC\n");
    printf("  signal: %s | %d samples | fs = %d Hz | f0 = %d Hz\n",
           SIGNAL_TYPE, SIGNAL_LEN, FS_HZ, F0_HZ);
    printf("  link load: %d bytes/s (%d bytes per sample x %d samples/s)\n",
           BYTES_PER_SAMPLE * FS_HZ, BYTES_PER_SAMPLE, FS_HZ);

    int failures = 0;
    for (int m = MODE_CTR; m <= MODE_ECB; m++) {
        failures += simulate_mode((cipher_mode_t)m, prefix);
    }

    printf("\n%s\n", failures == 0 ? "RESULT: in all three modes the decrypted signal is identical to the original"
                                   : "RESULT: THERE ARE ERRORS");
    return failures == 0 ? 0 : 1;
}
