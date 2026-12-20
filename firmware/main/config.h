/*
 * =============================================================================
 *  config.h - Everything that can be changed in the firmware is here
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *  Real-time AES-128 encryption of a signal acquired with the ESP32
 *
 *  HOW DO YOU CHOOSE BETWEEN CTR AND CBC?  There are two ways, and both do the same:
 *
 *    1. LIVE, without recompiling. With the board running, in the serial monitor
 *       (idf.py monitor) press a key:
 *           c  ->  AES-128 CTR, sample by sample     (main mode)
 *           b  ->  AES-128 CBC, blocks of 8 samples  (for comparison)
 *           p  ->  plain (unencrypted)               (test P1)
 *       When it changes, the link is re-armed with a new counter / IV (2 ms).
 *
 *    2. AT BOOT. Change INITIAL_CIPHER below, build and
 *       flash. The board boots directly with that cipher.
 *
 *  The other keys (normal / eavesdrop, resynchronize, etc.) are listed at
 *  boot and with the h key.
 *
 *  Encryption is always done in hardware: by the ESP32 AES accelerator,
 *  through the ESP-IDF library (see cipher.c).
 * =============================================================================
 */
#ifndef PROJECT_CONFIG_H
#define PROJECT_CONFIG_H

#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/dac_oneshot.h"
#include "esp_adc/adc_oneshot.h"

#include "cipher.h"     /* CIPHER_CTR, CIPHER_CBC, CIPHER_NONE */

/* Which value goes to the DAC (chosen by the selector in Figure 1 of the report) */
typedef enum {
    OUTPUT_NORMAL    = 0,  /* the decrypted sample: the sine wave is visible  */
    OUTPUT_EAVESDROP = 1,  /* what travels on the wire, not decrypted: noise */
} output_t;

/* =========================================================================
 *  1. WHAT YOU CHANGE MOST OFTEN
 * ========================================================================= */

/* Cipher the board boots with:
 *   CIPHER_CTR        AES-128 in CTR mode: each sample is encrypted and sent
 *                     as soon as it is taken (main mode of the project)
 *   CIPHER_CBC        AES-128 in CBC mode: 8 samples are collected and the
 *                     block is encrypted (to compare latency and errors)
 *   CIPHER_NONE       plain (unencrypted): samples travel as is (test P1) */
#define INITIAL_CIPHER         CIPHER_CTR

/* What the DAC outputs at boot (live: keys n / e or the BOOT button):
 *   OUTPUT_NORMAL or OUTPUT_EAVESDROP */
#define INITIAL_OUTPUT         OUTPUT_NORMAL

/* If the receiver detects that it lost sync (for example, when the wire is
 * disconnected and reconnected), the link re-arms itself.
 * With 0 it stays out of sync until s is pressed (useful for test P8). */
#define AUTO_RESYNC            1

/* =========================================================================
 *  2. SAMPLING
 * ========================================================================= */
#define FS_HZ                  8000                  /* sampling frequency [Hz]     */
#define PERIOD_US              (1000000 / FS_HZ)     /* 125 us between samples      */

/* Statistics are printed every this many samples: 16000 = 2 s */
#define SAMPLES_PER_REPORT     (2 * FS_HZ)

/* =========================================================================
 *  3. ANALOG INPUT AND OUTPUT
 * ========================================================================= */
#define ADC_IN_UNIT            ADC_UNIT_1
#define ADC_IN_CHANNEL         ADC_CHANNEL_6         /* GPIO34 (input only)         */
#define ADC_IN_ATTEN           ADC_ATTEN_DB_12       /* full range: ~0 to 3.1 V     */
#define DAC_OUT_CHANNEL        DAC_CHAN_0            /* GPIO25 (DAC1)               */

/* =========================================================================
 *  4. CLOSED-LOOP SERIAL LINK (jumper wire between GPIO17 and GPIO16)
 * ========================================================================= */
#define LINK_UART              UART_NUM_2
#define LINK_BAUD              921600       /* 115200 is not enough: 139 % usage (Table 6) */
#define LINK_PIN_TX            GPIO_NUM_17  /* TX2 */
#define LINK_PIN_RX            GPIO_NUM_16  /* RX2 */

/* 1 = TX2 and RX2 are joined inside the chip and the wire is not needed.
 * Only useful to rule out a wiring problem: the project uses 0,
 * because the jumper wire is part of the assignment. */
#define LINK_INTERNAL_LOOPBACK 0

/* =========================================================================
 *  5. CONSOLE, BUTTON, LED AND MEASUREMENT PIN
 * ========================================================================= */
#define CONSOLE_UART           UART_NUM_0   /* USB: flashing and serial monitor (115200) */
#define PIN_BUTTON             GPIO_NUM_0   /* BOOT button: toggles normal / eavesdrop */
#define PIN_LED                GPIO_NUM_2   /* blue LED of the DevKit V1               */

/* Pin that stays high while each sample is processed. On the oscilloscope
 * it shows the sampling period (125 us) and how much of it the processing uses
 * (RNF2). Set USE_MEASURE_PIN to 0 if that pin is needed for something else. */
#define USE_MEASURE_PIN        1
#define PIN_MEASURE            GPIO_NUM_4   /* labeled D4 on the board */

/* =========================================================================
 *  6. AES-128 KEY (16 bytes)
 * ========================================================================= */
/* The same one as in the simulation (the one from the NIST SP 800-38A example).
 * The CTR counter and the CBC IV are NOT here: they are generated at boot with
 * the hardware random number generator, so that they never repeat
 * with the same key (RNF5).
 * In a real device the key is not written in the source code: it is loaded
 * in a protected way (for example, in eFuse or in encrypted NVS). */
#define AES128_KEY     { 0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, \
                         0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf, 0x4f, 0x3c }

#endif /* PROJECT_CONFIG_H */
