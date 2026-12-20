/*
 * =============================================================================
 *  peripherals.h - ADC, DAC, UART2 (link), console, button, LED
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *
 *    - ADC1 channel 6 (GPIO34) and DAC1 (GPIO25) with adc_oneshot and dac_oneshot
 *      (12 bits in, 8 bits out), with a 12 -> 8 bit conversion.
 *    - Console on UART0 with driver + VFS, to read keys with read().
 *    - UART2 of the link (921600 baud, GPIO17 -> GPIO16).
 *    - BOOT button and activity LED on GPIO2.
 * =============================================================================
 */
#ifndef PERIPHERALS_H
#define PERIPHERALS_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

/* Initializes ADC, DAC, UART2, LED, button and measurement pin.
 * If something fails, the ESP32 resets and shows the error (ESP_ERROR_CHECK). */
void peripherals_init(void);

/* Installs the UART0 driver so that read() can read the keyboard. */
void console_init(void);

/* ---- Signal ---- */

/* Reads one ADC sample (0..4095). Returns -1 if the read failed. */
int adc_read(void);

/* Writes a code from 0 to 255 to the DAC (0 V to ~3.3 V). */
void dac_write(uint8_t code);

/* Normal mode: 12-bit sample -> 8-bit code, with saturation.
 * It is the same computation the simulation uses. */
static inline uint8_t dac_code_normal(uint16_t sample)
{
    int out = (int)((float)sample * (255.0f / 4095.0f) + 0.5f);
    if (out < 0) {
        out = 0;
    }
    if (out > 255) {
        out = 255;
    }
    return (uint8_t)out;
}

/* Eavesdrop mode: the 16-bit encrypted word goes to the 8-bit DAC
 * keeping the high byte, which is how a 16-bit sample is played
 * on an 8-bit DAC. (With the normal-mode computation, since the encrypted
 * word almost always exceeds 4095, the DAC would be stuck at 3.3 V 94 %
 * of the time: section 5.5 of the report.) */
static inline uint8_t dac_code_eavesdrop(uint16_t word)
{
    return (uint8_t)(word >> 8);
}

/* ---- UART2 link ---- */

/* Sends n bytes on TX2 (GPIO17). Returns the bytes accepted, or -1. */
int link_send(const uint8_t *data, size_t n);

/* Copies into 'data' the bytes that have already arrived on RX2 (GPIO16), up to 'max'.
 * Does NOT wait: if nothing has arrived it returns 0. */
int link_receive(uint8_t *data, size_t max);

/* Discards everything that has arrived and has not been read. */
void link_flush(void);

/* ---- Button, LED and measurement pin ---- */
bool button_pressed(void);          /* true while BOOT is pressed */
void led_set(bool on);
void measure_pin_set(bool high);

#endif /* PERIPHERALS_H */
