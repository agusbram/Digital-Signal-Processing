/*
 * =============================================================================
 *  main.c - Real-time AES-128 encryption of a signal acquired with the ESP32
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 *  Brambilla, Agustín Eduardo · Suppia, Sofía Milagros · Teyo, Maximo
 *
 *  SIGNAL CHAIN (all on one ESP32; transmitter and receiver kept separate)
 *
 *   generator --> GPIO34 (ADC1_CH6) --> ENCRYPT --> UART2 TX (GPIO17)
 *                                                       |
 *                                                       | jumper wire,
 *                                                       | 921600 baud
 *                                                       v
 *   oscilloscope <-- GPIO25 (DAC1) <-- selector <-- DECRYPTION <-- UART2 RX (GPIO16)
 *                                        |  normal:    the decrypted sample
 *                                        |  eavesdrop: what travelled on the wire
 *                                   console (UART0) and BOOT button
 *
 *  STRUCTURE
 *    - An esp_timer every 125 us (fs = 8 kHz) wakes up the SAMPLING TASK
 *      (core 1, high priority). On every tick it reads the ADC, encrypts, sends on
 *      UART2, reads what arrived on RX2, decrypts, chooses what goes to the DAC
 *      according to the mode and writes the DAC.
 *    - The CONSOLE TASK reads the keyboard (UART0) and the BUTTON TASK reads
 *      BOOT. Both leave what happened in an event queue.
 *    - app_main serves that queue: it changes the mode or the cipher and prints the
 *      statistics every 2 s. The sampling task never prints: a printf
 *      at 115200 baud takes milliseconds and samples would be lost.
 *
 *  THE ENCRYPTION is all done in hardware: by the ESP32 AES accelerator,
 *  through the ESP-IDF library (esp_aes_crypt_ctr / esp_aes_crypt_cbc,
 *  see cipher.c). The firmware contains no AES implementation of its own.
 *
 *  HOW TO CHOOSE CTR OR CBC: keys c / b in the serial monitor, or
 *  INITIAL_CIPHER in config.h. See also the other keys with h.
 * =============================================================================
 */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>              /* read(), STDIN_FILENO */

#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "freertos/queue.h"

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "esp_cpu.h"
#include "esp_random.h"
#include "bootloader_random.h"

#include "config.h"
#include "peripherals.h"
#include "cipher.h"

static const char *TAG = "project";

/* CPU cycles per microsecond (240 with the project configuration) */
#define CYCLES_PER_US        ((float)CONFIG_ESP_DEFAULT_CPU_FREQ_MHZ)

/* Link re-arm: transmission stops for SILENCE_TICKS ticks so that the
 * bytes that were in flight arrive and are discarded, and only then are
 * both endpoints restarted with a new counter / IV. */
#define SILENCE_TICKS        16        /* 2 ms */

/* Loss of sync: a history of the last 32 received samples is kept
 * (one bit per sample), and it triggers with 24 or more flagged.
 *   - Impossible samples (> 4095): the receiver notices by itself, without looking
 *     at the transmitter (happens with CTR when bytes are lost).
 *   - Samples different from the ones sent: the verification notices. It happens, for
 *     example, if whole blocks are lost with CBC: the receiver recovers
 *     by itself (CBC resynchronizes at the block boundary) but the count of which
 *     sample is which ends up shifted.
 * A 1-bit error in CBC ruins 9 samples: not enough to trigger it. */
#define SYNC_WINDOW          32
#define SYNC_THRESHOLD       24

/* =========================================================================
 *  EVENTS: what app_main handles (keys are their ASCII codes)
 * ========================================================================= */
enum {
    EV_BUTTON = 0x80,        /* BOOT was pressed                              */
    EV_STATS,                /* the sampling task closed a 2 s window         */
    EV_SESSION,              /* the link started a new session                */
    EV_DESYNC,               /* the receiver detected that it lost sync       */
};

static QueueHandle_t s_events    = NULL;
static TaskHandle_t  s_sampling  = NULL;

static void post_event(uint8_t event)
{
    xQueueSend(s_events, &event, 0);       /* no waiting: if the queue is full, it is lost */
}

/* =========================================================================
 *  REQUESTS from the console to the sampling task (shared variables)
 * ========================================================================= */
static volatile output_t  s_output               = INITIAL_OUTPUT;
static volatile cipher_t  s_requested_cipher     = INITIAL_CIPHER;
static volatile bool      s_rearm_request        = true;   /* starts by re-arming */
static volatile bool      s_auto_rearm           = false;
static volatile bool      s_zero_request         = false;

/* What is running now (written by the sampling task) */
static volatile cipher_t  s_current_cipher       = CIPHER_NONE;

/* =========================================================================
 *  STATISTICS: the sampling task accumulates a 2 s "window" and, when it
 *  closes it, copies it so that app_main can print it.
 * ========================================================================= */
typedef struct {
    uint32_t n;
    uint32_t min;
    uint32_t max;
    uint64_t sum;
} accumulator_t;

static inline void accumulate(accumulator_t *a, uint32_t value)
{
    a->n++;
    a->sum += value;
    if (value < a->min) {
        a->min = value;
    }
    if (value > a->max) {
        a->max = value;
    }
}

typedef struct {
    int64_t  t_start_us;
    int64_t  t_end_us;
    uint32_t ticks;             /* samples taken                                 */
    uint32_t missed_ticks;      /* timer notifications that piled up             */
    uint32_t adc_min;
    uint32_t adc_max;
    uint32_t adc_failures;
    uint32_t bytes_tx;
    uint32_t bytes_rx;
    uint32_t verified;          /* decrypted samples compared with the sent one  */
    uint32_t mismatched;        /* ... that did not match (RNF1)                 */
    uint32_t invalid;           /* decrypted > 4095                              */
    uint32_t no_data;           /* ticks with no sample for the DAC              */
    uint32_t no_reference;      /* something arrived that the transmitter did not send */
    uint32_t lost;              /* sent samples that never came back             */
    uint32_t desyncs;           /* times sync was lost                           */
    accumulator_t latency;      /* ticks between the ADC and the DAC of each sample */
    accumulator_t t_encrypt;    /* cycles of tx_sample() per sample              */
    accumulator_t t_decrypt;    /* cycles of rx_byte() per tick with data        */
    accumulator_t t_tick;       /* cycles of the full tick (ADC ... DAC)         */
    /* state when the window closes */
    output_t  out;
    cipher_t  cipher;
    uint32_t  session;
    uint32_t  aes_errors;       /* AES library calls that returned an error      */
    /* totals since boot (or since the r key) */
    uint32_t  total_verified;
    uint32_t  total_mismatched;
    uint32_t  total_desyncs;
} window_t;

static window_t     s_v;             /* the one being accumulated (sampling task)   */
static window_t     s_v_ready;       /* the last closed one (read by app_main)      */
static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;

static void window_start(window_t *v, int64_t now_us)
{
    memset(v, 0, sizeof(*v));
    v->t_start_us   = now_us;
    v->adc_min      = UINT32_MAX;
    v->latency.min  = UINT32_MAX;
    v->t_encrypt.min    = UINT32_MAX;
    v->t_decrypt.min    = UINT32_MAX;
    v->t_tick.min       = UINT32_MAX;
}

/* Data of the link session (to print it when it starts) */
typedef struct {
    uint32_t  number;
    cipher_t  cipher;
    bool      automatic;
    uint8_t   counter[16];
    uint8_t   iv[16];
} session_t;

static session_t s_session_ready;

/* Why sync was declared lost (for the console message) */
enum { REASON_IMPOSSIBLE = 1, REASON_MISMATCHED = 2 };
static volatile int s_desync_reason;

/* =========================================================================
 *  LINK STATE (only the sampling task touches it)
 * ========================================================================= */
static endpoint_t s_tx;                 /* transmitter */
static endpoint_t s_rx;                 /* receiver    */

/* AES-128 key (config.h). Both endpoints know it: they are on the
 * same chip. */
static const uint8_t s_key[16] = AES128_KEY;

/* 64-bit random number drawn at boot, with real entropy.
 * It makes the CTR counter and the CBC IV different on every boot. */
static uint8_t  s_nonce[8];
static uint8_t  s_next_counter[16];     /* first counter block not used yet */
static uint32_t s_session_number;

/* Reference FIFO: what the transmitter sent (sample and tick in which it was
 * taken). The receiver compares each decrypted sample with the oldest one here:
 * this is how RNF1 is verified and the latency is measured, since both endpoints are on
 * the same chip. */
typedef struct {
    uint16_t x;
    uint32_t tick;
} reference_t;

#define REF_SIZE 64
static reference_t s_ref[REF_SIZE];
static uint32_t    s_ref_head;
static uint32_t    s_ref_count;

/* Output FIFO: samples that have arrived and wait for their turn at the DAC. With
 * CBC they arrive 8 at a time and leave one per tick. */
typedef struct {
    uint16_t y;                         /* decrypted                    */
    uint16_t c;                         /* as it travelled on the wire  */
    uint32_t tick;                      /* tick in which the ADC took it */
} pending_t;

#define OUT_SIZE 32
static pending_t   s_out[OUT_SIZE];
static uint32_t    s_out_head;
static uint32_t    s_out_count;

static void reference_push(uint16_t x, uint32_t tick)
{
    if (s_ref_count == REF_SIZE) {
        /* The oldest one never came back (for example, the wire is disconnected) */
        s_ref_head = (s_ref_head + 1) % REF_SIZE;
        s_ref_count--;
        s_v.lost++;
    }
    s_ref[(s_ref_head + s_ref_count) % REF_SIZE] =
        (reference_t){ .x = x, .tick = tick };
    s_ref_count++;
}

static bool reference_pop(reference_t *r)
{
    if (s_ref_count == 0) {
        return false;
    }
    *r = s_ref[s_ref_head];
    s_ref_head = (s_ref_head + 1) % REF_SIZE;
    s_ref_count--;
    return true;
}

static void output_push(uint16_t y, uint16_t c, uint32_t tick)
{
    if (s_out_count == OUT_SIZE) {
        return;                          /* should not happen: it is discarded */
    }
    s_out[(s_out_head + s_out_count) % OUT_SIZE] =
        (pending_t){ .y = y, .c = c, .tick = tick };
    s_out_count++;
}

static bool output_pop(pending_t *p)
{
    if (s_out_count == 0) {
        return false;
    }
    *p = s_out[s_out_head];
    s_out_head = (s_out_head + 1) % OUT_SIZE;
    s_out_count--;
    return true;
}

/*
 * Starts a new link session: the transmitter and the receiver are
 * restarted with the SAME values (in a link between two devices, the
 * counter or the IV would travel in the clear at the start; here they are on the same chip).
 *
 * That the CTR counter never repeats with the same key (RNF5) is the
 * most important point (section 5.6.11 of the report). That is why:
 *   - The counter block is   nonce (8 random bytes, one per boot)
 *                            || block number (8 bytes),
 *     and the block number continues from where the previous session left off.
 *   - The CBC IV is  AES_K(nonce || 0x80 00 00 00 || session number),
 *     which is one of the methods of NIST SP 800-38A (appendix C): encrypting a
 *     value that never repeats gives an unpredictable IV. The 0x80 separates these
 *     blocks from the CTR counter blocks (which have a 0 there). The block is
 *     encrypted by the accelerator (esp_aes_crypt_ecb, in encrypt_one_block()).
 */
static void new_session(cipher_t cipher, bool automatic)
{
    /* 1) The counter continues from the last block the transmitter used */
    if (s_tx.mode == CIPHER_CTR) {
        memcpy(s_next_counter, s_tx.counter, 16);
    }

    /* 2) IV of this session */
    s_session_number++;
    uint8_t seed[16] = { 0 };
    memcpy(seed, s_nonce, 8);
    seed[8]  = 0x80;
    seed[12] = (uint8_t)(s_session_number >> 24);
    seed[13] = (uint8_t)(s_session_number >> 16);
    seed[14] = (uint8_t)(s_session_number >> 8);
    seed[15] = (uint8_t)(s_session_number);
    uint8_t iv[16];
    if (encrypt_one_block(s_key, seed, iv) != 0) {
        s_v.aes_errors++;
    }

    /* 3) Both endpoints start out equal, and the queues empty */
    s_v.aes_errors += s_tx.errors + s_rx.errors;     /* the ones from the session that ends */
    endpoint_init(&s_tx, cipher, s_key, s_next_counter, iv);
    endpoint_init(&s_rx, cipher, s_key, s_next_counter, iv);
    s_ref_head = 0;
    s_ref_count = 0;
    s_out_head = 0;
    s_out_count = 0;
    s_current_cipher = cipher;

    /* 4) Data for the console */
    portENTER_CRITICAL(&s_lock);
    s_session_ready.number    = s_session_number;
    s_session_ready.cipher    = cipher;
    s_session_ready.automatic = automatic;
    memcpy(s_session_ready.counter, s_next_counter, 16);
    memcpy(s_session_ready.iv, iv, 16);
    portEXIT_CRITICAL(&s_lock);
    post_event(EV_SESSION);
}

/* =========================================================================
 *  SAMPLING TASK - woken up by the timer every 125 us
 * ========================================================================= */
static void sampling_task(void *param)
{
    (void)param;

    uint32_t tick = 0;                 /* sample number, always increasing        */
    uint32_t ticks_in_window = 0;
    int      last_adc = 2048;
    int      silence = 0;              /* > 0: the link is being re-armed         */
    bool     running = false;          /* the 1st sample already went out the DAC */
    uint32_t hist_impossible = 0;      /* 1 bit per sample: 1 = greater than 4095 */
    uint32_t hist_mismatched = 0;      /* 1 bit per sample: 1 = did not match     */
    bool     desync_reported = false;
    uint32_t led_count = 0;
    bool     led = false;

    uint32_t total_verified = 0;
    uint32_t total_mismatched = 0;
    uint32_t total_desyncs = 0;

    window_start(&s_v, esp_timer_get_time());

    for (;;) {
        /* Wait for the timer. If it returns more than 1, notifications piled up: there
         * were ticks in which this task did not get to run. */
        const uint32_t notifications = ulTaskNotifyTake(pdTRUE, portMAX_DELAY);
        const uint32_t c_start = esp_cpu_get_cycle_count();
        measure_pin_set(true);
        if (notifications > 1) {
            s_v.missed_ticks += notifications - 1;
        }

        /* ---- 0. Requests from the console ------------------------------- */
        if (s_zero_request) {
            s_zero_request = false;
            total_verified = 0;
            total_mismatched = 0;
            total_desyncs = 0;
        }
        if (s_rearm_request && silence == 0) {
            s_rearm_request = false;
            silence = SILENCE_TICKS;           /* the re-arm starts */
            running = false;
            s_out_count = 0;                   /* whatever was waiting for the DAC is discarded */
        }

        /* ---- 1. ADC ------------------------------------------------------ */
        int reading = adc_read();
        if (reading < 0) {
            s_v.adc_failures++;
            reading = last_adc;                /* repeat the previous one */
        }
        last_adc = reading;
        const uint16_t x = (uint16_t)reading;
        if ((uint32_t)x < s_v.adc_min) {
            s_v.adc_min = x;
        }
        if ((uint32_t)x > s_v.adc_max) {
            s_v.adc_max = x;
        }

        /* ---- 2. Transmitter: encrypt and send on TX2 ---------------------- */
        if (silence == 0) {
            uint8_t send_buf[AES_BLOCK];
            const uint32_t c0 = esp_cpu_get_cycle_count();
            const size_t n = tx_sample(&s_tx, x, send_buf);
            accumulate(&s_v.t_encrypt, esp_cpu_get_cycle_count() - c0);
            reference_push(x, tick);

            if (n > 0 && link_send(send_buf, n) > 0) {
                s_v.bytes_tx += (uint32_t)n;
            }
        }

        /* ---- 3. Receiver: read what arrived on RX2 and decrypt ------------ */
        uint8_t incoming[64];
        const int nb = link_receive(incoming, sizeof(incoming));
        if (nb > 0) {
            s_v.bytes_rx += (uint32_t)nb;
        }

        if (silence > 0) {
            /* Re-arming: what arrives are old bytes, and they are discarded */
            silence--;
            if (silence == 0) {
                link_flush();
                new_session(s_requested_cipher, s_auto_rearm);
                s_auto_rearm = false;
                hist_impossible = 0;
                hist_mismatched = 0;
                desync_reported = false;
            }
        } else if (nb > 0) {
            const uint32_t c0 = esp_cpu_get_cycle_count();
            for (int i = 0; i < nb; i++) {
                uint16_t y[SAMPLES_PER_BLOCK];
                uint16_t c[SAMPLES_PER_BLOCK];
                const int m = rx_byte(&s_rx, incoming[i], y, c);

                for (int k = 0; k < m; k++) {
                    /* Verification (RNF1): is it the same one the TX sent? */
                    reference_t r;
                    uint32_t origin_tick = tick;
                    bool mismatch = false;
                    if (reference_pop(&r)) {
                        origin_tick = r.tick;
                        s_v.verified++;
                        total_verified++;
                        if (r.x != y[k]) {
                            mismatch = true;
                            s_v.mismatched++;
                            total_mismatched++;
                        }
                    } else {
                        s_v.no_reference++;
                    }
                    hist_mismatched = (hist_mismatched << 1) | (mismatch ? 1u : 0u);

                    /* Sync detector of the receiver: an ADC sample
                     * never goes above 4095 */
                    const bool impossible = (y[k] > MAX_SAMPLE);
                    hist_impossible = (hist_impossible << 1) | (impossible ? 1u : 0u);
                    if (impossible) {
                        s_v.invalid++;
                    }

                    output_push(y[k], c[k], origin_tick);
                }
            }
            accumulate(&s_v.t_decrypt, esp_cpu_get_cycle_count() - c0);

            const int n_impossible = __builtin_popcount((unsigned int)hist_impossible);
            const int mismatched   = __builtin_popcount((unsigned int)hist_mismatched);
            if (!desync_reported &&
                (n_impossible >= SYNC_THRESHOLD || mismatched >= SYNC_THRESHOLD)) {
                desync_reported = true;
                s_v.desyncs++;
                total_desyncs++;
                /* If the receiver outputs garbage, almost all of them are also impossible;
                 * if it recovered by itself (CBC), they are valid but shifted. */
                s_desync_reason = (n_impossible >= SYNC_THRESHOLD / 2) ? REASON_IMPOSSIBLE
                                                                       : REASON_MISMATCHED;
                post_event(EV_DESYNC);
#if AUTO_RESYNC
                s_auto_rearm = true;
                s_rearm_request = true;
#endif
            }
        }

        /* ---- 4. Selector and DAC -------------------------------------------
         * The receiver ALWAYS decrypts; the mode only chooses which value goes to the
         * DAC. This way the counter / previous block of the receiver does not get
         * out of sync when switching from eavesdrop to normal (section 5.3). */
        pending_t p;
        if (output_pop(&p)) {
            const uint8_t code = (s_output == OUTPUT_NORMAL) ? dac_code_normal(p.y)
                                                             : dac_code_eavesdrop(p.c);
            dac_write(code);
            accumulate(&s_v.latency, tick - p.tick);
            running = true;
        } else if (running) {
            s_v.no_data++;                     /* the DAC holds the previous value */
        }

        /* ---- 5. LED: slow blink in normal mode, fast in eavesdrop mode ---- */
        const uint32_t half_period = (s_output == OUTPUT_NORMAL) ? FS_HZ / 2 : FS_HZ / 8;
        if (++led_count >= half_period) {
            led_count = 0;
            led = !led;
            led_set(led);
        }

        /* ---- 6. End of the tick and statistics ----------------------------- */
        measure_pin_set(false);
        accumulate(&s_v.t_tick, esp_cpu_get_cycle_count() - c_start);
        s_v.ticks++;
        tick++;

        if (++ticks_in_window >= SAMPLES_PER_REPORT) {
            ticks_in_window = 0;
            const int64_t now = esp_timer_get_time();
            s_v.t_end_us = now;
            s_v.out = s_output;
            s_v.cipher = s_current_cipher;
            s_v.session = s_session_number;
            s_v.aes_errors += s_tx.errors + s_rx.errors;
            s_tx.errors = 0;
            s_rx.errors = 0;
            s_v.total_verified = total_verified;
            s_v.total_mismatched = total_mismatched;
            s_v.total_desyncs = total_desyncs;

            portENTER_CRITICAL(&s_lock);
            s_v_ready = s_v;
            portEXIT_CRITICAL(&s_lock);
            post_event(EV_STATS);
            window_start(&s_v, now);
        }
    }
}

/* =========================================================================
 *  SAMPLING TIMER - it only signals that a sample is due
 * ========================================================================= */
static void on_sampling_timer(void *arg)
{
    /* Runs in the esp_timer task (ESP_TIMER_TASK): it can notify another
     * task directly. */
    xTaskNotifyGive((TaskHandle_t)arg);
}

/* =========================================================================
 *  INPUT TASKS: keyboard (UART0) and BOOT button
 * ========================================================================= */
static void console_task(void *param)
{
    (void)param;
    uint8_t c;
    for (;;) {
        /* With the UART0 driver installed, read() waits until a key
         * arrives */
        if (read(STDIN_FILENO, &c, 1) == 1) {
            if (c < 0x80) {                /* ASCII only: the events use >= 0x80 */
                post_event(c);
            }
        } else {
            vTaskDelay(pdMS_TO_TICKS(10));
        }
    }
}

static void button_task(void *param)
{
    (void)param;
    bool stable = false;         /* already filtered state: true = pressed */
    int  mismatched = 0;         /* consecutive readings different from the stable state */

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(10));
        const bool pressed_now = button_pressed();
        if (pressed_now != stable) {
            /* Debounce: the change counts if it holds for 5 readings (50 ms) */
            if (++mismatched >= 5) {
                stable = pressed_now;
                mismatched = 0;
                if (stable) {
                    post_event(EV_BUTTON);
                }
            }
        } else {
            mismatched = 0;
        }
    }
}

/* =========================================================================
 *  CONSOLE: messages
 * ========================================================================= */
static const char *output_name(output_t s)
{
    return (s == OUTPUT_NORMAL) ? "NORMAL" : "EAVESDROP";
}

/* Expected latency in samples (section 5.4 of the report):
 *   CTR and plain:     ceil(2 bytes / T)
 *   CBC:               7 + ceil(16 bytes / T)
 * with the time of one byte = 10 bits / baud rate and T = sampling period. */
static uint32_t expected_latency(cipher_t c)
{
    const uint64_t divisor = (uint64_t)PERIOD_US * LINK_BAUD;   /* us * bits/s */
    const uint64_t bytes = (c == CIPHER_CBC) ? AES_BLOCK : BYTES_PER_SAMPLE;
    const uint64_t ticks_tx = (bytes * 10u * 1000000u + divisor - 1) / divisor;
    return (uint32_t)ticks_tx + ((c == CIPHER_CBC) ? (SAMPLES_PER_BLOCK - 1) : 0);
}

static void print_hex(const uint8_t *b, int n)
{
    for (int i = 0; i < n; i++) {
        printf("%02x", (unsigned)b[i]);
    }
}

static float mean_us(const accumulator_t *a)
{
    return (a->n > 0) ? (float)a->sum / (float)a->n / CYCLES_PER_US : 0.0f;
}

static float max_us(const accumulator_t *a)
{
    return (a->n > 0) ? (float)a->max / CYCLES_PER_US : 0.0f;
}

static void show_help(void)
{
    printf("\n Keys (in the serial monitor):\n");
    printf("   c  CTR encryption, sample by sample (main mode)\n");
    printf("   b  CBC encryption, blocks of 8 samples\n");
    printf("   p  plain, unencrypted (test P1)\n");
    printf("   n  NORMAL mode: the DAC outputs the decrypted signal\n");
    printf("   e  EAVESDROP mode: the DAC outputs what travels on the wire, not decrypted\n");
    printf("      (the BOOT button toggles between normal and eavesdrop)\n");
    printf("   s  resynchronize the link (new counter / IV)\n");
    printf("   r  reset the totals to zero\n");
    printf("   h  this help               Ctrl + ]  exit the monitor\n\n");
}

static void print_session(void)
{
    session_t s;
    portENTER_CRITICAL(&s_lock);
    s = s_session_ready;
    portEXIT_CRITICAL(&s_lock);

    printf("\n>> Link running: session %lu%s, %s\n", (unsigned long)s.number,
           s.automatic ? " (re-armed automatically)" : "", cipher_description(s.cipher));
    if (s.cipher == CIPHER_CTR) {
        printf("   initial counter: ");
        print_hex(s.counter, 16);
        printf("\n");
    } else if (s.cipher == CIPHER_CBC) {
        printf("   IV: ");
        print_hex(s.iv, 16);
        printf("\n");
    }
    const uint32_t l = expected_latency(s.cipher);
    printf("   expected latency: %lu sample%s = %.3f ms\n", (unsigned long)l,
           (l == 1) ? "" : "s", (double)((float)l * PERIOD_US / 1000.0f));
}

static void print_stats(void)
{
    window_t v;
    portENTER_CRITICAL(&s_lock);
    v = s_v_ready;
    portEXIT_CRITICAL(&s_lock);

    const float secs  = (float)(v.t_end_us - v.t_start_us) / 1e6f;
    const float fs    = (secs > 0.0f) ? (float)v.ticks / secs : 0.0f;
    const float tx    = (secs > 0.0f) ? (float)v.bytes_tx / secs : 0.0f;
    const float rx    = (secs > 0.0f) ? (float)v.bytes_rx / secs : 0.0f;
    const float usage = 100.0f * tx * 10.0f / (float)LINK_BAUD;

    printf("\n------------------------------------------------------------------------------\n");
    printf(" Mode %s | %s | session %lu\n", output_name(v.out),
           cipher_description(v.cipher), (unsigned long)v.session);
    printf(" Sampling    : actual fs %.1f Hz (requested %d) | missed ticks %lu | ADC between %lu and %lu\n",
           (double)fs, FS_HZ, (unsigned long)v.missed_ticks,
           (unsigned long)((v.adc_min == UINT32_MAX) ? 0 : v.adc_min), (unsigned long)v.adc_max);
    printf(" UART2 link  : TX %.0f B/s | RX %.0f B/s | usage %.1f %% of %d baud\n",
           (double)tx, (double)rx, (double)usage, LINK_BAUD);
    printf(" Verification: %lu compared, %lu mismatched | since boot: %lu and %lu (RNF1)\n",
           (unsigned long)v.verified, (unsigned long)v.mismatched,
           (unsigned long)v.total_verified, (unsigned long)v.total_mismatched);
    if (v.latency.n > 0) {
        printf(" Latency     : %lu to %lu samples = %.3f to %.3f ms | expected %lu | no data for DAC %lu\n",
               (unsigned long)v.latency.min, (unsigned long)v.latency.max,
               (double)((float)v.latency.min * PERIOD_US / 1000.0f),
               (double)((float)v.latency.max * PERIOD_US / 1000.0f),
               (unsigned long)expected_latency(v.cipher), (unsigned long)v.no_data);
    }
    printf(" Times [us]  : encrypt %.2f / %.2f | decrypt %.2f / %.2f | full tick %.1f / %.1f\n",
           (double)mean_us(&v.t_encrypt), (double)max_us(&v.t_encrypt),
           (double)mean_us(&v.t_decrypt), (double)max_us(&v.t_decrypt),
           (double)mean_us(&v.t_tick), (double)max_us(&v.t_tick));
    printf("               (mean / max; the tick has %d us available)\n", PERIOD_US);

    /* Warnings that help in the lab */
    if (v.bytes_tx > 0 && v.bytes_rx == 0) {
        printf(" >> WARNING: nothing arrives on RX2. Check the jumper wire between GPIO17 and GPIO16.\n");
    }
    if (v.adc_min != UINT32_MAX && v.adc_max - v.adc_min < 40) {
        printf(" >> WARNING: the input does not vary. Generator on, connected to GPIO34 and with common GND?\n");
    }
    if (v.adc_max >= 4095 || (v.adc_min == 0 && v.adc_max > 0)) {
        printf(" >> WARNING: the input reaches the ADC limit (0 or 4095): lower the amplitude.\n");
    }
    if (max_us(&v.t_tick) > (float)PERIOD_US || v.missed_ticks > 0) {
        printf(" >> WARNING: some tick did not fit in %d us (RNF2).\n", PERIOD_US);
    }
    if (v.aes_errors > 0) {
        printf(" >> WARNING: the AES library returned %lu errors.\n", (unsigned long)v.aes_errors);
    }
    if (v.desyncs > 0) {
        printf(" >> Sync was lost %lu %s in this window (since boot: %lu).\n",
               (unsigned long)v.desyncs, (v.desyncs == 1) ? "time" : "times",
               (unsigned long)v.total_desyncs);
    }
}

/* =========================================================================
 *  CONSOLE: handling keys and events
 * ========================================================================= */
static void request_cipher(cipher_t c)
{
    s_requested_cipher = c;
    s_auto_rearm = false;
    s_rearm_request = true;
    printf("\n>> Switching to %s: re-arming the link...\n", cipher_description(c));
}

static void set_output(output_t s)
{
    s_output = s;
    if (s == OUTPUT_NORMAL) {
        printf("\n>> NORMAL mode: the DAC outputs the decrypted signal.\n");
    } else {
        printf("\n>> EAVESDROP mode: the DAC outputs what travels on the wire (high byte, not decrypted).\n");
    }
}

static void handle_event(uint8_t ev)
{
    switch (ev) {
    case 'c': case 'C': request_cipher(CIPHER_CTR);   break;
    case 'b': case 'B': request_cipher(CIPHER_CBC);   break;
    case 'p': case 'P': request_cipher(CIPHER_NONE);  break;
    case 'n': case 'N': set_output(OUTPUT_NORMAL);    break;
    case 'e': case 'E': set_output(OUTPUT_EAVESDROP); break;

    case EV_BUTTON:
        printf("\n>> BOOT button");
        set_output((s_output == OUTPUT_NORMAL) ? OUTPUT_EAVESDROP : OUTPUT_NORMAL);
        break;

    case 's': case 'S':
        s_auto_rearm = false;
        s_rearm_request = true;
        printf("\n>> Resynchronizing the link (new counter / IV)...\n");
        break;

    case 'r': case 'R':
        s_zero_request = true;
        printf("\n>> Totals reset to zero.\n");
        break;

    case 'h': case 'H': case '?':
        show_help();
        break;

    case EV_STATS:         print_stats();   break;
    case EV_SESSION:       print_session(); break;

    case EV_DESYNC:
        if (s_desync_reason == REASON_IMPOSSIBLE) {
            printf("\n>> The receiver lost sync: %d or more of the last %d decrypted\n"
                   "   samples cannot come from the ADC (they are greater than 4095).\n",
                   SYNC_THRESHOLD, SYNC_WINDOW);
        } else {
            printf("\n>> Bytes were lost on the wire: %d or more of the last %d samples do not\n"
                   "   match the ones sent (if they are valid, the receiver recovered by itself,\n"
                   "   as CBC does, but the count of which sample is which ended up shifted).\n",
                   SYNC_THRESHOLD, SYNC_WINDOW);
        }
        if (AUTO_RESYNC) {
            printf("   The link re-arms itself (AUTO_RESYNC = 1).\n");
        } else {
            printf("   Press s to resynchronize (AUTO_RESYNC = 0).\n");
        }
        break;

    case '\r': case '\n': case ' ':
        break;

    default:
        if (ev >= 0x20 && ev < 0x7f) {
            printf("\n>> Key '%c' does nothing. h = help\n", (char)ev);
        }
        break;
    }
}

/* =========================================================================
 *  HARDWARE AES SELF-TEST (at boot)
 * ========================================================================= */
static void run_aes_self_test(void)
{
    printf(" Hardware AES self-test (FIPS-197 and NIST SP 800-38A vectors,\n"
           " going through the same transmitter and receiver as the signal): ");
    const int failures = cipher_self_test();
    if (failures == 0) {
        printf("OK (CTR and CBC, round trip)\n");
    } else {
        printf("FAIL (%d checks)\n", failures);
        printf("   >> WARNING: the AES library did not give the NIST results. The firmware keeps going,\n"
               "      but the verification will show mismatched samples. Check the configuration\n"
               "      (hardware AES enabled) and write it down.\n");
    }
}

/* =========================================================================
 *  app_main
 * ========================================================================= */
void app_main(void)
{
    printf("\n");
    printf("==============================================================================\n");
    printf("  DSP FINAL PROJECT - Real-time AES-128 encryption of a signal (ESP32)\n");
    printf("  GPIO34 (ADC) -> AES-128 -> UART2 GPIO17 -> wire -> GPIO16 -> GPIO25 (DAC)\n");
    printf("  fs = %d Hz | UART2 at %d baud | console UART0 at 115200\n", FS_HZ, LINK_BAUD);
    printf("==============================================================================\n");
    printf("  CAUTION: GPIO34 only accepts 0 to 3.3 V. Generator with low level 0 V\n");
    printf("  and high level 3 V, and the generator GND tied to the board GND.\n\n");

    /* 1) Random number for this boot, with real entropy. It has to come
     *    BEFORE the ADC is initialized: bootloader_random_enable() uses the ADC as a
     *    noise source (without Wi-Fi or Bluetooth, esp_random() is only
     *    pseudo-random). */
    bootloader_random_enable();
    esp_fill_random(s_nonce, sizeof(s_nonce));
    bootloader_random_disable();
    memset(s_next_counter, 0, sizeof(s_next_counter));
    memcpy(s_next_counter, s_nonce, sizeof(s_nonce));
    printf(" Random number for this boot (high half of the counter): ");
    print_hex(s_nonce, sizeof(s_nonce));
    printf("\n");

    /* 2) Peripherals: ADC and DAC, UART2, button, LED */
    peripherals_init();

    /* 3) Hardware AES self-test with the official vectors */
    run_aes_self_test();

    /* 4) Console on UART0 and event queue */
    console_init();
    s_events = xQueueCreate(16, sizeof(uint8_t));
    if (s_events == NULL) {
        ESP_LOGE(TAG, "Not enough memory for the event queue");
        return;
    }

    /* 5) Tasks. The sampling task runs alone on core 1, with high priority;
     *    everything else (console, button, timer, UART interrupts) on
     *    core 0. */
    xTaskCreatePinnedToCore(console_task, "console", 3072, NULL, 3, NULL, 0);
    xTaskCreatePinnedToCore(button_task, "button", 2048, NULL, 3, NULL, 0);
    xTaskCreatePinnedToCore(sampling_task, "sampling", 4096, NULL, 10, &s_sampling, 1);

    /* 6) Sampling timer: one notification every 125 us */
    const esp_timer_create_args_t timer_args = {
        .callback              = on_sampling_timer,
        .arg                   = s_sampling,
        .dispatch_method       = ESP_TIMER_TASK,
        .name                  = "sampling",
        .skip_unhandled_events = true,
    };
    esp_timer_handle_t timer;
    ESP_ERROR_CHECK(esp_timer_create(&timer_args, &timer));
    ESP_ERROR_CHECK(esp_timer_start_periodic(timer, PERIOD_US));

    printf("\n Starting with: %s, %s mode (hardware AES).\n",
           cipher_description(INITIAL_CIPHER), output_name(INITIAL_OUTPUT));
    printf(" Oscilloscope: CH1 = input (GPIO34), CH2 = output (GPIO25).\n");
    show_help();

    /* 7) Console loop */
    for (;;) {
        uint8_t ev;
        if (xQueueReceive(s_events, &ev, portMAX_DELAY) == pdTRUE) {
            handle_event(ev);
        }
    }
}
