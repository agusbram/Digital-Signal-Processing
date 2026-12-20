/*
 * =============================================================================
 *  peripherals.c - ADC, DAC, UART2 (link), console, button, LED
 * -----------------------------------------------------------------------------
 *  Final project - Digital Signal Processing (IUA, 2026)
 * =============================================================================
 */
#include "esp_err.h"
#include "esp_log.h"
#include "esp_adc/adc_oneshot.h"
#include "driver/dac_oneshot.h"
#include "driver/gpio.h"
#include "driver/uart.h"
#include "driver/uart_vfs.h"

#include "config.h"
#include "peripherals.h"

static const char *TAG = "peripherals";

static adc_oneshot_unit_handle_t s_adc = NULL;
static dac_oneshot_handle_t      s_dac = NULL;

/* UART2 buffers. The receive buffer holds what arrives until the
 * sampling task reads it (at most, a few bytes per tick). */
#define LINK_BUFFER_RX     1024
#define LINK_BUFFER_TX     0      /* 0 = uart_write_bytes() writes straight into the FIFO */

static void init_adc(void)
{
    adc_oneshot_unit_init_cfg_t adc_init_cfg = {
        .unit_id = ADC_IN_UNIT,
    };
    ESP_ERROR_CHECK(adc_oneshot_new_unit(&adc_init_cfg, &s_adc));

    adc_oneshot_chan_cfg_t adc_chan_cfg = {
        .atten    = ADC_IN_ATTEN,          /* full range ~0..3.1 V */
        .bitwidth = ADC_BITWIDTH_DEFAULT,  /* 12 bits */
    };
    ESP_ERROR_CHECK(adc_oneshot_config_channel(s_adc, ADC_IN_CHANNEL, &adc_chan_cfg));
}

static void init_dac(void)
{
    dac_oneshot_config_t dac_cfg = {
        .chan_id = DAC_OUT_CHANNEL,
    };
    ESP_ERROR_CHECK(dac_oneshot_new_channel(&dac_cfg, &s_dac));
    ESP_ERROR_CHECK(dac_oneshot_output_voltage(s_dac, 128));   /* midpoint */
}

static void init_link(void)
{
    const uart_config_t cfg = {
        .baud_rate  = LINK_BAUD,
        .data_bits  = UART_DATA_8_BITS,      /* 8N1: 10 bits per byte */
        .parity     = UART_PARITY_DISABLE,
        .stop_bits  = UART_STOP_BITS_1,
        .flow_ctrl  = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    ESP_ERROR_CHECK(uart_driver_install(LINK_UART, LINK_BUFFER_RX, LINK_BUFFER_TX,
                                        0, NULL, 0));
    ESP_ERROR_CHECK(uart_param_config(LINK_UART, &cfg));
    ESP_ERROR_CHECK(uart_set_pin(LINK_UART, LINK_PIN_TX, LINK_PIN_RX,
                                 UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE));

    /* If the wire is disconnected, RX2 stays idle (high) and no
     * spurious bytes show up. */
    ESP_ERROR_CHECK(gpio_pullup_en(LINK_PIN_RX));

    /* IMPORTANT FOR LATENCY. The driver moves the bytes from the UART FIFO to
     * the buffer only when there are 120 in the FIFO or when the line stays
     * silent for 10 "byte times". With CTR, 2 bytes arrive every 125 us and
     * the line is never silent for 10 byte times (108 us at 921600):
     * the bytes would be grouped 120 at a time and the latency would rise to about 60
     * samples. That is why notification is requested with 2 bytes in the FIFO (threshold 1 = "more
     * than 1") and with 2 byte times of silence (~22 us). */
    ESP_ERROR_CHECK(uart_set_rx_full_threshold(LINK_UART, 1));
    ESP_ERROR_CHECK(uart_set_rx_timeout(LINK_UART, 2));

#if LINK_INTERNAL_LOOPBACK
    ESP_ERROR_CHECK(uart_set_loop_back(LINK_UART, true));
    ESP_LOGW(TAG, "UART2 in INTERNAL loopback: the jumper wire is not used");
#endif
    ESP_LOGI(TAG, "UART2 ready: %d baud, TX = GPIO%d, RX = GPIO%d",
             LINK_BAUD, (int)LINK_PIN_TX, (int)LINK_PIN_RX);
}

static void init_gpio(void)
{
    /* BOOT button (GPIO0): input with pull-up; pressed = low level */
    const gpio_config_t button = {
        .pin_bit_mask = 1ULL << PIN_BUTTON,
        .mode         = GPIO_MODE_INPUT,
        .pull_up_en   = GPIO_PULLUP_ENABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&button));

    /* LED and measurement pin: outputs */
    uint64_t outputs = 1ULL << PIN_LED;
#if USE_MEASURE_PIN
    outputs |= 1ULL << PIN_MEASURE;
#endif
    const gpio_config_t leds = {
        .pin_bit_mask = outputs,
        .mode         = GPIO_MODE_OUTPUT,
        .pull_up_en   = GPIO_PULLUP_DISABLE,
        .pull_down_en = GPIO_PULLDOWN_DISABLE,
        .intr_type    = GPIO_INTR_DISABLE,
    };
    ESP_ERROR_CHECK(gpio_config(&leds));
    gpio_set_level(PIN_LED, 0);
#if USE_MEASURE_PIN
    gpio_set_level(PIN_MEASURE, 0);
#endif
}

void peripherals_init(void)
{
    init_adc();
    init_dac();
    init_link();
    init_gpio();
    ESP_LOGI(TAG, "ADC1 channel 6 (GPIO34) and DAC1 (GPIO25) ready");
}

void console_init(void)
{
    /* The order matters: first the UART0 driver is
     * installed and then the VFS is told to use it. If done the other way round,
     * the printf output gets mixed up with the driver and is corrupted. */
    ESP_ERROR_CHECK(uart_driver_install(CONSOLE_UART, 512, 0, 0, NULL, 0));
    uart_vfs_dev_use_driver(CONSOLE_UART);
}

/* ------------------------------------------------------------------------- */

int adc_read(void)
{
    int raw = 0;
    if (adc_oneshot_read(s_adc, ADC_IN_CHANNEL, &raw) != ESP_OK) {
        return -1;
    }
    return raw;
}

void dac_write(uint8_t code)
{
    dac_oneshot_output_voltage(s_dac, code);
}

int link_send(const uint8_t *data, size_t n)
{
    return uart_write_bytes(LINK_UART, data, n);
}

int link_receive(uint8_t *data, size_t max)
{
    /* Last argument 0: do not wait, return what is already in the buffer */
    int n = uart_read_bytes(LINK_UART, data, (uint32_t)max, 0);
    return (n < 0) ? 0 : n;
}

void link_flush(void)
{
    uart_flush_input(LINK_UART);
}

bool button_pressed(void)
{
    return gpio_get_level(PIN_BUTTON) == 0;
}

void led_set(bool on)
{
    gpio_set_level(PIN_LED, on ? 1 : 0);
}

void measure_pin_set(bool high)
{
#if USE_MEASURE_PIN
    gpio_set_level(PIN_MEASURE, high ? 1 : 0);
#else
    (void)high;
#endif
}
