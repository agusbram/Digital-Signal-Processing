# Main component of the firmware.
# PRIV_REQUIRES lists the ESP-IDF components the code uses:
#   esp_adc            ADC (adc_oneshot)
#   esp_driver_dac     DAC (dac_oneshot)
#   esp_driver_uart    UART2 (link) and UART0 (console)
#   vfs                so that read()/printf use the UART0 driver
#   esp_driver_gpio    BOOT button, LED and measurement pin
#   esp_timer          sampling timer
#   mbedtls            hardware AES: esp_aes_crypt_ctr / esp_aes_crypt_cbc (aes/esp_aes.h)
#   bootloader_support entropy source for the random number drawn at boot
idf_component_register(
    SRCS "main.c" "peripherals.c" "cipher.c"
    INCLUDE_DIRS "."
    PRIV_REQUIRES esp_adc esp_driver_dac esp_driver_uart vfs esp_driver_gpio
                  esp_timer mbedtls bootloader_support
)
