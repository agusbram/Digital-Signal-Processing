# Firmware — ESP32 with ESP-IDF 6.0.1

C firmware for an ESP32 DevKit V1 (WROOM-32). It acquires a signal with the ADC, encrypts it with AES-128 in
hardware, sends it over UART2 in a closed loop, decrypts it and rebuilds it with the DAC. Tested on the board: see
the results in the [main README](../README.md).

## What it does

```
generator --> GPIO34 (ADC1_CH6) --> ENCRYPT --> UART2 TX (GPIO17)
                                                    |  jumper wire, 921600 baud
                                                    v
oscilloscope <-- GPIO25 (DAC1) <-- selector <-- DECRYPTION <-- UART2 RX (GPIO16)
                                     |  normal:    the decrypted sample
                                     |  eavesdrop: what travelled on the wire (high byte)
                                console (UART0, keys) and BOOT button
```

Every 125 µs (fs = 8 kHz) the ESP32 reads the ADC, encrypts the sample, sends it over UART2, reads what arrived on
RX2, decrypts it and writes the DAC. The transmitter and the receiver each have their own state, as if they were two
separate devices: the receiver only knows the bytes that arrive over the wire.

**All the encryption is done in hardware.** It is performed by the ESP32 AES accelerator through the ESP-IDF
library (`aes/esp_aes.h`, `mbedtls` component):

| Function | Use |
|---|---|
| `esp_aes_init` / `esp_aes_setkey(ctx, key, 128)` / `esp_aes_free` | Context and key of each endpoint |
| `esp_aes_crypt_ctr()` | Encrypt and decrypt in CTR, 2 bytes per sample at a time |
| `esp_aes_crypt_cbc(..., ESP_AES_ENCRYPT / ESP_AES_DECRYPT, ...)` | Encrypt and decrypt in CBC, in 16-byte blocks (8 samples) |
| `esp_aes_crypt_ecb()` | A single block, to generate the IV of each CBC session |

The transmitter and receiver logic is the same as in the simulation
([`../simulation/cipher_sim.c`](../simulation/cipher_sim.c)), which uses a C implementation of AES whose functions
have the same shape.

## Files

| File | What it does |
|---|---|
| `main/config.h` | **Everything that can be changed:** cipher and mode at boot, pins, baud rate, key |
| `main/cipher.c/.h` | Transmitter (`tx_sample`) and receiver (`rx_byte`) in CTR, CBC or plain (unencrypted), with the AES library; self-test with NIST vectors |
| `main/main.c` | Sampling task, timer, link re-arm, verification, statistics, console, button |
| `main/peripherals.c/.h` | ADC, DAC, UART2, UART0 console, button, LED |
| `sdkconfig.defaults` | ESP32, CPU at 240 MHz, `-O2`, **hardware AES** (`CONFIG_MBEDTLS_HARDWARE_AES=y`), console at 115,200 baud |

## Build and flash

With ESP-IDF 6.0.1 installed and loaded in the terminal:

```
cd firmware
idf.py set-target esp32
idf.py build
idf.py -p /dev/ttyUSB0 flash monitor      # on Windows the port is something like COM3
```

- `set-target` is only needed the first time: it creates the `sdkconfig` from `sdkconfig.defaults`.
- Prefer a path without accented characters or ñ: ESP-IDF can fail with those characters.
- To exit the monitor: `Ctrl + ]`.

## Connections

| Pin | What goes there | Note |
|---|---|---|
| **GPIO34** (ADC1_CH6) | Function generator (and oscilloscope CH1) | Sine wave between 0 and 3 V. GPIO34 does not tolerate negative voltages or voltages above 3.6 V. **Common GND with the board.** |
| **GPIO25** (DAC1) | Oscilloscope CH2 | Output from 0 to 3.3 V |
| **GPIO17 → GPIO16** | Jumper wire (TX2 → RX2) | It is the "channel" of the link |
| GPIO4 (optional) | Oscilloscope | High while each sample is being processed |
| BOOT button (GPIO0) | — | Toggles normal / eavesdrop. Do not hold it down while resetting |

## Choosing CTR or CBC, and the other keys

Live, from the serial monitor (the link re-arms itself with a new counter or IV), or at boot with
`INITIAL_CIPHER` in `main/config.h`:

| Key | What it does |
|---|---|
| `c` | **CTR** encryption, sample by sample (main mode) |
| `b` | **CBC** encryption, blocks of 8 samples |
| `p` | Plain (unencrypted) |
| `n` | **Normal** mode: the DAC outputs the decrypted signal |
| `e` | **Eavesdrop** mode: the DAC outputs what travels on the wire, not decrypted (high byte of each word) |
| BOOT button | Toggles normal / eavesdrop |
| `s` | Resynchronize the link |
| `r` | Reset the totals to zero |
| `h` | Help |

The blue LED blinks at 1 Hz in normal mode and at 4 Hz in eavesdrop mode.

## The console

At boot, the firmware runs the official FIPS-197 and NIST SP 800-38A vectors through the same transmitter and
receiver as the signal, with the accelerator, and shows the result of that self-test. After that it reports every
2 s (real example, with CTR):

```
Mode NORMAL | AES-128 CTR (sample by sample) | session 7
Sampling    : actual fs 8000.0 Hz (requested 8000) | missed ticks 0 | ADC between 0 and 3815
UART2 link  : TX 16000 B/s | RX 16000 B/s | usage 17.4 % of 921600 baud
Verification: 16000 compared, 0 mismatched | since boot: 14879884 and 0 (RNF1)
Latency     : 1 to 1 samples = 0.125 to 0.125 ms | expected 1 | no data for DAC 0
Times [us]  : encrypt 6.52 / 8.60 | decrypt 17.11 / 18.33 | full tick 101.9 / 133.6
              (mean / max; the tick has 125 us available)
```

| Line | What it says |
|---|---|
| Sampling | Actual sampling frequency, ticks in which the task did not get to run, and range read by the ADC |
| UART2 link | Bytes per second in each direction and UART usage |
| Verification | How many decrypted samples do not match the ones sent: it must be 0 |
| Latency | How many ticks pass between the ADC taking a sample and that sample going out the DAC (CTR 1, CBC 9) |
| Times | Encryption per sample, decryption per tick and full tick, in µs, measured with the CPU cycle counter |

The RNF codes shown on the console are the non-functional requirements of the report (RNF stands for the Spanish
*requerimiento no funcional*).

## Design decisions

- **Buffers aligned to 4 bytes.** On the ESP32 the library reads and writes the blocks 32 bits at a time; a
  misaligned buffer makes the chip reset. That is why the counter, the keystream, the IV and the blocks are declared
  with `__attribute__((aligned(4)))`.
- **Use of the accelerator.** Each call holds the accelerator for a few microseconds with the interrupts of that core
  disabled. Since only the sampling task runs on core 1, it does not interfere with the rest.
- **The CTR counter never repeats.** The counter block is an 8-byte random number, drawn at boot with real entropy
  (`bootloader_random_enable()`), followed by a block number that keeps advancing across sessions. The IV of each
  CBC session is AES_K(random number ‖ session number), one of the methods of NIST SP 800-38A (appendix C).
- **UART driver.** By default, the driver delivers the received bytes only when there are 120 in the FIFO or after
  10 byte times of silence; with CTR that would raise the latency to about 60 samples. It is configured with
  `uart_set_rx_full_threshold(1)` and `uart_set_rx_timeout(2)`.
- **Link re-arm.** When the cipher changes or the link is resynchronized, the transmitter stops sending for 2 ms, the
  bytes in flight are discarded and both endpoints start together with a new counter or IV. If the receiver decrypts
  many impossible samples (greater than 4095), it detects that sync was lost and re-arms the link by itself.

## Troubleshooting

| Symptom | What to do |
|---|---|
| Build error: "Hardware AES is not enabled" | `idf.py menuconfig` → Component config → mbedTLS → "Enable hardware AES acceleration", or delete the old `sdkconfig` so that `sdkconfig.defaults` is used |
| Build error in `aes/esp_aes.h` | Check that `mbedtls` is in `PRIV_REQUIRES` of `main/CMakeLists.txt` and that the version is ESP-IDF 6.0.1 |
| "WARNING: nothing arrives on RX2" | Check the wire between GPIO17 and GPIO16. To rule it out, set `LINK_INTERNAL_LOOPBACK 1` in `config.h` |
| "WARNING: the input does not vary" | Generator on, connected to GPIO34 and with common GND |
| "WARNING: the input reaches the ADC limit" | The ESP32 ADC reads 0 below ~0.1 V: raise the low level of the generator or lower the amplitude |
