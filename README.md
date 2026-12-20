# Real-time AES-128 encryption of a signal acquired with the ESP32

Final project for **Digital Signal Processing** — Instituto Universitario Aeronáutico (CRU-IUA), Córdoba, Argentina,
2026.

An ESP32 acquires an analog signal with its ADC, encrypts every sample with **AES-128 using the chip's hardware
accelerator**, sends it through a UART, receives it, decrypts it and rebuilds it with the DAC. The project compares
two ways of encrypting a signal in real time — **sample by sample (CTR mode)** and **in blocks (CBC mode)** — and
measures the latency each one adds. Before moving to the board, the whole system was simulated on a PC and the
encrypted signal was analyzed with the FFT.

## Authors

- Agustín Eduardo Brambilla — [@agusbram](https://github.com/agusbram)
- Sofía Milagros Suppia — [@SofiaSuppia](https://github.com/SofiaSuppia)
- Maximo Teyo — [@maxiteyo](https://github.com/maxiteyo)

## How it works

```
generator --> ADC (GPIO34) --> AES ENCRYPTION --> UART2 TX (GPIO17)
                                                      |  jumper wire, 921600 baud
                                                      v
oscilloscope <-- DAC (GPIO25) <-- AES DECRYPTION <-- UART2 RX (GPIO16)
```

- **Sampling:** 8 kHz, 12 bits. Each sample travels as a 16-bit word (2 bytes).
- **Link:** UART2 goes out through TX and comes back through RX via a jumper wire (closed loop). The transmitter and
  the receiver keep separate states, as if they were two devices, but they share the key because they live on the
  same chip. At 921600 baud the signal uses 17.4 % of the link (at 115200 baud it would not fit).
- **Encryption:** done by the ESP32 AES accelerator through the ESP-IDF library (`aes/esp_aes.h`):
  `esp_aes_crypt_ctr()` and `esp_aes_crypt_cbc()`. The firmware has no AES implementation of its own.
- **CTR or CBC:** CTR encrypts each sample as soon as it arrives (1-sample latency, 0.125 ms). CBC has to collect
  8 samples to fill a 16-byte block (9-sample latency, 1.125 ms). The mode can be switched live from the serial
  monitor.
- **Eavesdrop mode:** the DAC outputs what travels on the wire, without decrypting it. On the oscilloscope it looks
  like noise: that is what someone tapping the line would see.

## Standards

The design and its verification follow the standards published by NIST and other standards bodies:

| Standard | What it was used for |
|---|---|
| NIST **FIPS 197** — *Advanced Encryption Standard (AES)* | The AES-128 algorithm. Its test vectors (appendices B and C.1) verify the simulation's implementation and the ESP32 accelerator. |
| NIST **SP 800-38A** — *Recommendation for Block Cipher Modes of Operation* | The CTR, CBC and ECB modes, their test vectors (F.1, F.2 and F.5), the counter block construction and the generation of the CBC IV (appendix C). |
| IETF **RFC 3711** — *The Secure Real-time Transport Protocol (SRTP)* | Design reference: AES in counter mode is what real-time voice systems use. |
| IETF **RFC 7714** — *AES-GCM Authenticated Encryption in SRTP* | Reference for the proposed improvement of adding authentication. |

In addition, the simulation's ciphertext was compared byte by byte against OpenSSL.

> The AES key used in the project is the one from the NIST SP 800-38A examples. It is public: it serves for a
> demonstration and to check against the official vectors, not to protect real data.

## Results

Measured on the board with an 800 Hz sine wave between 0 and 3 V:

| Mode | Latency (firmware) | Input → output delay (oscilloscope) | Time per sample, mean / max | Mismatched samples |
|---|---|---|---|---|
| Plain (unencrypted) | 1 sample | 0.246 ms | 87.3 / 112.3 µs | 0 |
| CTR | 1 sample | 0.255 ms | 101.9 / 133.6 µs | 0 |
| CBC | 9 samples | 1.219 ms | 62.5 / 105.0 µs | 0 |

- The decrypted signal was **identical** to the transmitted one: 0 mismatched samples out of almost 17 million.
- The latency matched the one computed in the simulation. The delay difference between CBC and CTR was 0.96 ms,
  against 1 ms in theory (the 8 samples CBC waits for to fill a block).
- In the simulation, the FFT of the encrypted signal is flat, like that of white noise: encryption erases the
  structure of the signal.
- That is why **CTR** was chosen as the main mode for a real-time signal.

The full analysis is in [`Final_Report.pdf`](Final_Report.pdf).

## Repository layout

```
├── Final_Report.pdf            project report: theory, design, simulation, implementation and measurements
├── Slides.pdf                  presentation (also as Slides.pptx)
├── Slides.pptx
├── Possible_Improvements.docx  proposed improvements (AES-GCM, two boards, DMA, post-quantum cryptography)
├── captures/                   lab photos of the setup and the oscilloscope, and console screenshots
├── simulation/                 PC simulation (C, Octave and Python) and FFT analysis
└── firmware/                   ESP32 firmware (ESP-IDF 6.0.1, C)
```

The console screenshots in `captures/` were taken with the original Spanish-language version of the firmware; the
published firmware prints the same information in English.

## How to reproduce it

### Simulation (PC)

Requires `gcc`, `make`, GNU Octave and Python 3 with `numpy`, `matplotlib` and `cryptography`.

```
cd simulation
./run_simulation.sh
```

It checks AES against the official test vectors, simulates transmitter, channel and receiver in CTR, CBC and ECB,
compares against OpenSSL and generates the figures in `simulation/figures/`. Details in
[`simulation/README.md`](simulation/README.md).

### Firmware (ESP32)

Requires an ESP32 DevKit V1 (WROOM-32) board and [ESP-IDF](https://docs.espressif.com/projects/esp-idf/) 6.0.1.

```
cd firmware
idf.py set-target esp32
idf.py build
idf.py -p PORT flash monitor
```

Wiring, serial monitor keys and how to read the console are in [`firmware/README.md`](firmware/README.md).
