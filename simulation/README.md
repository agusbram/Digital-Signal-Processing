# PC simulation — AES-128 encryption of the ADC signal

This folder is the **design and simulation stage** of the project. It reproduces on the PC the same chain that runs
on the ESP32 (ADC → encryption → UART2 → decryption → DAC) and analyzes the original and the encrypted signal with
the FFT.

## What it is and what it is not

- It **is** a bit-exact simulation of the chain: the samples are packed into bytes exactly as on the ESP32 (16 bits,
  little-endian), encrypted with AES-128, sent through a "channel" that acts as the wire between TX2 and RX2, and
  the receiver decrypts them with its own state, as on the board.
- It **is** the comparison between encrypting **sample by sample (CTR)** and **in blocks (CBC)**, plus ECB as a
  counterexample.
- It does **not** measure real times: the latency is computed from the UART speed and the sampling period.
  Real times are measured in the lab.
- It is **not** the firmware's encryption. Here AES is written in C (`aes128.c`) so that it builds on any PC with
  just gcc. The ESP32 uses the **hardware AES accelerator** through the ESP-IDF library. To be able to trust
  `aes128.c`, it is tested with the official vectors and compared against OpenSSL (see "Verification").
- What it **does** share with the firmware is the transmitter and receiver logic (`tx_sample` and `rx_byte`):
  [`firmware/main/cipher.c`](../firmware/main/cipher.c) is the same, with ESP-IDF's `esp_aes_crypt_ctr` /
  `esp_aes_crypt_cbc` instead of the `aes128.c` functions, which have the same shape.

## How to run it

```
./run_simulation.sh
```

Requirements: `gcc`, `make`, `octave` and `python3` with `numpy`, `matplotlib` and `cryptography`
(`pip install numpy matplotlib cryptography`). The Octave `signal` package is not needed.

Step by step, to run each part by hand:

```
make test_aes && ./test_aes                          # 1) AES against the official vectors
octave --eval "generate_signal('tone')"              # 2) generates signal.h
make -B cipher_sim && ./cipher_sim results/tone      # 3) full chain in CTR, CBC and ECB
python3 verify_with_openssl.py --signal tone         # 4) compares against OpenSSL
python3 analyze_cipher.py                            # 5) figures and metrics (also needs 'tone_noise')
octave --eval "analyze_fft('results/tone')"          # 6) the central FFT, in Octave
```

## Files

| File | What it does |
|---|---|
| `generate_signal.m` | Generates `signal.h` with what the ADC would read: 100 Hz tone, 12 bits, fs = 8 kHz, 4,000 samples. Types `tone` (ideal) and `tone_noise` (with Gaussian noise of 4 counts). |
| `aes128.h`, `aes128.c` | AES-128 according to FIPS-197 and the ECB, CBC and CTR modes (NIST SP 800-38A). Same shape as `esp_aes.h` in ESP-IDF. |
| `test_aes.c` | Tests `aes128.c` with 11 official vectors and checks that CTR 2 bytes at a time and CBC one block at a time give the same result as all at once. |
| `cipher_sim.c` | Simulates transmitter, channel and receiver in the three modes. Injects a 1-bit error into the channel (sample 1000). Writes one `.txt` per mode. |
| `verify_with_openssl.py` | Encrypts the signal again with OpenSSL (`cryptography` library) and compares byte by byte. |
| `analyze_cipher.py` | FFT, Welch, spectral flatness, autocorrelation, histogram, entropy, error propagation, ECB, repeated counter, UART budget and latency. Generates the figures and `metrics.md`. |
| `analyze_fft.m` | The FFT of the original, the encrypted (CTR and CBC) and the decrypted signal, done in Octave. |
| `Makefile`, `run_simulation.sh` | Build and run everything. |

## What it generates

**`results/`**

| File | Contents |
|---|---|
| `test_aes.txt` | Result of the 11 test vectors |
| `<signal>_<mode>.txt` | One row per sample: `n t x c y y_err dac_normal dac_eavesdrop dac_err` (see the header of `cipher_sim.c`) |
| `summary_<signal>.txt` | Console output of `cipher_sim`: bytes, check of the decryption and samples affected by the error |
| `openssl_check_<signal>.txt` | Byte-by-byte comparison against OpenSSL |
| `metrics.md` | Tables with all the metrics (the ones copied into the report) |

**`figures/`**

| Figure | What it shows |
|---|---|
| `fig01_original_signal.png` | The test signal in time and its spectrum |
| `fig02_time_original_vs_encrypted.png` | Original, encrypted with CTR and encrypted with CBC, in time |
| `fig03_fft_original_vs_encrypted.png` | **FFT of the original, the encrypted (CTR and CBC) and the decrypted signal**: the central analysis of the project |
| `fig04_decryption_and_dac.png` | Decrypted versus original (error 0) and DAC output in normal mode |
| `fig05_eavesdrop_mode.png` | DAC output in eavesdrop mode, its spectrum, and why the 12 → 8 bit conversion is not reused |
| `fig06_autocorrelation.png` | Autocorrelation of the original and of the encrypted signal |
| `fig07_histograms.png` | Histogram of values and entropy |
| `fig08_error_propagation.png` | One wrong bit in the channel: 1 affected sample with CTR, 9 with CBC, 8 with ECB |
| `fig09_ecb_counterexample.png` | ECB reveals the periodicity of the tone in the FFT |
| `fig10_latency.png` | Timing diagram and expected delay on the oscilloscope: CTR versus CBC |
| `fig11_ctr_repeated_counter.png` | What happens if the CTR counter is repeated |
| `octave_fft_original_vs_encrypted.png` | The same FFT as in figure 3, done with Octave |

## Verification

- `test_aes`: **11 of 11** official vectors OK (FIPS-197 appendices B and C.1; SP 800-38A F.1, F.2 and F.5).
- `verify_with_openssl.py`: for both signals and in the three modes, the **8,000 encrypted bytes** are identical to
  OpenSSL's and the decryption matches the original.
- `cipher_sim`: in the three modes the decrypted signal is **identical** to the original (0 differences in 4,000
  samples).

## Fixed parameters (so that it is reproducible)

| Parameter | Value | Where to change it |
|---|---|---|
| fs, N, f0, amplitude | 8,000 Hz, 4,000 samples, 100 Hz, 1,600 counts around 2,048 | `generate_signal.m` (and the constants of `analyze_cipher.py`) |
| AES-128 key | `2b7e151628aed2a6abf7158809cf4f3c` (the one from NIST SP 800-38A) | `cipher_sim.c` and `verify_with_openssl.py` |
| CBC IV | `000102030405060708090a0b0c0d0e0f` | same |
| CTR initial counter | `f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff` | same |
| Injected error | bit 3 of the high byte of sample 1000 (bit 11 of the word) | `ERROR_SAMPLE`, `ERROR_BIT` in `cipher_sim.c` |

In the real system the key is **not** hard-coded in the code of a product, and the IV or initial counter are
generated with the hardware RNG in each session. Figure 11 shows why the CTR counter must never be repeated.
