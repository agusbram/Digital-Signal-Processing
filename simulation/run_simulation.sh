#!/usr/bin/env bash
# =============================================================================
#  Runs the whole PC simulation, end to end
#
#  1) Checks the AES with the official test vectors          -> results/test_aes.txt
#  2) For each signal (noisy tone and ideal tone):
#       generates signal.h (Octave), builds and runs the chain -> results/<signal>_<mode>.txt
#       and checks it against OpenSSL                       -> results/openssl_check_<signal>.txt
#  3) Spectral and statistical analysis + figures (Python)  -> figures/*.png, results/metrics.md
#  4) The same FFT, done in Octave                          -> figures/octave_fft_original_vs_encrypted.png
#
#  Requirements: gcc, make, octave, python3 with numpy, matplotlib and cryptography
#  Usage:        ./run_simulation.sh
# =============================================================================
set -euo pipefail
cd "$(dirname "$0")"
mkdir -p results figures

echo "== 1) AES-128 verification with official test vectors =="
make -s test_aes
./test_aes | tee results/test_aes.txt

# The ideal tone goes last, so signal.h ends up with the main signal.
for sig in tone_noise tone; do
    echo
    echo "== 2) Signal '${sig}': generate, encrypt -> UART -> decrypt, and verify =="
    octave --no-gui --quiet --eval "generate_signal('${sig}')"
    make -s -B cipher_sim
    ./cipher_sim "results/${sig}" | tee "results/summary_${sig}.txt"
    python3 verify_with_openssl.py --signal "${sig}" | tee "results/openssl_check_${sig}.txt"
done

echo
echo "== 3) Spectral and statistical analysis (Python) =="
python3 analyze_cipher.py

echo
echo "== 4) Original vs encrypted FFT in Octave =="
octave --no-gui --quiet --eval "analyze_fft('results/tone')"

echo
echo "Done: tables in results/ and figures in figures/."
