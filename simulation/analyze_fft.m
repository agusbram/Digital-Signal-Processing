function analyze_fft(prefix)
% ANALYZE_FFT  FFT of the original signal and of the encrypted one, done in Octave.
%
%   analyze_fft('results/tone')
%
% Final project - Digital Signal Processing (IUA, 2026)
%
% It is the Octave version of the central analysis of the project: the FFT of the original
% signal and of the encrypted one. It computes the FFT, the single-sided amplitude spectrum
% and its dB scale, and exports the PNG without opening windows (graphics_toolkit gnuplot).
% The complete analysis (Welch, autocorrelation, ECB, latency) is in
% analyze_cipher.py; this script makes it possible to repeat the central part in Octave.

  if nargin < 1
    prefix = 'results/tone';
  end
  fs = 8000;
  f0 = 100;

  % columns: n t x c y y_err dac_normal dac_eavesdrop dac_err
  ctr = load([prefix '_ctr.txt']);
  cbc = load([prefix '_cbc.txt']);

  % Centered and normalized to [-1, 1): the original is 12 bits, the encrypted one 16
  signals = { (ctr(:, 3) - 2048) / 2048, ...
              (ctr(:, 4) - 32768) / 32768, ...
              (cbc(:, 4) - 32768) / 32768, ...
              (ctr(:, 5) - 2048) / 2048 };
  titles = {'Original', 'Encrypted with CTR', 'Encrypted with CBC', 'Decrypted (CTR)'};
  colors = {[0.35 0.35 0.35], [0.12 0.47 0.71], [1.0 0.5 0.05], [0.58 0.4 0.74]};

  N = numel(signals{1});
  f = (0:N/2-1) * fs / N;
  k0 = round(f0 * N / fs) + 1;        % index of 100 Hz (Octave counts from 1)

  warning('off', 'all');              % gnuplot warns that it is not the preferred toolkit
  graphics_toolkit('gnuplot');
  fig = figure('visible', 'off');
  set(fig, 'PaperUnits', 'inches', 'PaperPosition', [0 0 10 10]);

  for i = 1:4
    X = fft(signals{i});
    P1 = abs(X(1:N/2)) / N;
    P1(2:end) = 2 * P1(2:end);        % single-sided: everything except DC is doubled
    P1_db = max(20 * log10(P1 + 1e-12), -160);

    subplot(4, 1, i);
    plot(f, P1_db, 'Color', colors{i});
    grid on;
    xlim([0 fs/2]);
    ylim([-80 8]);
    ylabel('Magnitude [dB]');
    title(sprintf('%s - at %d Hz: %.1f dB', titles{i}, f0, P1_db(k0)));

    printf('  %-18s at %d Hz: %7.1f dB | mean spectrum level: %6.1f dB\n', ...
           titles{i}, f0, P1_db(k0), 10 * log10(mean(P1(2:end) .^ 2)));
  end
  xlabel('Frequency [Hz]');

  print(fig, 'figures/octave_fft_original_vs_encrypted.png', '-dpng', '-r150');
  close(fig);
  printf('  figure: figures/octave_fft_original_vs_encrypted.png\n');
end
