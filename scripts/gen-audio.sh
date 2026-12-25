#!/usr/bin/env bash
# Generates the bundled digit voice samples for the audio provider.
# Requires espeak-ng and ffmpeg. Output: 16 kHz, 16-bit mono PCM WAV.
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="$root/internal/providers/audio/samples"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

langs=(en hi es fr de pt)

declare -A words
words[en]="zero one two three four five six seven eight nine"
words[hi]="शून्य एक दो तीन चार पाँच छह सात आठ नौ"
words[es]="cero uno dos tres cuatro cinco seis siete ocho nueve"
words[fr]="zéro un deux trois quatre cinq six sept huit neuf"
words[de]="null eins zwei drei vier fünf sechs sieben acht neun"
words[pt]="zero um dois três quatro cinco seis sete oito nove"

for lang in "${langs[@]}"; do
  read -r -a list <<< "${words[$lang]}"
  if [ "${#list[@]}" -ne 10 ]; then
    echo "expected 10 words for $lang, got ${#list[@]}" >&2
    exit 1
  fi
  mkdir -p "$out/$lang"
  for d in "${!list[@]}"; do
    raw="$tmp/$lang-$d-raw.wav"
    final="$out/$lang/$d.wav"
    espeak-ng -v "$lang" -s 130 -w "$raw" "${list[$d]}"
    ffmpeg -hide_banner -loglevel error -y -i "$raw" \
      -af "silenceremove=start_periods=1:start_threshold=-45dB:start_silence=0.01,areverse,silenceremove=start_periods=1:start_threshold=-45dB:start_silence=0.01,areverse,atempo=1.15" \
      -ar 16000 -ac 1 -c:a pcm_s16le "$final"
    dur="$(ffprobe -v error -show_entries format=duration -of csv=p=0 "$final")"
    if ! awk -v d="$dur" 'BEGIN { exit !(d >= 0.1 && d <= 0.8) }'; then
      echo "unexpected duration for $lang/$d: $dur" >&2
      exit 1
    fi
  done
done

echo "generated $(find "$out" -name '*.wav' | wc -l) samples in $out"
du -sh "$out"
