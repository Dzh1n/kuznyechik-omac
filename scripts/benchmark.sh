#!/bin/bash
#   scripts/benchmark.sh [размер]

cd "$(dirname "$0")/.." || exit 1
SIZE="${1:-104857600}"
EXE=bin/crypto_system
[ -x "$EXE" ] || EXE="$EXE.exe"
if [ ! -x "$EXE" ]; then
    echo "Сначала соберите проект: make all" >&2
    exit 1
fi

mkdir -p data logs
BLOCKS=$(( (SIZE + 1048575) / 1048576 ))
dd if=/dev/urandom of=bench_src.bin bs=1M count="$BLOCKS" status=none
truncate -s "$SIZE" bench_src.bin

[ -f data/program_hash.txt ] || "$EXE" </dev/null >/dev/null

measure() {
    local start end
    start=$(date +%s%N)
    "$@" >/dev/null 2>&1
    end=$(date +%s%N)
    echo $(( (end - start) / 1000000 ))
}

ms=$(measure "$EXE" -e x bench_src.bin bench_enc.bin)
printf 'шифрование %d байт: %d мс, %.1f МиБ/с\n' "$SIZE" "$ms" "$(awk -v s="$SIZE" -v ms="$ms" 'BEGIN {print s / 1048576 / (ms / 1000)}')"

ms=$(measure "$EXE" -d x bench_enc.bin bench_dec.bin)
printf 'расшифровывание %d байт: %d мс, %.1f МиБ/с\n' "$SIZE" "$ms" "$(awk -v s="$SIZE" -v ms="$ms" 'BEGIN {print s / 1048576 / (ms / 1000)}')"

if cmp -s bench_src.bin bench_dec.bin; then
    echo "round-trip: ok"
else
    echo "round-trip: FAIL"
fi

rm -f bench_src.bin bench_enc.bin bench_dec.bin
