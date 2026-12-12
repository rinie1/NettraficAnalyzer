#!/usr/bin/env bash
# Регрессионный тест без окна: ./nettraffic --report. Нужны собранный бинарник и python3.
set -u
cd "$(dirname "$0")/.."
BIN=./nettraffic
[ -x "$BIN" ] || { echo "Сначала выполните make"; exit 2; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
fail=0
check() { if [ "$2" -eq 0 ]; then echo "  OK   $1"; else echo "  FAIL $1"; fail=1; fi; }
episodes() { sed -n '/^Эпизоды/,/^Статистика/p' ; }

echo "[1] Реконструкция KongTuke: DoS нет, flood быть не должно"
python3 tests/make_kongtuke_like_pcap.py "$TMP/clean.pcap"
out=$($BIN --report "$TMP/clean.pcap" | episodes)
echo "$out" | grep -q "Flood"; [ $? -ne 0 ]; check "нет эпизодов «… Flood»" $?
echo "$out" | grep -q "Крупная передача данных"; check "скачивание файла распознано как крупная передача" $?

for kind in syn udp icmp; do
    case $kind in syn) label="SYN Flood";; udp) label="UDP Flood";; icmp) label="ICMP Flood";; esac
    echo "[2] Тот же фон + настоящий $label"
    python3 tests/make_kongtuke_like_pcap.py "$TMP/$kind.pcap" --inject "$kind"
    $BIN --report "$TMP/$kind.pcap" | episodes | grep -q "$label"; check "$label найден" $?
done

echo "[3] UCM-подобный PCAP (атаки > 50 % активных интервалов), база подбирается автоматически"
python3 tests/make_ucm_like_pcap.py "$TMP/ucm.pcap"
for m in ewma iqr zscore threshold; do
    out=$($BIN --report "$TMP/ucm.pcap" -m $m --png "$TMP/c_$m.png")
    echo "$out" | grep -q "выбрана автоматически"; check "[$m] база выбрана автоматически" $?
    for name in "SYN Flood" "ICMP Flood" "UDP Flood"; do
        echo "$out" | episodes | grep -q "$name"; check "[$m] $name найден" $?
    done
    [ -s "$TMP/c_$m.png" ]; check "[$m] PNG графика создан" $?
done
out=$($BIN --report "$TMP/ucm.pcap" -m ewma)
n=$(echo "$out" | grep -o 'Всплесков выбранным методом: [0-9]*' | grep -o '[0-9]*$')
[ "${n:-0}" -ge 100 ]; check "EWMA не «растворяет» длинную атаку: $n всплесков (ожидается ≥ 100)" $?

[ $fail -eq 0 ] && echo "ВСЕ ТЕСТЫ ПРОЙДЕНЫ" || { echo "ЕСТЬ ОШИБКИ"; exit 1; }
