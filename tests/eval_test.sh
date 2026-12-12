#!/usr/bin/env bash
# Тест режима --eval: синтетика с метками, ROC-кривые, качество классификации.
set -u
cd "$(dirname "$0")/.."
BIN=./nettraffic
[ -x "$BIN" ] || { echo "Сначала выполните make"; exit 2; }
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
fail=0
check() { if [ "$2" -eq 0 ]; then echo "  OK   $1"; else echo "  FAIL $1"; fail=1; fi; }

python3 tests/make_labeled_pcap.py "$TMP/l.pcap" "$TMP/l.labels.csv"
out=$($BIN --eval "$TMP/l.pcap" -i 1 --labels "$TMP/l.labels.csv" \
            --roc "$TMP/roc.png" --csv "$TMP/sweep.csv")
echo "$out"

echo "$out" | grep -q "CUSUM"; check "CUSUM присутствует в таблице" $?
echo "$out" | grep -q "MAD"; check "MAD присутствует в таблице" $?
# ROC-AUC всех методов со свепом должен быть высоким (> 0.95)
bad=$(echo "$out" | awk '/CUSUM|MAD|IQR|EWMA|Пороговый/ {
    match($0, /[0-9]+\.[0-9]+$/); auc=substr($0, RSTART, RLENGTH)+0;
    if (auc < 0.95) print $0 }')
[ -z "$bad" ]; check "ROC-AUC ≥ 0.95 у всех методов" $?
[ -s "$TMP/roc.png" ]; check "PNG с ROC-кривыми создан" $?
[ -s "$TMP/sweep.csv" ]; check "CSV свепа создан" $?
echo "$out" | grep -q "Обнаружение атаки любого типа"; check "блок классификации напечатан" $?

[ $fail -eq 0 ] && echo "ВСЕ ТЕСТЫ ПРОЙДЕНЫ" || { echo "ЕСТЬ ОШИБКИ"; exit 1; }