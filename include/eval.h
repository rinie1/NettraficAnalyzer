#ifndef EVAL_H
#define EVAL_H

#include <stdio.h>
#include <stddef.h>
#include "traffic.h"

/* Загружает эталонные метки из CSV формата «interval,attack_type» (0..3,
   '#' — комментарии, первая нечисловая строка — заголовок) и проставляет
   attack_type в записях dataset с совпадающим номером интервала.
   Интервалы без метки считаются нормой. */
int eval_load_labels(const char *path, TrafficDataset *d, char *err, size_t esz);

/* Сравнение методов обнаружения всплесков на наборе с метками.
   База — автоподбор (fallback — весь набор). Печатает в out:
   таблицу качества по каждому методу (TPR/FPR/Precision/F1/ROC-AUC) и
   качество классификации типа атаки. csv_path — полный свип параметра,
   roc_path — PNG с ROC-кривыми (нужен cairo). */
int eval_run(const TrafficDataset *d, FILE *out, const char *csv_path, const char *roc_path);

#endif