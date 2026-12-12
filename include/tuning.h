#ifndef TUNING_H
#define TUNING_H

/* Все эвристические константы собраны здесь. Ни одна из них не подбиралась
   под конкретный PCAP; значения можно менять, не трогая алгоритмы. */

/* Базовая линия строится только по «активным» интервалам (packets > 0)
   на шкале ln(1+x). Меньше этого числа интервалов базу считать нельзя. */
#define MIN_BASELINE_INTERVALS 5

/* Минимальный разброс на лог-шкале (≈ ±28 %). Защита от вырожденной базы
   (sigma = 0, IQR = 0), когда любое отклонение иначе стало бы «аномалией». */
#define LOG_SIGMA_FLOOR 0.25
#define NORMAL_IQR_TO_SIGMA 1.349 /* IQR нормального распределения = 1.349 sigma */

#define ZSCORE_LIMIT 3.0
#define IQR_FACTOR 1.5

/* Шумовой минимум: меньше этого числа пакетов в интервале не аномалия. */
#define FLOOR_PACKETS 10.0
#define FLOOR_UDP 20.0
#define FLOOR_ICMP 10.0
#define FLOOR_SYN 20.0

/* Признаки flood-атаки (пункт 9). */
#define SHARE_UDP 0.50          /* доля UDP в пакетах интервала */
#define SHARE_ICMP 0.50         /* доля ICMP в пакетах интервала */
#define SHARE_SYN_OF_TCP 0.70   /* доля SYN в TCP-пакетах интервала БЕЗ учёта SYN-ACK
                                   (иначе порог недостижим: сервер отвечает SYN-ACK
                                   на каждый SYN, и SYN ≤ ~50 % всех TCP) */
#define SHARE_SYN_OF_PACKETS 0.25 /* запасной критерий: SYN от всех пакетов (классический
                                   flood у жертвы — SYN + SYN-ACK с ретрансмиссиями ≈ ⅓
                                   и больше; легитимный трафик обычно < 10 %) */
#define MIN_FLOOD_RUN 3         /* flood должен держаться >= N интервалов */
#define FLOOD_RUN_MAX_GAP 1     /* допустимый «провал» внутри одной серии */
#define SHORT_DATASET 10        /* в наборах короче правило серии не применяется */

/* Крупная передача данных (скачивание файла) — не flood. */
#define BULK_MIN_TCP_SHARE 0.90
#define BULK_MIN_AVG_PACKET 400.0 /* байт на пакет */
#define BULK_MAX_SOURCES 10       /* уникальных IP-источников в интервале */

/* EWMA. */
#define EWMA_WARMUP_ACTIVE 20     /* активных интервалов для начальной оценки */
#define EWMA_ADAPT_AFTER 300      /* подряд всплесков до медленной адаптации базы;\n                                     flood дольше 10 с не должен «растворяться» в базе */


/* Автоподбор базы (пункт 16 и автоматически после загрузки данных). */
#define AUTO_BASE_WINDOW 8        /* длина окна «спокойного участка», активных интервалов подряд */
#define AUTO_BASE_MIN_GAP 2.0     /* на сколько (в ln) медиана набора выше спокойного участка,
                                     чтобы считать базу «весь набор» замаскированной атакой (≈ ×7) */
/* EWMA: гистерезис. После всплеска база не обновляется, пока значения не вернутся
   к норме EWMA_EXIT_QUIET интервалов подряд; пока атака идёт, интервалы выше
   «нижнего» порога mean + (1+k)/2·σ тоже считаются всплеском. */
#define EWMA_EXIT_QUIET 3

/* MAD (модифицированный Z-score): limit = median + k·MAD/0.6745 на ln-шкале.
   Нижняя граница MAD, эквивалентная LOG_SIGMA_FLOOR для σ. */
#define MAD_LIMIT_FACTOR 0.6745

/* CUSUM (детектор разладки Пейджа): S⁺_i = max(0, S⁺_{i-1} + (v_i − μ) − K),
   всплеск при S⁺ > H. K — допуск (allowance), H — порог, оба в сигмах базы. */
#define CUSUM_K 0.5
#define CUSUM_H 5.0

/* Энтропия Шеннона source IP (наты): меньше этого значения не аномалия. */
#define FLOOR_SRCIPS 5.0
#define FLOOR_ENTROPY 1.0

/* Оценка качества (--eval): разбег параметра k для ROC/F1. */
#define EVAL_K_MIN 0.5
#define EVAL_K_MAX 4.0
#define EVAL_K_STEP 0.25

#endif
