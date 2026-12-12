#include <stdio.h>
#include <math.h>
#include "report.h"
#include "statistics.h"

void write_stats(FILE *out, const TrafficDataset *d) {
    size_t active = count_active_intervals(d);
    uint64_t packets = 0, bytes = 0;
    for (size_t i = 0; i < d->count; i++) { packets += d->records[i].packets; bytes += d->records[i].bytes; }
    fprintf(out, "Интервалов: %zu, активных (packets > 0): %zu (%.1f %%), пустых: %zu\n",
            d->count, active, d->count ? 100.0 * (double)active / (double)d->count : 0.0, d->count - active);
    fprintf(out, "Всего пакетов: %llu, байт: %llu", (unsigned long long)packets, (unsigned long long)bytes);
    if (packets) fprintf(out, ", средний пакет: %.0f Б", (double)bytes / (double)packets);
    fputc('\n', out);
    if (active * 2 < d->count)
        fputs("Трафик разреженный: медиана по всем интервалам нулевая, поэтому ниже дана статистика по активным.\n", out);
    fprintf(out, "\n%-16s %12s %12s %12s %12s %12s\n", "Метрика", "среднее", "медиана", "σ", "макс.", "(актив.) мед.");
    for (int m = 0; m < 8; m++) {
        DescriptiveStats s, a;
        if (!calculate_stats(d, m, &s)) continue;
        double am = calculate_stats_active(d, m, &a) ? a.median : 0.0;
        fprintf(out, "%-16s %12.1f %12.1f %12.1f %12.0f %12.1f\n", metric_name(m), s.mean, s.median, s.stddev, s.max, am);
    }
}

static void fmt_range(char *buf, size_t sz, const TrafficDataset *d, const Segment *s, unsigned secs) {
    unsigned long long a = d->records[s->first].interval, b = d->records[s->last].interval;
    if (secs) snprintf(buf, sz, "%llu–%llu (%llu–%llu с)", a, b, (a - 1) * secs, b * secs);
    else snprintf(buf, sz, "%llu–%llu", a, b);
}

void write_report(FILE *out, const char *source, unsigned seconds, const TrafficDataset *d,
                  const AnalysisParams *p, const Analysis *a) {
    fputs("NETTRAFFIC ANALYZER — ОТЧЁТ\n===========================\n", out);
    fprintf(out, "Источник: %s\n", source && *source ? source : "—");
    if (seconds) fprintf(out, "Длина интервала: %u с\n", seconds);
    if (!a || !a->ok) { fprintf(out, "Анализ не выполнен: %s\n", a ? a->error : "нет данных"); return; }
    fprintf(out, "Метод поиска всплесков: %s\n", spike_method_name(p->method));
    size_t bb, be; baseline_resolve(d, a->baseline, &bb, &be);
    fprintf(out, "База (нормальный трафик): интервалы %llu–%llu, активных %zu%s\n",
            (unsigned long long)d->records[bb].interval, (unsigned long long)d->records[be - 1].interval,
            a->baseline_active, a->baseline_auto ? " — выбрана автоматически" : "");
    fprintf(out, "Всплесков выбранным методом: %zu; интервалов с признаками flood: %zu\n\n", a->spikes, a->floods);

    fputs("Эпизоды\n-------\n", out);
    if (!a->nseg) fputs("Эпизодов не найдено.\n", out);
    for (size_t i = 0; i < a->nseg; i++) {
        const Segment *s = &a->segments[i]; char r[160];
        fmt_range(r, sizeof r, d, s, seconds);
        fprintf(out, "%zu. %-26s интервалы %s; пик %llu пак./инт.; среднее %.0f\n   %s\n", i + 1,
                label_name(s->label), r, (unsigned long long)s->peak, s->mean, label_note(s->label));
    }
    fputs("\nСтатистика\n----------\n", out);
    write_stats(out, d);
    fputs("\nВнимание: результат эвристический и не доказывает атаку. Скачивание файла и flood крупными\n"
          "пакетами без данных о потоках неотличимы; slow-атаки (Slowloris и др.) помечаются как «тип не определён».\n", out);
}

int export_report(const char *path, const char *source, unsigned seconds, const TrafficDataset *d,
                  const AnalysisParams *p, const Analysis *a) {
    FILE *f = fopen(path, "w"); if (!f) return 0;
    write_report(f, source, seconds, d, p, a);
    return fclose(f) == 0;
}

int export_intervals_csv(const char *path, const TrafficDataset *d, const Analysis *a) {
    FILE *f = fopen(path, "w"); if (!f || !a || !a->ok) { if (f) fclose(f); return 0; }
    fputs("interval,packets,tcp,udp,icmp,syn,bytes,unique_ips,spike,label\n", f);
    for (size_t i = 0; i < d->count; i++) {
        const TrafficRecord *r = &d->records[i];
        fprintf(f, "%llu,%llu,%llu,%llu,%llu,%llu,%llu,%llu,%d,%s\n", (unsigned long long)r->interval,
                (unsigned long long)r->packets, (unsigned long long)r->tcp, (unsigned long long)r->udp,
                (unsigned long long)r->icmp, (unsigned long long)r->syn, (unsigned long long)r->bytes,
                (unsigned long long)r->unique_ips, a->spike[i], label_name(a->labels[i]));
    }
    return fclose(f) == 0;
}
