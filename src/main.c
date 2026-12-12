#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "traffic.h"
#include "csv_io.h"
#include "pcap_io.h"
#include "analysis.h"
#include "report.h"
#include "chart.h"
#include "eval.h"
#include "gui.h"

static void usage(const char *p) {
    printf("NetTraffic Analyzer\n\n"
           "  %s [файл.pcap|файл.csv]               графический интерфейс\n"
           "  %s --report файл [-i сек] [-m метод] [--png график.png]\n"
           "                                         текстовый отчёт без окна\n"
           "  %s --eval файл.pcap -i сек --labels метки.csv\n"
           "                           [--roc roc.png] [--csv свеп.csv]\n"
           "  %s --eval данные.csv                   оценка качества методов\n"
           "                                         (метки в 9-м столбце CSV)\n\n"
           "    -i сек        длина интервала для PCAP (по умолчанию 1)\n"
           "    -m метод      ewma (по умолчанию) | iqr | zscore | threshold | cusum | mad\n"
           "    --labels f.csv  эталонные метки «interval,attack_type» (0..3) для PCAP\n"
           "    --roc f.png   ROC-кривые методов\n", p, p, p, p);
}

static int cli_report(const char *path, unsigned secs, SpikeMethod method, const char *png) {
    TrafficDataset d; dataset_init(&d); char err[256];
    const char *dot = strrchr(path, '.');
    int is_csv = dot && strcmp(dot, ".csv") == 0;
    if (!(is_csv ? csv_load(path, &d, err, sizeof err) : pcap_load(path, secs, &d, err, sizeof err))) {
        fprintf(stderr, "Ошибка: %s\n", err); return 1;
    }
    AnalysisParams p; analysis_params_default(&p); p.method = method;
    Analysis a;
    analysis_run(&d, &p, &a);
    write_report(stdout, path, is_csv ? 0 : secs, &d, &p, &a);
    if (png && a.ok) {
        ChartView v = {0}; v.d = &d; v.a = &a; v.x0 = 0; v.x1 = (double)d.count; v.log_scale = 1; v.hover = -1; v.seconds = is_csv ? 0 : secs;
        if (!chart_save_png(png, &v, 1600, 600)) fprintf(stderr, "Не удалось сохранить %s\n", png);
    }
    int ok = a.ok; analysis_free(&a); dataset_free(&d);
    return ok ? 0 : 1;
}

static int cli_eval(const char *path, unsigned secs, const char *labels, const char *roc, const char *csv) {
    TrafficDataset d; dataset_init(&d); char err[300];
    const char *dot = strrchr(path, '.');
    int is_csv = dot && strcmp(dot, ".csv") == 0;
    if (!(is_csv ? csv_load(path, &d, err, sizeof err) : pcap_load(path, secs, &d, err, sizeof err))) {
        fprintf(stderr, "Ошибка: %s\n", err); return 1;
    }
    if (!is_csv) {
        if (!labels) { fprintf(stderr, "Ошибка: для PCAP нужен --labels с эталонными метками\n"); dataset_free(&d); return 1; }
        if (!eval_load_labels(labels, &d, err, sizeof err)) { fprintf(stderr, "Ошибка: %s\n", err); dataset_free(&d); return 1; }
    }
    int ok = eval_run(&d, stdout, csv, roc);
    dataset_free(&d);
    return ok ? 0 : 1;
}

int main(int argc, char **argv) {
    const char *report = NULL, *png = NULL, *file = NULL, *eval = NULL;
    const char *labels = NULL, *roc = NULL, *csv = NULL;
    unsigned secs = 1; SpikeMethod m = SPIKE_EWMA;
    for (int i = 1; i < argc; i++) {
        if (!strcmp(argv[i], "--report") && i + 1 < argc) report = argv[++i];
        else if (!strcmp(argv[i], "--eval") && i + 1 < argc) eval = argv[++i];
        else if (!strcmp(argv[i], "--labels") && i + 1 < argc) labels = argv[++i];
        else if (!strcmp(argv[i], "--roc") && i + 1 < argc) roc = argv[++i];
        else if (!strcmp(argv[i], "--csv") && i + 1 < argc) csv = argv[++i];
        else if (!strcmp(argv[i], "-i") && i + 1 < argc) { secs = (unsigned)atoi(argv[++i]); if (!secs) secs = 1; }
        else if (!strcmp(argv[i], "--png") && i + 1 < argc) png = argv[++i];
        else if (!strcmp(argv[i], "-m") && i + 1 < argc) {
            const char *s = argv[++i];
            m = !strcmp(s, "iqr") ? SPIKE_IQR : !strcmp(s, "zscore") ? SPIKE_ZSCORE :
                !strcmp(s, "threshold") ? SPIKE_THRESHOLD : !strcmp(s, "cusum") ? SPIKE_CUSUM :
                !strcmp(s, "mad") ? SPIKE_MAD : SPIKE_EWMA;
        } else if (!strcmp(argv[i], "-h") || !strcmp(argv[i], "--help")) { usage(argv[0]); return 0; }
        else if (argv[i][0] != '-') file = argv[i];
    }
    if (eval) return cli_eval(eval, secs, labels, roc, csv);
    if (report) return cli_report(report, secs, m, png);
    return gui_run(argc, argv, file);
}