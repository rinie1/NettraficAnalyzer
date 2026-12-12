#include <stdlib.h>
#include "traffic.h"

void dataset_init(TrafficDataset *dataset) {
    dataset->records = NULL;
    dataset->count = 0;
    dataset->capacity = 0;
}

void dataset_free(TrafficDataset *dataset) {
    free(dataset->records);
    dataset->records = NULL;
    dataset->count = 0;
    dataset->capacity = 0;
}

int dataset_add(TrafficDataset *dataset, const TrafficRecord *record) {
    if (!dataset || !record || dataset->count >= MAX_RECORDS) return 0;

    if (dataset->count == dataset->capacity) {
        size_t new_capacity = dataset->capacity ? dataset->capacity * 2 : 128;
        if (new_capacity > MAX_RECORDS) new_capacity = MAX_RECORDS;
        TrafficRecord *tmp = realloc(dataset->records, new_capacity * sizeof(*tmp));
        if (!tmp) return 0;
        dataset->records = tmp;
        dataset->capacity = new_capacity;
    }

    dataset->records[dataset->count++] = *record;
    return 1;
}

int baseline_resolve(const TrafficDataset *d, BaselineRange r, size_t *begin, size_t *end) {
    if (!d || !d->records || !d->count) return 0;
    size_t e = r.end ? r.end : d->count;
    if (e > d->count) e = d->count;
    if (r.begin >= e) return 0;
    if (begin) *begin = r.begin;
    if (end) *end = e;
    return 1;
}

int baseline_from_intervals(const TrafficDataset *d, uint64_t first, uint64_t last,
                            BaselineRange *out) {
    if (!d || !d->records || !out || first > last) return 0;
    size_t b = d->count, e = 0;
    for (size_t i = 0; i < d->count; i++) {
        uint64_t v = d->records[i].interval;
        if (v >= first && v <= last) { if (i < b) b = i; e = i + 1; }
    }
    if (b >= e) return 0;
    out->begin = b; out->end = e;
    return 1;
}
