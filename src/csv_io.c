#define _POSIX_C_SOURCE 200809L
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <ctype.h>
#include <stdint.h>
#include <inttypes.h>
#include "csv_io.h"

static char *trim(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) *--end = '\0';
    return s;
}

static int parse_record(char *line, TrafficRecord *r) {
    if (!line || !r) return 0;
    char *fields[9] = {0};
    size_t count = 0;
    char *cursor = line;
    while (count < 9) {
        fields[count++] = cursor;
        char *sep = strpbrk(cursor, ",;");
        if (!sep) break;
        *sep = '\0';
        cursor = sep + 1;
    }
    if (count != 8 && count != 9) return 0;
    if (strpbrk(fields[count - 1], ",;")) return 0;
    uint64_t v[8];
    for (size_t i = 0; i < 8; ++i) {
        char *field = trim(fields[i]);
        if (!*field || *field == '-') return 0;
        errno = 0;
        char *end = NULL;
        unsigned long long value = strtoull(field, &end, 10);
        if (errno == ERANGE || end == field || *trim(end) != '\0') return 0;
        v[i] = (uint64_t)value;
    }
    r->interval=v[0]; r->packets=v[1]; r->tcp=v[2]; r->udp=v[3];
    r->icmp=v[4]; r->syn=v[5]; r->bytes=v[6]; r->unique_ips=v[7];
    r->attack_type = ATTACK_NONE;
    if (count == 9) {
        char *field=trim(fields[8]); errno=0; char *end=NULL;
        long label=strtol(field,&end,10);
        if (errno==ERANGE || end==field || *trim(end)!='\0' || label<0 || label>3) return 0;
        r->attack_type=(AttackType)label;
    }
    if (r->tcp > r->packets || r->udp > r->packets-r->tcp) return 0;
    uint64_t sum=r->tcp+r->udp;
    if (r->icmp > r->packets-sum || r->syn > r->tcp) return 0;
    return 1;
}

int csv_load(const char *path, TrafficDataset *dataset, char *error, size_t error_size) {
    if (!path || !dataset || !error || error_size == 0) return 0;
    error[0] = '\0';

    FILE *fp = fopen(path, "r");
    if (!fp) {
        snprintf(error, error_size, "Не удалось открыть файл '%s'", path);
        return 0;
    }

    TrafficDataset temp;
    dataset_init(&temp);
    char *line = NULL;
    size_t line_capacity = 0;
    ssize_t length;
    size_t line_no = 0;
    int ok = 1;

    while ((length = getline(&line, &line_capacity, fp)) != -1) {
        (void)length;
        line_no++;
        char *content = trim(line);
        if (*content == '\0' || *content == '#') continue;

        /* Заголовок пропускаем, если первая непустая строка не числовая. */
        if (temp.count == 0 &&
            (strstr(content, "interval") || strstr(content, "packets")))
            continue;

        TrafficRecord record;
        if (!parse_record(content, &record)) {
            snprintf(error, error_size, "Некорректная строка CSV: %zu (ожидается 8 числовых полей и необязательная метка атаки (0..3))", line_no);
            ok = 0;
            break;
        }
        if (!dataset_add(&temp, &record)) {
            snprintf(error, error_size, "Не удалось добавить запись: недостаточно памяти или превышен лимит %d", MAX_RECORDS);
            ok = 0;
            break;
        }
    }

    if (ferror(fp) && ok) {
        snprintf(error, error_size, "Ошибка чтения файла '%s'", path);
        ok = 0;
    }
    free(line);
    fclose(fp);

    if (ok && temp.count == 0) {
        snprintf(error, error_size, "В CSV нет записей");
        ok = 0;
    }

    if (!ok) {
        dataset_free(&temp);
        return 0;
    }

    dataset_free(dataset);
    *dataset = temp;
    return 1;
}
