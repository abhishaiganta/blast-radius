// A periodic "control loop" victim at SCHED_FIFO prio `prio` (default 21,
// same as QNX drivers/services). Wakes every `period_ms`, records jitter and
// counts missed deadlines (wake gap > 2x period). Runs `secs`, prints summary.
//
//   br-victim <prio> <period_ms> <secs> [tag] [samples_path]
//
// If samples_path is given, the per-beat wake gap (ms) is written there, comma
// separated. That file is the raw waveform the report plots -- real measured
// latency, not a drawing: during a starvation freeze one gap balloons to seconds.
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <time.h>
#include <stdint.h>

static uint64_t now_ns(void) {
    struct timespec ts; clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + ts.tv_nsec;
}

#define MAX_SAMPLES 4000

int main(int argc, char **argv) {
    int prio      = argc > 1 ? atoi(argv[1]) : 21;
    int period_ms = argc > 2 ? atoi(argv[2]) : 10;
    int secs      = argc > 3 ? atoi(argv[3]) : 10;
    const char *tag = argc > 4 ? argv[4] : "victim";
    const char *samples_path = argc > 5 ? argv[5] : NULL;
    setvbuf(stdout, NULL, _IONBF, 0);

    static double gaps[MAX_SAMPLES];
    int nsamp = 0;

    struct sched_param sp = {.sched_priority = prio};
    pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);

    uint64_t period = (uint64_t)period_ms * 1000000ull;
    uint64_t start = now_ns(), next = start + period, prev = start;
    uint64_t worst = 0, total_beats = 0, missed = 0;
    while (now_ns() - start < (uint64_t)secs * 1000000000ull) {
        struct timespec req = { next / 1000000000ull, next % 1000000000ull };
        clock_nanosleep(CLOCK_MONOTONIC, TIMER_ABSTIME, &req, NULL);
        uint64_t t = now_ns();
        uint64_t gap = t - prev;
        if (gap > worst) worst = gap;
        if (gap > 2 * period) missed++;
        if (nsamp < MAX_SAMPLES) gaps[nsamp++] = gap / 1e6;   // ms
        prev = t; next += period; total_beats++;
        if (t > next + period) next = t + period; // resync after a big stall
    }
    printf("%s: prio=%d period=%dms beats=%llu missed_deadlines=%llu worst_gap=%.1fms\n",
           tag, prio, period_ms, (unsigned long long)total_beats,
           (unsigned long long)missed, worst / 1e6);

    if (samples_path) {
        FILE *f = fopen(samples_path, "w");
        if (f) {
            for (int i = 0; i < nsamp; i++)
                fprintf(f, i ? ",%.2f" : "%.2f", gaps[i]);
            fprintf(f, "\n");
            fclose(f);
        }
    }
    return 0;
}
