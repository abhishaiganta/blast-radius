// Demo: an UNPRIVILEGED (uid 1000) process grabs SCHED_FIFO prio `prio`
// on all CPUs and busy-spins for `secs` seconds. If prio > service priority,
// this starves drivers/services (network, disk) -> visceral FFI violation.
// Auto-exits after `secs` so it can never permanently wedge the VM.
#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#include <time.h>
#include <sys/neutrino.h>
#include <sys/syspage.h>

static volatile int stop = 0;
static void *spin(void *a) {
    int prio = (int)(long)a;
    struct sched_param sp = {.sched_priority = prio};
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    if (rc) { fprintf(stderr, "thread setsched(%d) failed: %d\n", prio, rc); return NULL; }
    volatile unsigned long x = 0;
    while (!stop) x++;
    return NULL;
}

int main(int argc, char **argv) {
    int uid  = argc > 1 ? atoi(argv[1]) : 1000;
    int prio = argc > 2 ? atoi(argv[2]) : 63;
    int secs = argc > 3 ? atoi(argv[3]) : 5;
    int ncpu = _syspage_ptr ? _syspage_ptr->num_cpu : 2;
    if (getuid() == 0 && uid != 0) { setgid(uid); setuid(uid); }

    // main thread raises itself too, then spawns one spinner per CPU
    struct sched_param sp = {.sched_priority = prio};
    int rc = pthread_setschedparam(pthread_self(), SCHED_FIFO, &sp);
    printf("hog: uid=%d requested FIFO prio=%d on %d cpus for %ds -> main setsched rc=%d\n",
           getuid(), prio, ncpu, secs, rc);
    fflush(stdout);

    pthread_t th[16];
    for (int i = 1; i < ncpu && i < 16; i++)
        pthread_create(&th[i], NULL, spin, (void *)(long)prio);

    // bounded spin on main thread
    time_t end = time(NULL) + secs;
    volatile unsigned long x = 0;
    while (time(NULL) < end) x++;
    stop = 1;
    for (int i = 1; i < ncpu && i < 16; i++) pthread_join(th[i], NULL);
    printf("hog: done\n");
    return 0;
}
