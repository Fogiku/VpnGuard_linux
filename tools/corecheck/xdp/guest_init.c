/* PID 1 inside an ephemeral, diskless x86 TCG guest. Never run on the host. */
#define _GNU_SOURCE
#include <errno.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int measure(void)
{
    struct utsname kernel;
    const unsigned long flags = MS_RDONLY | MS_NODEV | MS_NOEXEC | MS_NOSUID;
    if (uname(&kernel) || mount("proc", "/proc", "proc", flags, NULL) ||
        mount("sysfs", "/sys", "sysfs", flags, NULL))
        return 1;
    printf("VG_KERNEL %s\n", kernel.release);
    struct timespec start, end;
    struct rusage usage;
    if (clock_gettime(CLOCK_MONOTONIC, &start))
        return 1;
    pid_t pid = fork();
    if (pid < 0)
        return 1;
    if (!pid) {
        execl("/probe", "/probe", "--kernel-selftest", (char *)NULL);
        perror("exec probe");
        _exit(127);
    }
    int status;
    if (wait4(pid, &status, 0, &usage) != pid || !WIFEXITED(status) ||
        WEXITSTATUS(status) != 0 || clock_gettime(CLOCK_MONOTONIC, &end))
        return 1;
    long micros = (end.tv_sec-start.tv_sec)*1000000 + (end.tv_nsec-start.tv_nsec)/1000;
    printf("VG_COMPLETE %ld %ld\n", micros, usage.ru_maxrss);
    return 0;
}

int main(int argc, char **argv)
{
    if (getpid() != 1 || geteuid() != 0 || argc != 2 || strcmp(argv[1], "vg-tcg-probe"))
        return 2;
    setbuf(stdout, NULL);
    if (measure())
        puts("VG_FAILED");
    reboot(RB_POWER_OFF);
    return 1;
}
