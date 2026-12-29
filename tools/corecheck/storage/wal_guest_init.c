/* PID 1 of a diskless guest. No disk, network or host directory is shared. */
#define _GNU_SOURCE
#include <grp.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

static int check(void)
{
    const unsigned long flags = MS_NOSUID | MS_NODEV | MS_NOEXEC;
    if (mount("proc", "/proc", "proc", flags | MS_RDONLY, NULL) ||
        mkdir("/mnt", 0700) ||
        mount("tmpfs", "/mnt", "tmpfs", flags, "size=16m,mode=0700,uid=65534,gid=65534"))
        return 1;
    pid_t pid = fork();
    if (!pid) {
        if (setgroups(0, NULL) || setgid(65534) || setuid(65534))
            _exit(1);
        execl("/probe", "/probe", "-test.v", "-test.run=^TestGuestWAL$", "-test.timeout=90s", (char *)NULL);
        _exit(1);
    }
    int status;
    return pid < 0 || waitpid(pid, &status, 0) != pid || !WIFEXITED(status) || WEXITSTATUS(status);
}

int main(int argc, char **argv)
{
    if (getpid() != 1 || geteuid() || argc != 2 || strcmp(argv[1], "vg-wal-guest"))
        return 2;
    setbuf(stdout, NULL);
    puts(check() ? "VG_WAL_FAILED" : "VG_WAL_COMPLETE");
    reboot(RB_POWER_OFF);
    return 1;
}
