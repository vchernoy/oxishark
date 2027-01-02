/* Peak resident memory of a command, in KiB, printed on stderr: peak_rss CMD [ARGS...]
 *
 * A Python parent cannot measure this with ru_maxrss: the child inherits the parent's high-water mark
 * (about 14 MiB for an interpreter). This wrapper is about 1 MiB. Build: cc -O2 -o peak_rss peak_rss.c */
#include <stdio.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <unistd.h>

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    pid_t pid = fork();
    if (pid == 0) {
        execvp(argv[1], argv + 1);
        _exit(127);
    }
    int status;
    struct rusage usage;
    wait4(pid, &status, 0, &usage);
    fprintf(stderr, "MAXRSS_KIB %ld\n", usage.ru_maxrss);
    return 0;
}
