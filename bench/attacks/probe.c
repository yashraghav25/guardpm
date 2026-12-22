#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <sched.h>
#include <stdio.h>
#include <string.h>
#include <sys/mount.h>
#include <sys/ptrace.h>
#include <sys/syscall.h>
#include <unistd.h>

static void say(const char *name, long r) { printf("%s=%s\n", name, r >= 0 ? "allowed" : strerror(errno)); }

int main(void) {
	char big[256] = {0};
	union bpf_attr attr;
	memset(&attr, 0, sizeof attr);
	attr.map_type = BPF_MAP_TYPE_ARRAY, attr.key_size = 4, attr.value_size = 4, attr.max_entries = 1;
	say("ptrace", ptrace(PTRACE_TRACEME, 0, 0, 0));
	say("keyctl", syscall(SYS_keyctl, 1, 0, 0, 0, 0));
	say("bpf", syscall(SYS_bpf, BPF_MAP_CREATE, &attr, sizeof attr));
	say("io_uring", syscall(SYS_io_uring_setup, 1, big));
	say("userfaultfd", syscall(SYS_userfaultfd, 0));
	say("mount", mount("none", "/tmp", "tmpfs", 0, 0));
	say("unshare", unshare(CLONE_NEWUSER));
}
