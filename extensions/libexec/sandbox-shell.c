/* Fedora launcher. Build from this directory:
 * cc -Os -Wall -Wextra -Werror -fuse-ld=bfd -Wl,--build-id=none -s -o sandbox-shell sandbox-shell.c
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/landlock.h>
#include <linux/sched.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <unistd.h>

#if !defined(__x86_64__) || defined(__ILP32__)
#error "sandbox-shell supports the native x86-64 syscall ABI only"
#endif

#define LOAD_FIELD(field) BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, field))
#define RETURN(action) BPF_STMT(BPF_RET | BPF_K, action)
#define IF_EQUAL(value, yes, no) BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, value, yes, no)
#define SYSCALL_ERROR(name, error) IF_EQUAL(__NR_##name, 0, 1), RETURN(SECCOMP_RET_ERRNO | (error))

static int install_seccomp(void)
{
	const unsigned int ns_flags = CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC |
		CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET | CLONE_NEWTIME;
	struct sock_filter filter[] = {
		LOAD_FIELD(arch),
		IF_EQUAL(AUDIT_ARCH_X86_64, 1, 0),
		RETURN(SECCOMP_RET_KILL_PROCESS),
		LOAD_FIELD(nr),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, __X32_SYSCALL_BIT, 0, 1),
		RETURN(SECCOMP_RET_KILL_PROCESS),

		SYSCALL_ERROR(clone3, ENOSYS), /* Let libc fall back to inspectable clone flags. */
		SYSCALL_ERROR(setns, EPERM),
		SYSCALL_ERROR(mount, EPERM),
		SYSCALL_ERROR(umount2, EPERM),
		SYSCALL_ERROR(pivot_root, EPERM),
		SYSCALL_ERROR(chroot, EPERM),
		SYSCALL_ERROR(fchroot, EPERM),
		SYSCALL_ERROR(open_tree, EPERM),
		SYSCALL_ERROR(open_tree_attr, EPERM),
		SYSCALL_ERROR(move_mount, EPERM),
		SYSCALL_ERROR(fsopen, EPERM),
		SYSCALL_ERROR(fsconfig, EPERM),
		SYSCALL_ERROR(fsmount, EPERM),
		SYSCALL_ERROR(fspick, EPERM),
		SYSCALL_ERROR(mount_setattr, EPERM),
		SYSCALL_ERROR(keyctl, EPERM),
		SYSCALL_ERROR(add_key, EPERM),
		SYSCALL_ERROR(request_key, EPERM),
		SYSCALL_ERROR(bpf, EPERM),
		SYSCALL_ERROR(perf_event_open, EPERM),
		SYSCALL_ERROR(io_uring_setup, EPERM),
		SYSCALL_ERROR(userfaultfd, EPERM),

		/* Both legacy calls take their flags in argument zero on x86-64. */
		IF_EQUAL(SYS_clone, 2, 0),
		IF_EQUAL(SYS_unshare, 1, 0),
		RETURN(SECCOMP_RET_ALLOW),
		/* Reject extended flags (including CLONE_EMPTY_MNTNS). */
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS, offsetof(struct seccomp_data, args[0]) + 4),
		IF_EQUAL(0, 1, 0),
		RETURN(SECCOMP_RET_ERRNO | EPERM),
		LOAD_FIELD(args[0]),
		BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, ns_flags, 0, 1),
		RETURN(SECCOMP_RET_ERRNO | EPERM),
		RETURN(SECCOMP_RET_ALLOW),
	};
	const struct sock_fprog program = { .len = sizeof(filter) / sizeof(filter[0]), .filter = filter };
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &program, 0, 0);
}

int main(int argc, char **argv)
{
	int direct = argc >= 3 && strcmp(argv[1], "--exec") == 0;
	if (!direct && argc != 2) {
		fputs("sandbox-shell: expected one bash command\n", stderr);
		return 1;
	}
	const struct landlock_ruleset_attr rules = {
		.scoped = LANDLOCK_SCOPE_ABSTRACT_UNIX_SOCKET | LANDLOCK_SCOPE_SIGNAL,
		.handled_access_fs = LANDLOCK_ACCESS_FS_RESOLVE_UNIX | LANDLOCK_ACCESS_FS_REFER,
	};
	int fd = syscall(SYS_landlock_create_ruleset, &rules, sizeof(rules), 0);
	/* Landlock implicitly denies cross-directory links/renames to all domains.
	 * Leave those decisions to the existing filesystem mounts. */
	int root = open("/", O_PATH | O_DIRECTORY | O_CLOEXEC);
	const struct landlock_path_beneath_attr moves = {
		.parent_fd = root,
		.allowed_access = LANDLOCK_ACCESS_FS_REFER,
	};
	if (fd < 0 || root < 0 ||
	    syscall(SYS_landlock_add_rule, fd, LANDLOCK_RULE_PATH_BENEATH, &moves, 0) < 0 ||
	    prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) < 0 ||
	    syscall(SYS_landlock_restrict_self, fd, 0) < 0) {
		perror("sandbox-shell: cannot enforce Landlock Unix socket isolation");
		return 1;
	}
	close(root);
	close(fd);
	if (install_seccomp() < 0) {
		perror("sandbox-shell: cannot install seccomp filter");
		return 1;
	}
	if (direct) {
		execv(argv[2], &argv[2]);
		perror("sandbox-shell: exec");
	} else {
		execl("/bin/bash", "bash", "--noprofile", "--norc", "-c", argv[1], (char *)NULL);
		perror("sandbox-shell: /bin/bash");
	}
	return 1;
}
