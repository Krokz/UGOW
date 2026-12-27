// SPDX-License-Identifier: GPL-2.0
/*
 * UGOW BPF LSM -- W-bit enforcement via eBPF on the stock WSL2 kernel.
 *
 * Hooks write-class VFS operations and checks a BPF hash map keyed by
 * (inode, device, uid).  Walks the dentry tree upward so a grant on a
 * directory covers all descendants.
 *
 * Only enforces on devices listed in the target_devs map, which the
 * userspace loader populates from the mounts it has been told to manage
 * (recorded in /var/lib/ugow/drives and replayed at boot).  A 9p mount of a
 * Windows drive counts as the drive, so every mount of it is covered; any
 * other mount, including virtiofs, goes by its own device number.
 *
 * Compile:
 *   clang -O2 -g -target bpf -D__TARGET_ARCH_x86 \
 *         -I/usr/include/bpf -c ugow.bpf.c -o ugow.bpf.o
 */

#include "vmlinux.h"

#ifndef EACCES
#define EACCES 13
#endif

/*
 * struct iattr::ia_valid bits. These are preprocessor defines in <linux/fs.h>,
 * so they carry no BTF and are absent from vmlinux.h -- they have to be
 * restated here. Values are from include/linux/fs.h and are ABI-stable.
 */
#define UGOW_ATTR_MODE		(1 << 0)
#define UGOW_ATTR_UID		(1 << 1)
#define UGOW_ATTR_GID		(1 << 2)
#define UGOW_ATTR_SIZE		(1 << 3)
#define UGOW_ATTR_ATIME		(1 << 4)
#define UGOW_ATTR_MTIME		(1 << 5)
#define UGOW_ATTR_ATIME_SET	(1 << 7)
#define UGOW_ATTR_MTIME_SET	(1 << 8)

#define UGOW_GATED_ATTRS (UGOW_ATTR_MODE | UGOW_ATTR_UID | UGOW_ATTR_GID | \
			  UGOW_ATTR_SIZE | UGOW_ATTR_ATIME | UGOW_ATTR_MTIME | \
			  UGOW_ATTR_ATIME_SET | UGOW_ATTR_MTIME_SET)

#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "ugow.h"

char LICENSE[] SEC("license") = "GPL";

/* ------------------------------------------------------------------ */
/* Maps                                                               */
/* ------------------------------------------------------------------ */

/*
 * Grant table: (ino, dev, uid) -> 1.
 * Populated from userspace via bpftool / the loader.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 65536);
	__type(key, struct grant_key);
	__type(value, __u8);
} grants SEC(".maps");

/*
 * Device filter: device, as sb_device() returns it -> 1.
 * Only devices present here are subject to W-bit enforcement.
 */
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 64);
	__type(key, __u32);
	__type(value, __u8);
} target_devs SEC(".maps");

/*
 * Inode number of the PID namespace of the distro that loaded the programs.
 * All WSL distros share one kernel, so these hooks run for the others too.
 */
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 1);
	__type(key, __u32);
	__type(value, __u32);
} home_pidns SEC(".maps");

/* ------------------------------------------------------------------ */
/* Helpers                                                            */
/* ------------------------------------------------------------------ */

/*
 * Declared here rather than taken from <bpf/bpf_helper_defs.h>: libbpf only
 * added these in 0.7, and setup.sh builds against whatever libbpf-dev the
 * distro ships (Ubuntu 22.04 has 0.5).  The IDs are UAPI and come from the
 * kernel's own BTF via vmlinux.h.
 */
static long (* const ugow_get_func_arg)(void *ctx, __u32 n, __u64 *value) =
	(void *)BPF_FUNC_get_func_arg;
static __u64 (* const ugow_get_func_arg_cnt)(void *ctx) =
	(void *)BPF_FUNC_get_func_arg_cnt;

/*
 * The one field needed from fs/9p's private session struct.  Declared here
 * because vmlinux.h lacks the struct when 9p is a module in the kernel it was
 * generated from; CO-RE fills in the offset at load time.
 */
struct v9fs_session_info___ugow {
	char *aname;
} __attribute__((preserve_access_index));

#define UGOW_V9FS_MAGIC		0x01021997

/* What WSL passes as the 9p aname, up to the drive letter. */
#define UGOW_ANAME_PREFIX	"drvfs;path="
#define UGOW_ANAME_LETTER	(sizeof(UGOW_ANAME_PREFIX) - 1)

/*
 * Drive letter @sb is a 9p mount of, in lower case, or 0 if it is not one.
 * WSL's aname reads "drvfs;path=C:\;uid=1000;..."; a folder of the drive
 * mounted on its own has a longer path after the colon.
 */
static __always_inline __u32 drive_letter(struct super_block *sb)
{
	char aname[UGOW_ANAME_LETTER + 4] = {};
	struct v9fs_session_info___ugow *ses;
	char letter, end;

	if (BPF_CORE_READ(sb, s_magic) != UGOW_V9FS_MAGIC)
		return 0;
	ses = BPF_CORE_READ(sb, s_fs_info);
	if (!bpf_core_field_exists(ses->aname))
		return 0;
	if (bpf_probe_read_kernel_str(aname, sizeof(aname),
				      BPF_CORE_READ(ses, aname)) < 0)
		return 0;

#pragma unroll
	for (int i = 0; i < UGOW_ANAME_LETTER; i++)
		if (aname[i] != UGOW_ANAME_PREFIX[i])
			return 0;

	letter = aname[UGOW_ANAME_LETTER] | 0x20;
	end = aname[UGOW_ANAME_LETTER + 2];
	if (letter < 'a' || letter > 'z' || aname[UGOW_ANAME_LETTER + 1] != ':')
		return 0;
	if (end && end != '\\' && end != '/' && end != ';')
		return 0;
	return letter;
}

/* The device @sb is enforced as: its drive if it has one, else its own. */
static __always_inline __u32 sb_device(struct super_block *sb)
{
	__u32 letter = drive_letter(sb);

	return letter ? UGOW_DRIVE_DEV(letter) : BPF_CORE_READ(sb, s_dev);
}

/*
 * True if the current task belongs to the distro that loaded the programs.
 *
 * Each distro has a PID namespace of its own, and containers nest inside
 * their distro's, so look for it among the task's namespaces from the inside
 * out.  Only a privileged process can move out of one.  Anything unexpected
 * counts as belonging, so that it is enforced rather than let through.
 */
static __always_inline bool in_home_distro(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();
	struct pid_namespace *ns;
	__u32 zero = 0, *home;

	home = bpf_map_lookup_elem(&home_pidns, &zero);
	if (!home || !*home)
		return true;

	ns = BPF_CORE_READ(task, nsproxy, pid_ns_for_children);
	if (!ns)
		return true;
	for (int i = 0; i <= MAX_PIDNS_DEPTH; i++) {
		if (BPF_CORE_READ(ns, ns.inum) == *home)
			return true;
		ns = BPF_CORE_READ(ns, parent);
		if (!ns)
			return false;
	}
	return true;
}

/*
 * Device to check grants under if @sb is one we enforce on, else 0.
 *
 * A drive letter means the same drive in every distro, unlike a device
 * number, so it only counts for tasks of our own distro: the users of another
 * one could be locked out of the drive with no way to grant them access.
 */
static __always_inline __u32 target_dev_sb(struct super_block *sb)
{
	__u32 dev = sb_device(sb);

	if (!bpf_map_lookup_elem(&target_devs, &dev))
		return 0;
	if (dev >> 20 == UGOW_DRIVE_MAJOR && !in_home_distro())
		return 0;
	return dev;
}

static __always_inline __u32 target_dev(struct inode *inode)
{
	return target_dev_sb(BPF_CORE_READ(inode, i_sb));
}

static __always_inline __u32 target_dev_dentry(struct dentry *dentry)
{
	return target_dev_sb(BPF_CORE_READ(dentry, d_sb));
}

/*
 * Filesystem uid of the current task.
 *
 * bpf_get_current_uid_gid() returns the *real* uid, which diverges from the
 * uid the VFS actually authorizes with whenever a task has called setfsuid()
 * -- notably file servers and some container runtimes.  Read cred->fsuid so
 * the decision matches the one the kernel's own DAC check makes.
 */
static __always_inline __u32 current_fsuid(void)
{
	struct task_struct *task = (struct task_struct *)bpf_get_current_task_btf();

	return BPF_CORE_READ(task, cred, fsuid.val);
}

/*
 * Walk from @dentry upward through the tree, checking the grants map
 * at each level.  Returns 0 (allow) if any ancestor has a grant, or
 * -EACCES if none do.  @dev is what target_dev() returned for the
 * filesystem, which the walk never leaves.
 */
static __always_inline int check_wbit_dentry(struct dentry *dentry, __u32 dev,
					     __u32 uid)
{
	struct grant_key key = {};
	struct dentry *parent;

	key.dev = dev;
	key.uid = uid;

	for (int i = 0; i < MAX_PATH_DEPTH; i++) {
		struct inode *d_inode = BPF_CORE_READ(dentry, d_inode);
		if (!d_inode)
			break;

		key.ino = BPF_CORE_READ(d_inode, i_ino);

		if (bpf_map_lookup_elem(&grants, &key))
			return 0;

		parent = BPF_CORE_READ(dentry, d_parent);
		if (parent == dentry)
			break;
		dentry = parent;
	}

	return -EACCES;
}

/*
 * Same check but starting from the parent of @dentry (for create-like
 * operations where the entry doesn't exist yet).
 */
static __always_inline int check_parent_wbit(struct dentry *dentry, __u32 dev,
					     __u32 uid)
{
	struct dentry *parent = BPF_CORE_READ(dentry, d_parent);
	return check_wbit_dentry(parent, dev, uid);
}

/* ------------------------------------------------------------------ */
/* LSM hooks                                                          */
/* ------------------------------------------------------------------ */

SEC("lsm/file_open")
int BPF_PROG(ugow_file_open, struct file *file)
{
	struct inode *inode = BPF_CORE_READ(file, f_inode);
	unsigned int mode = BPF_CORE_READ(file, f_mode);

	if (!(mode & 2))   /* FMODE_WRITE = 2 */
		return 0;
	__u32 dev = target_dev(inode);
	if (!dev)
		return 0;

	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	struct dentry *dentry = BPF_CORE_READ(file, f_path.dentry);
	return check_wbit_dentry(dentry, dev, uid);
}

SEC("lsm/inode_permission")
int BPF_PROG(ugow_inode_permission, struct inode *inode, int mask)
{
	if (!(mask & 2))   /* MAY_WRITE = 2 */
		return 0;
	__u32 dev = target_dev(inode);
	if (!dev)
		return 0;

	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;

	/*
	 * This hook only gets an inode, so it cannot know which name the caller
	 * used. For a multiply-linked inode any alias we pick may be the wrong
	 * one, and guessing could wrongly allow a write through an ungranted
	 * name. Defer to file_open and the inode_* hooks, which receive the real
	 * dentry -- deferring loses no enforcement, since those still run.
	 */
	if (BPF_CORE_READ(inode, i_nlink) > 1)
		return 0;

	struct hlist_node *first = BPF_CORE_READ(inode, i_dentry.first);
	if (!first)
		return 0;
	struct dentry *dentry = container_of(first, struct dentry, d_u.d_alias);
	return check_wbit_dentry(dentry, dev, uid);
}

/*
 * Metadata writes: chmod, chown, truncate and utimensat all arrive here.
 * Without this hook an unprivileged caller could re-mode any file on an
 * enforced drive, which is a write in every sense that matters.
 *
 * Linux 6.9 prepended a struct mnt_idmap * to this hook, so WSL's 6.6 kernels
 * pass (dentry, attr) and its 6.18 kernels (idmap, dentry, attr).  BPF_PROG()
 * binds arguments by position, and with either fixed prototype the other
 * kernel would read the wrong slots and fail open.  dentry and attr are the
 * last two arguments on both, so fetch them relative to the argument count
 * the trampoline records.  Indexing ctx directly would not work: the verifier
 * rejects any ctx access past the hook's arity, even in an untaken branch.
 */
SEC("lsm/inode_setattr")
int ugow_inode_setattr(unsigned long long *ctx)
{
	__u64 nr_args = ugow_get_func_arg_cnt(ctx);
	__u64 dentry_arg = 0, attr_arg = 0;

	/*
	 * Cannot fail: the hook has had at least two arguments on every
	 * kernel.  Allow rather than deny if it somehow does -- this runs
	 * before the device filter, so a denial would break chmod everywhere.
	 */
	if (ugow_get_func_arg(ctx, nr_args - 2, &dentry_arg) ||
	    ugow_get_func_arg(ctx, nr_args - 1, &attr_arg))
		return 0;

	struct dentry *dentry = (struct dentry *)dentry_arg;
	struct iattr *attr = (struct iattr *)attr_arg;

	if (!(BPF_CORE_READ(attr, ia_valid) & UGOW_GATED_ATTRS))
		return 0;
	__u32 dev = target_dev_dentry(dentry);
	if (!dev)
		return 0;

	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_wbit_dentry(dentry, dev, uid);
}

/* inode_create covers only regular files; this covers FIFOs, sockets and
 * device nodes. */
SEC("lsm/inode_mknod")
int BPF_PROG(ugow_inode_mknod, struct inode *dir, struct dentry *dentry,
	     umode_t mode, dev_t rdev)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_setxattr")
int BPF_PROG(ugow_inode_setxattr, struct mnt_idmap *idmap,
	     struct dentry *dentry, const char *name, const void *value,
	     __u64 size, int flags)
{
	__u32 dev = target_dev_dentry(dentry);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_wbit_dentry(dentry, dev, uid);
}

SEC("lsm/inode_removexattr")
int BPF_PROG(ugow_inode_removexattr, struct mnt_idmap *idmap,
	     struct dentry *dentry, const char *name)
{
	__u32 dev = target_dev_dentry(dentry);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_wbit_dentry(dentry, dev, uid);
}

/*
 * POSIX ACLs have had their own hooks since Linux 6.2 and no longer reach
 * inode_setxattr or inode_removexattr.
 */
SEC("lsm/inode_set_acl")
int BPF_PROG(ugow_inode_set_acl, struct mnt_idmap *idmap,
	     struct dentry *dentry, const char *acl_name,
	     struct posix_acl *kacl)
{
	__u32 dev = target_dev_dentry(dentry);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_wbit_dentry(dentry, dev, uid);
}

SEC("lsm/inode_remove_acl")
int BPF_PROG(ugow_inode_remove_acl, struct mnt_idmap *idmap,
	     struct dentry *dentry, const char *acl_name)
{
	__u32 dev = target_dev_dentry(dentry);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_wbit_dentry(dentry, dev, uid);
}

SEC("lsm/inode_create")
int BPF_PROG(ugow_inode_create, struct inode *dir, struct dentry *dentry,
	     umode_t mode)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_link")
int BPF_PROG(ugow_inode_link, struct dentry *old_dentry, struct inode *dir,
	     struct dentry *new_dentry)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;

	int ret = check_parent_wbit(new_dentry, dev, uid);
	if (ret)
		return ret;

	/*
	 * The new name must not confer rights the existing one lacks: the
	 * W-bit walk starts from whichever path is used, so a link created
	 * inside a granted directory would otherwise make a protected file
	 * writable through its second name.
	 */
	return check_wbit_dentry(old_dentry, dev, uid);
}

SEC("lsm/inode_unlink")
int BPF_PROG(ugow_inode_unlink, struct inode *dir, struct dentry *dentry)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_symlink")
int BPF_PROG(ugow_inode_symlink, struct inode *dir, struct dentry *dentry,
	     const char *old_name)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_mkdir")
int BPF_PROG(ugow_inode_mkdir, struct inode *dir, struct dentry *dentry,
	     umode_t mode)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_rmdir")
int BPF_PROG(ugow_inode_rmdir, struct inode *dir, struct dentry *dentry)
{
	__u32 dev = target_dev(dir);
	if (!dev)
		return 0;
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;
	return check_parent_wbit(dentry, dev, uid);
}

SEC("lsm/inode_rename")
int BPF_PROG(ugow_inode_rename, struct inode *old_dir,
	     struct dentry *old_dentry, struct inode *new_dir,
	     struct dentry *new_dentry)
{
	__u32 uid = current_fsuid();
	if (uid == 0)
		return 0;

	__u32 dev = target_dev(old_dir);
	if (dev) {
		int ret = check_parent_wbit(old_dentry, dev, uid);
		if (ret)
			return ret;
	}
	dev = target_dev(new_dir);
	if (dev)
		return check_parent_wbit(new_dentry, dev, uid);
	return 0;
}
