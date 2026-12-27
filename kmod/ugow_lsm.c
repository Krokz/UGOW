// SPDX-License-Identifier: GPL-2.0
/*
 * UGOW LSM -- W-bit permission enforcement for WSL2 mounted filesystems.
 *
 * Adds a per-path, per-UID "write bit" that gates write-class VFS operations
 * on filesystems userspace has registered for enforcement.  Grants are managed
 * from userspace via a securityfs control interface.
 *
 * Grant identity
 * --------------
 * A grant is (device, superblock-relative path, uid).  The kernel can only
 * cheaply derive a *superblock*-relative path for a dentry -- dentry_path_raw()
 * stops at the filesystem root, so a file the user calls /mnt/c/docker/f is
 * /docker/f here.  Pairing that path with the superblock's device keeps grants
 * unambiguous when several drives are mounted, since /docker on C: and /docker
 * on D: differ in device.  Userspace does the mountpoint arithmetic and sends
 * both halves.
 *
 * A Windows drive can be mounted more than once -- WSL itself mounts each one
 * a second time, in another mount namespace, for elevated terminals -- and
 * every 9p mount gets a device number of its own.  So a 9p mount of a drive is
 * identified by its letter instead, as MKDEV(UGOW_DRIVE_MAJOR, letter), with
 * paths taken from the root of the drive.  Enforcement and grants then cover
 * every mount of it.
 *
 * All WSL distros share this kernel, and a letter means the same drive in each
 * of them.  A letter therefore only counts for the distro that registered it,
 * told apart by PID namespace; see ugow_task_target().
 *
 * Devices are registered explicitly, mirroring the BPF backend's target_devs
 * map: a superblock nobody registered is not enforced at all.  That keeps a
 * freshly booted system usable before grants have been replayed, and avoids
 * guessing at filesystem type names, which have changed across WSL releases
 * (9p, drvfs, virtiofs).
 *
 * Build: compile into a custom WSL2-Linux-Kernel with CONFIG_SECURITY_UGOW=y.
 * Builds against WSL's 6.6 and 6.18 series; on 6.12 and later the kernel also
 * needs lsm_count.patch (see kmod/README.md).
 */

#include <linux/ctype.h>
#include <linux/lsm_hooks.h>
#include <linux/security.h>
#include <linux/fs.h>
#include <linux/dcache.h>
#include <linux/namei.h>
#include <linux/cred.h>
#include <linux/hashtable.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/seq_file.h>
#include <linux/uaccess.h>
#include <linux/kdev_t.h>
#include <linux/magic.h>
#include <linux/version.h>
#include <linux/pid_namespace.h>
#include <linux/sched.h>

/*
 * Since 6.12 the kernel sizes its per-hook static call tables and its LSM
 * order from the fixed list in <linux/lsm_count.h>.  An LSM missing from that
 * list only gets a slot when another built-in LSM happens to be inactive;
 * otherwise it is dropped at boot and enforces nothing.
 */
#if defined(__LINUX_LSM_COUNT_H) && !defined(UGOW_ENABLED)
#error "include/linux/lsm_count.h does not count UGOW: apply kmod/lsm_count.patch"
#endif

#if IS_BUILTIN(CONFIG_9P_FS)
#include <net/9p/9p.h>
#include "../../fs/9p/v9fs.h"
#endif

#define UGOW_NAME	"ugow"
#define UGOW_HT_BITS	10		/* 1024 buckets */
#define UGOW_PATH_MAX	4096
#define UGOW_MAX_DEVS	64

/*
 * Highest major a dev_t can hold; Linux assigns none above 511.  permstore.py
 * and bpf/ugow.h derive the same number; keep them in step.
 */
#define UGOW_DRIVE_MAJOR	4095

/* ------------------------------------------------------------------ */
/* Registered devices                                                 */
/*                                                                    */
/* Read on every gated operation and written only from securityfs, so  */
/* reads are lock-free: a target is a u64, slots are published with a  */
/* single store, and a stale read can only mean "one operation used    */
/* the previous registration state".                                   */
/* ------------------------------------------------------------------ */

/*
 * What is enforced, and what a grant is for: a device in the low half and, for
 * a drive letter, the inode number of the owning PID namespace in the high
 * half.  Like device numbers, those are reused once a distro has stopped.
 */
typedef u64 ugow_target_t;

static ugow_target_t ugow_target(dev_t dev, const struct pid_namespace *ns)
{
	if (MAJOR(dev) != UGOW_DRIVE_MAJOR)
		return dev;
	return (u64)ns->ns.inum << 32 | dev;
}

static dev_t ugow_target_dev(ugow_target_t target)
{
	return (dev_t)target;
}

/* True unless @target is a drive registered from another PID namespace. */
static bool ugow_target_visible(ugow_target_t target)
{
	return target == ugow_target(ugow_target_dev(target),
				     task_active_pid_ns(current));
}

static ugow_target_t ugow_devs[UGOW_MAX_DEVS];	/* 0 == empty slot */
static DEFINE_SPINLOCK(ugow_dev_lock);

static bool ugow_target_enforced(ugow_target_t target)
{
	int i;

	if (!target)
		return false;
	for (i = 0; i < UGOW_MAX_DEVS; i++)
		if (READ_ONCE(ugow_devs[i]) == target)
			return true;
	return false;
}

/*
 * Return the target @dev is enforced as for the current task, or 0 if it is
 * not.  Containers nest inside their distro's PID namespace, so a drive letter
 * counts if any namespace the task is in registered it.
 */
static ugow_target_t ugow_task_target(dev_t dev)
{
	const struct pid_namespace *ns;

	if (MAJOR(dev) != UGOW_DRIVE_MAJOR)
		return ugow_target_enforced(dev) ? dev : 0;

	for (ns = task_active_pid_ns(current); ns; ns = ns->parent) {
		ugow_target_t target = ugow_target(dev, ns);

		if (ugow_target_enforced(target))
			return target;
	}
	return 0;
}

static int ugow_dev_add(ugow_target_t target)
{
	int i, free_slot = -1;

	if (!target)
		return -EINVAL;

	spin_lock(&ugow_dev_lock);
	for (i = 0; i < UGOW_MAX_DEVS; i++) {
		if (ugow_devs[i] == target) {
			spin_unlock(&ugow_dev_lock);
			return 0;
		}
		if (!ugow_devs[i] && free_slot < 0)
			free_slot = i;
	}
	if (free_slot < 0) {
		spin_unlock(&ugow_dev_lock);
		return -ENOSPC;
	}
	WRITE_ONCE(ugow_devs[free_slot], target);
	spin_unlock(&ugow_dev_lock);
	return 0;
}

static int ugow_dev_del(ugow_target_t target)
{
	int i, ret = -ENOENT;

	spin_lock(&ugow_dev_lock);
	for (i = 0; i < UGOW_MAX_DEVS; i++) {
		if (ugow_devs[i] == target) {
			WRITE_ONCE(ugow_devs[i], 0);
			ret = 0;
			break;
		}
	}
	spin_unlock(&ugow_dev_lock);
	return ret;
}

/* ------------------------------------------------------------------ */
/* Grant table: hash(target, path, uid) -> entry                      */
/* ------------------------------------------------------------------ */

struct ugow_grant {
	struct hlist_node	node;
	struct rcu_head		rcu;
	kuid_t			uid;
	ugow_target_t		target;
	char			path[];		/* superblock-relative */
};

static DEFINE_HASHTABLE(ugow_grants, UGOW_HT_BITS);
static DEFINE_SPINLOCK(ugow_lock);

/*
 * Hash of the grant identity.  This is the *key*, not a bucket index --
 * hash_add_rcu() and hash_for_each_possible_rcu() apply hash_min() themselves,
 * so handing them a pre-computed bucket would hash twice and file entries in a
 * bucket lookups never visit.
 */
static u32 grant_key(ugow_target_t target, const char *path, kuid_t uid)
{
	u32 h = full_name_hash(NULL, path, strlen(path));

	return h ^ __kuid_val(uid) ^ (u32)target;
}

static bool grant_matches(const struct ugow_grant *g, ugow_target_t target,
			  const char *path, kuid_t uid)
{
	return g->target == target && uid_eq(g->uid, uid) &&
	       strcmp(g->path, path) == 0;
}

/* Read-side lookup -- caller must hold rcu_read_lock(). */
static bool ugow_has_grant_rcu(ugow_target_t target, const char *path, kuid_t uid)
{
	struct ugow_grant *g;
	u32 key = grant_key(target, path, uid);

	hash_for_each_possible_rcu(ugow_grants, g, node, key) {
		if (grant_matches(g, target, path, uid))
			return true;
	}
	return false;
}

/*
 * Walk from @path up to "/" checking for a grant.  Mirrors the inheritance
 * semantics of the userspace shim: a grant on a directory covers all
 * descendants.  @path is modified in place (a private buffer).
 */
static bool ugow_check_wbit(ugow_target_t target, char *path, kuid_t uid)
{
	char *slash;
	bool found;

	rcu_read_lock();
	for (;;) {
		found = ugow_has_grant_rcu(target, path, uid);
		if (found)
			break;
		slash = strrchr(path, '/');
		if (!slash || slash == path) {
			found = ugow_has_grant_rcu(target, "/", uid);
			break;
		}
		*slash = '\0';
	}
	rcu_read_unlock();
	return found;
}

/* ------------------------------------------------------------------ */
/* Grant management (called from securityfs write handlers)           */
/* ------------------------------------------------------------------ */

static int ugow_add_grant(ugow_target_t target, const char *path, kuid_t uid)
{
	struct ugow_grant *g, *existing;
	size_t plen = strlen(path) + 1;
	u32 key = grant_key(target, path, uid);

	g = kmalloc(sizeof(*g) + plen, GFP_KERNEL);
	if (!g)
		return -ENOMEM;
	g->uid = uid;
	g->target = target;
	memcpy(g->path, path, plen);

	spin_lock(&ugow_lock);
	hash_for_each_possible(ugow_grants, existing, node, key) {
		if (grant_matches(existing, target, path, uid)) {
			spin_unlock(&ugow_lock);
			kfree(g);
			return 0;
		}
	}
	hash_add_rcu(ugow_grants, &g->node, key);
	spin_unlock(&ugow_lock);
	return 0;
}

static int ugow_remove_grant(ugow_target_t target, const char *path, kuid_t uid)
{
	struct ugow_grant *g;
	u32 key = grant_key(target, path, uid);

	spin_lock(&ugow_lock);
	hash_for_each_possible(ugow_grants, g, node, key) {
		if (grant_matches(g, target, path, uid)) {
			hash_del_rcu(&g->node);
			spin_unlock(&ugow_lock);
			kfree_rcu(g, rcu);
			return 0;
		}
	}
	spin_unlock(&ugow_lock);
	return -ENOENT;
}

/* ------------------------------------------------------------------ */
/* Helper: resolve a dentry to a superblock-relative path string      */
/* ------------------------------------------------------------------ */

static int ugow_dentry_path(struct dentry *dentry, char *buf, int buflen)
{
	char *p;

	/*
	 * An anonymous or disconnected dentry has no parent chain, so
	 * dentry_path_raw() would render it as "/" -- letting an unrelated file
	 * be evaluated as the filesystem root, where a "/" grant applies.
	 */
	if (dentry->d_flags & DCACHE_DISCONNECTED)
		return -ENOENT;

	p = dentry_path_raw(dentry, buf, buflen);
	if (IS_ERR(p))
		return PTR_ERR(p);
	if (p != buf)
		memmove(buf, p, strlen(p) + 1);

	/* Only the superblock root may legitimately render as "/". */
	if (buf[0] == '/' && buf[1] == '\0' && !IS_ROOT(dentry))
		return -ENOENT;
	return 0;
}

/* ------------------------------------------------------------------ */
/* Helper: identify the drive behind a mount                          */
/* ------------------------------------------------------------------ */

/*
 * Return the device @sb is enforced as: its drive's if it is a 9p mount of a
 * Windows drive, else its own.  WSL passes the drive in the 9p aname, as in
 * "drvfs;path=C:\;uid=1000;...".  For a drive, *folder is set to what follows
 * the colon, which names a folder if only part of the drive is mounted.
 */
static dev_t ugow_sb_dev(struct super_block *sb, const char **folder)
{
	*folder = NULL;
#if IS_BUILTIN(CONFIG_9P_FS)
	if (sb->s_magic == V9FS_MAGIC) {
		static const char prefix[] = "drvfs;path=";
		const struct v9fs_session_info *v9ses = sb->s_fs_info;
		const char *p = v9ses ? v9ses->aname : NULL;

		if (p && !strncmp(p, prefix, sizeof(prefix) - 1)) {
			p += sizeof(prefix) - 1;
			if (isascii(p[0]) && isalpha(p[0]) && p[1] == ':' &&
			    (!p[2] || strchr("\\/;", p[2]))) {
				*folder = p + 2;
				return MKDEV(UGOW_DRIVE_MAJOR, tolower(p[0]));
			}
		}
	}
#endif
	return sb->s_dev;
}

/*
 * Turn @path, relative to a mount of @folder, into one relative to the drive.
 * @folder is in Windows form and ends at a ';' or at the end of the string.
 */
static int ugow_prepend_folder(char *path, int buflen, const char *folder)
{
	size_t plen, flen = 0, pos = 0;
	const char *p;
	char prev = 0;

	/* Length with separators collapsed and none at the end. */
	for (p = folder; *p && *p != ';'; p++) {
		char c = *p == '\\' ? '/' : *p;

		if (c != '/')
			flen += prev == '/' ? 2 : 1;
		prev = c;
	}
	if (!flen)
		return 0;

	/* The root of the mount is the folder itself, with no slash after. */
	if (!strcmp(path, "/"))
		path[0] = '\0';
	plen = strlen(path) + 1;
	if (flen + plen > buflen)
		return -ENAMETOOLONG;
	memmove(path + flen, path, plen);

	prev = 0;
	for (p = folder; *p && *p != ';'; p++) {
		char c = *p == '\\' ? '/' : *p;

		if (c != '/') {
			if (prev == '/')
				path[pos++] = '/';
			path[pos++] = c;
		}
		prev = c;
	}
	return 0;
}

/* ------------------------------------------------------------------ */
/* Core check                                                         */
/* ------------------------------------------------------------------ */

static bool ugow_exempt(void)
{
#ifdef CONFIG_SECURITY_UGOW_ROOT_EXEMPT
	if (uid_eq(current_fsuid(), GLOBAL_ROOT_UID))
		return true;
#endif
	return false;
}

/*
 * Gate a write on @dentry, which must live on @sb.  Returns 0 to allow or
 * -EACCES to deny.  Cheap rejections (unenforced device, exempt caller) happen
 * before any allocation.
 */
static int ugow_gate(struct super_block *sb, struct dentry *dentry)
{
	const char *folder;
	char *pathbuf;
	ugow_target_t target;
	int err, ret = -EACCES;

	if (!sb || !dentry)
		return 0;
	target = ugow_task_target(ugow_sb_dev(sb, &folder));
	if (!target)
		return 0;
	if (ugow_exempt())
		return 0;

	/* names_cachep -- the PATH_MAX slab the VFS itself uses for this. */
	pathbuf = __getname();
	if (!pathbuf)
		return -ENOMEM;

	err = ugow_dentry_path(dentry, pathbuf, UGOW_PATH_MAX);
	if (!err && folder)
		err = ugow_prepend_folder(pathbuf, UGOW_PATH_MAX, folder);
	if (err) {
		/*
		 * Report why rather than folding every failure into -EACCES: a
		 * path we could not render is not the same as a path the caller
		 * has no grant for, and conflating them makes an out-of-memory
		 * condition look like a permission decision.
		 */
		ret = err;
		goto out;
	}

	if (ugow_check_wbit(target, pathbuf, current_fsuid()))
		ret = 0;
out:
	__putname(pathbuf);
	return ret;
}

static int ugow_gate_parent(struct dentry *dentry)
{
	if (!dentry)
		return 0;
	return ugow_gate(dentry->d_sb, dentry->d_parent);
}

/* ------------------------------------------------------------------ */
/* LSM hooks                                                          */
/* ------------------------------------------------------------------ */

static int ugow_inode_permission(struct inode *inode, int mask)
{
	const char *folder;
	struct dentry *dentry;
	int ret;

	if (!(mask & MAY_WRITE))
		return 0;
	/* Nothing here may sleep during an RCU path walk. */
	if (mask & MAY_NOT_BLOCK)
		return -ECHILD;
	if (!ugow_task_target(ugow_sb_dev(inode->i_sb, &folder)))
		return 0;
	if (ugow_exempt())
		return 0;

	/*
	 * This hook receives an inode, not a path, so there is no way to learn
	 * which name the caller used.  For a multiply-linked inode any alias we
	 * pick may be the wrong one, and guessing could wrongly *allow* a write
	 * through an ungranted name.  Defer instead: file_open() and the
	 * inode_* hooks all receive the real dentry and make the actual
	 * decision, so returning 0 here loses no enforcement.
	 */
	if (inode->i_nlink > 1)
		return 0;

	dentry = d_find_any_alias(inode);
	if (!dentry)
		return 0;

	ret = ugow_gate(inode->i_sb, dentry);
	dput(dentry);
	/* A name we could not render must not masquerade as a denial. */
	return ret == -ENOENT ? 0 : ret;
}

static int ugow_file_open(struct file *file)
{
	if (!(file->f_mode & FMODE_WRITE))
		return 0;
	return ugow_gate(file_inode(file)->i_sb, file->f_path.dentry);
}

static int ugow_inode_create(struct inode *dir, struct dentry *dentry,
			     umode_t mode)
{
	return ugow_gate_parent(dentry);
}

static int ugow_inode_link(struct dentry *old_dentry, struct inode *dir,
			   struct dentry *new_dentry)
{
	int ret = ugow_gate_parent(new_dentry);

	if (ret)
		return ret;
	/*
	 * The new name must not confer rights the existing one lacks: the
	 * W-bit walk starts from whichever path was used, so a link created
	 * inside a granted directory would otherwise expose a protected file
	 * for writing through its second name.
	 */
	return ugow_gate(old_dentry->d_sb, old_dentry);
}

static int ugow_inode_unlink(struct inode *dir, struct dentry *dentry)
{
	return ugow_gate_parent(dentry);
}

static int ugow_inode_symlink(struct inode *dir, struct dentry *dentry,
			      const char *old_name)
{
	return ugow_gate_parent(dentry);
}

static int ugow_inode_mkdir(struct inode *dir, struct dentry *dentry,
			    umode_t mode)
{
	return ugow_gate_parent(dentry);
}

/*
 * inode_create only covers regular files; without this, FIFOs, sockets and
 * device nodes could be created in a directory the caller has no grant on.
 */
static int ugow_inode_mknod(struct inode *dir, struct dentry *dentry,
			    umode_t mode, dev_t dev)
{
	return ugow_gate_parent(dentry);
}

static int ugow_inode_rmdir(struct inode *dir, struct dentry *dentry)
{
	return ugow_gate_parent(dentry);
}

static int ugow_inode_rename(struct inode *old_dir, struct dentry *old_dentry,
			     struct inode *new_dir, struct dentry *new_dentry)
{
	int err;

	/* Source parent must have W-bit */
	err = ugow_gate_parent(old_dentry);
	if (err)
		return err;

	/* Destination parent must have W-bit */
	return ugow_gate_parent(new_dentry);
}

/*
 * chmod, ownership, size and timestamp changes are all metadata writes:
 * ungated, they let any caller re-mode or re-stamp files they hold no grant on.
 *
 * ATTR_*TIME covers utimensat with UTIME_NOW; ATTR_*TIME_SET covers explicit
 * timestamps. Both arrive here through notify_change(), so ordinary writes --
 * which update mtime without it -- are unaffected.
 */
#define UGOW_GATED_ATTRS (ATTR_MODE | ATTR_UID | ATTR_GID | ATTR_SIZE | \
			  ATTR_ATIME | ATTR_MTIME | \
			  ATTR_ATIME_SET | ATTR_MTIME_SET)

/* Linux 6.9 prepended the mount's idmap to this hook. */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 9, 0)
static int ugow_inode_setattr(struct mnt_idmap *idmap, struct dentry *dentry,
			      struct iattr *attr)
#else
static int ugow_inode_setattr(struct dentry *dentry, struct iattr *attr)
#endif
{
	if (!(attr->ia_valid & UGOW_GATED_ATTRS))
		return 0;
	return ugow_gate(dentry->d_sb, dentry);
}

/*
 * Extended attributes carry capabilities, so writing them is a privileged
 * metadata change like chmod.
 */
static int ugow_inode_setxattr(struct mnt_idmap *idmap, struct dentry *dentry,
			       const char *name, const void *value,
			       size_t size, int flags)
{
	return ugow_gate(dentry->d_sb, dentry);
}

static int ugow_inode_removexattr(struct mnt_idmap *idmap,
				  struct dentry *dentry, const char *name)
{
	return ugow_gate(dentry->d_sb, dentry);
}

/* POSIX ACLs have had their own hooks since 6.2, separate from setxattr. */
static int ugow_inode_set_acl(struct mnt_idmap *idmap, struct dentry *dentry,
			      const char *acl_name, struct posix_acl *kacl)
{
	return ugow_gate(dentry->d_sb, dentry);
}

static int ugow_inode_remove_acl(struct mnt_idmap *idmap,
				 struct dentry *dentry, const char *acl_name)
{
	return ugow_gate(dentry->d_sb, dentry);
}

/* ------------------------------------------------------------------ */
/* securityfs interface: /sys/kernel/security/ugow/                   */
/*                                                                    */
/*   grant   -- write "uid major:minor path\n" to grant               */
/*   revoke  -- write "uid major:minor path\n" to revoke              */
/*   devices -- write "+major:minor" / "-major:minor"; read to list   */
/*   grants  -- read to list all current grants                       */
/*   features -- read to list behaviour userspace has to know about   */
/*                                                                    */
/* Paths are superblock-relative (userspace strips the mountpoint).    */
/* Devices are major:minor rather than a packed number so the two      */
/* sides never have to agree on a dev_t encoding.  A drive mounted     */
/* over 9p is 4095:<ASCII code of its lower-case letter>, with paths   */
/* relative to the root of the drive, and belongs to the PID namespace */
/* it was written from; reads list only that namespace's drives.       */
/* ------------------------------------------------------------------ */

static struct dentry *ugow_dir;
static struct dentry *ugow_grant_file;
static struct dentry *ugow_revoke_file;
static struct dentry *ugow_list_file;
static struct dentry *ugow_devices_file;
static struct dentry *ugow_features_file;

static char *ugow_copy_line(const char __user *buf, size_t count)
{
	char *kbuf;

	if (count == 0 || count >= UGOW_PATH_MAX + 64)
		return ERR_PTR(-EINVAL);

	kbuf = kmalloc(count + 1, GFP_KERNEL);
	if (!kbuf)
		return ERR_PTR(-ENOMEM);

	if (copy_from_user(kbuf, buf, count)) {
		kfree(kbuf);
		return ERR_PTR(-EFAULT);
	}
	kbuf[count] = '\0';
	if (kbuf[count - 1] == '\n')
		kbuf[count - 1] = '\0';

	/*
	 * One write is one record.  An embedded newline or tab would be stored
	 * verbatim inside a path and then re-emitted by the `grants` reader,
	 * letting a writer forge extra lines in output that userspace parses.
	 */
	if (strchr(kbuf, '\n') || strchr(kbuf, '\t')) {
		kfree(kbuf);
		return ERR_PTR(-EINVAL);
	}
	return kbuf;
}

/*
 * Accept only the shape dentry_path_raw() can actually produce, so a grant
 * that could never match is refused loudly instead of sitting in the table
 * looking effective.
 */
static bool ugow_path_is_canonical(const char *path)
{
	const char *p;

	if (path[0] != '/')
		return false;
	if (!strcmp(path, "/"))
		return true;
	if (path[strlen(path) - 1] == '/')
		return false;
	if (strstr(path, "//"))
		return false;
	for (p = path; p; p = strchr(p + 1, '/')) {
		const char *seg = (*p == '/') ? p + 1 : p;

		if (seg[0] == '.' &&
		    (seg[1] == '\0' || seg[1] == '/' ||
		     (seg[1] == '.' && (seg[2] == '\0' || seg[2] == '/'))))
			return false;
	}
	return true;
}

static int ugow_parse_dev(const char *s, ugow_target_t *out)
{
	dev_t dev;
	char *colon;
	unsigned int major, minor;
	char tmp[32];

	if (strscpy(tmp, s, sizeof(tmp)) < 0)
		return -EINVAL;
	colon = strchr(tmp, ':');
	if (!colon)
		return -EINVAL;
	*colon = '\0';
	if (kstrtouint(tmp, 10, &major))
		return -EINVAL;
	if (kstrtouint(colon + 1, 10, &minor))
		return -EINVAL;
	dev = MKDEV(major, minor);
	if (!dev)
		return -EINVAL;
	*out = ugow_target(dev, task_active_pid_ns(current));
	return 0;
}

/* Parse "uid major:minor path" out of a NUL-terminated line. */
static int ugow_parse_grant(char *line, kuid_t *uid_out,
			    ugow_target_t *target_out, char *path_out,
			    size_t path_max)
{
	char *uid_tok, *dev_tok, *path_tok;
	unsigned int uid_val;
	int err;

	uid_tok = line;
	dev_tok = strchr(uid_tok, ' ');
	if (!dev_tok)
		return -EINVAL;
	*dev_tok++ = '\0';

	path_tok = strchr(dev_tok, ' ');
	if (!path_tok)
		return -EINVAL;
	*path_tok++ = '\0';

	if (kstrtouint(uid_tok, 10, &uid_val))
		return -EINVAL;
	*uid_out = make_kuid(current_user_ns(), (uid_t)uid_val);
	if (!uid_valid(*uid_out))
		return -EINVAL;

	err = ugow_parse_dev(dev_tok, target_out);
	if (err)
		return err;

	if (!ugow_path_is_canonical(path_tok))
		return -EINVAL;
	if (strlen(path_tok) >= path_max)
		return -ENAMETOOLONG;
	strscpy(path_out, path_tok, path_max);
	return 0;
}

static ssize_t ugow_grant_common(const char __user *buf, size_t count,
				 bool add)
{
	char *line, *path;
	ugow_target_t target;
	kuid_t uid;
	int err;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	line = ugow_copy_line(buf, count);
	if (IS_ERR(line))
		return PTR_ERR(line);

	path = kmalloc(UGOW_PATH_MAX, GFP_KERNEL);
	if (!path) {
		kfree(line);
		return -ENOMEM;
	}

	err = ugow_parse_grant(line, &uid, &target, path, UGOW_PATH_MAX);
	if (err)
		goto out;

	err = add ? ugow_add_grant(target, path, uid)
		  : ugow_remove_grant(target, path, uid);
	if (!err)
		err = count;
out:
	kfree(path);
	kfree(line);
	return err;
}

static ssize_t ugow_grant_write(struct file *file, const char __user *buf,
				size_t count, loff_t *ppos)
{
	return ugow_grant_common(buf, count, true);
}

static ssize_t ugow_revoke_write(struct file *file, const char __user *buf,
				 size_t count, loff_t *ppos)
{
	return ugow_grant_common(buf, count, false);
}

static ssize_t ugow_devices_write(struct file *file, const char __user *buf,
				  size_t count, loff_t *ppos)
{
	ugow_target_t target;
	char *line;
	int err;
	bool add;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	line = ugow_copy_line(buf, count);
	if (IS_ERR(line))
		return PTR_ERR(line);

	if (line[0] == '+') {
		add = true;
	} else if (line[0] == '-') {
		add = false;
	} else {
		err = -EINVAL;
		goto out;
	}

	err = ugow_parse_dev(line + 1, &target);
	if (err)
		goto out;

	err = add ? ugow_dev_add(target) : ugow_dev_del(target);
	if (!err)
		err = count;
out:
	kfree(line);
	return err;
}

static int ugow_grants_show(struct seq_file *s, void *v)
{
	struct ugow_grant *g;
	int bkt;

	rcu_read_lock();
	hash_for_each_rcu(ugow_grants, bkt, g, node) {
		dev_t dev = ugow_target_dev(g->target);

		if (ugow_target_visible(g->target))
			seq_printf(s, "%u\t%u:%u\t%s\n", __kuid_val(g->uid),
				   MAJOR(dev), MINOR(dev), g->path);
	}
	rcu_read_unlock();
	return 0;
}

static int ugow_grants_open(struct inode *inode, struct file *file)
{
	return single_open(file, ugow_grants_show, NULL);
}

static int ugow_devices_show(struct seq_file *s, void *v)
{
	int i;

	for (i = 0; i < UGOW_MAX_DEVS; i++) {
		ugow_target_t target = READ_ONCE(ugow_devs[i]);
		dev_t dev = ugow_target_dev(target);

		if (dev && ugow_target_visible(target))
			seq_printf(s, "%u:%u\n", MAJOR(dev), MINOR(dev));
	}
	return 0;
}

static int ugow_devices_open(struct inode *inode, struct file *file)
{
	return single_open(file, ugow_devices_show, NULL);
}

static int ugow_features_show(struct seq_file *s, void *v)
{
	/* 9p mounts of a drive are known by its letter; see ugow_sb_dev(). */
	if (IS_BUILTIN(CONFIG_9P_FS))
		seq_puts(s, "drive-letters\n");
	return 0;
}

static int ugow_features_open(struct inode *inode, struct file *file)
{
	return single_open(file, ugow_features_show, NULL);
}

static const struct file_operations ugow_features_fops = {
	.open    = ugow_features_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static const struct file_operations ugow_grant_fops = {
	.write = ugow_grant_write,
	.llseek = noop_llseek,
};

static const struct file_operations ugow_revoke_fops = {
	.write = ugow_revoke_write,
	.llseek = noop_llseek,
};

static const struct file_operations ugow_list_fops = {
	.open    = ugow_grants_open,
	.read    = seq_read,
	.llseek  = seq_lseek,
	.release = single_release,
};

static const struct file_operations ugow_devices_fops = {
	.open    = ugow_devices_open,
	.read    = seq_read,
	.write   = ugow_devices_write,
	.llseek  = seq_lseek,
	.release = single_release,
};

/* ------------------------------------------------------------------ */
/* LSM init                                                           */
/* ------------------------------------------------------------------ */

static struct security_hook_list ugow_hooks[] __ro_after_init = {
	LSM_HOOK_INIT(inode_permission, ugow_inode_permission),
	LSM_HOOK_INIT(file_open,       ugow_file_open),
	LSM_HOOK_INIT(inode_create,    ugow_inode_create),
	LSM_HOOK_INIT(inode_link,      ugow_inode_link),
	LSM_HOOK_INIT(inode_unlink,    ugow_inode_unlink),
	LSM_HOOK_INIT(inode_symlink,   ugow_inode_symlink),
	LSM_HOOK_INIT(inode_mkdir,     ugow_inode_mkdir),
	LSM_HOOK_INIT(inode_mknod,     ugow_inode_mknod),
	LSM_HOOK_INIT(inode_rmdir,     ugow_inode_rmdir),
	LSM_HOOK_INIT(inode_rename,    ugow_inode_rename),
	LSM_HOOK_INIT(inode_setattr,   ugow_inode_setattr),
	LSM_HOOK_INIT(inode_setxattr,  ugow_inode_setxattr),
	LSM_HOOK_INIT(inode_removexattr, ugow_inode_removexattr),
	LSM_HOOK_INIT(inode_set_acl,   ugow_inode_set_acl),
	LSM_HOOK_INIT(inode_remove_acl, ugow_inode_remove_acl),
};

static void __init ugow_remove_securityfs(void)
{
	securityfs_remove(ugow_features_file);
	securityfs_remove(ugow_devices_file);
	securityfs_remove(ugow_list_file);
	securityfs_remove(ugow_revoke_file);
	securityfs_remove(ugow_grant_file);
	securityfs_remove(ugow_dir);
}

static int __init ugow_securityfs_init(void)
{
	ugow_dir = securityfs_create_dir(UGOW_NAME, NULL);
	if (IS_ERR(ugow_dir))
		return PTR_ERR(ugow_dir);

	ugow_grant_file = securityfs_create_file("grant", 0200, ugow_dir,
						NULL, &ugow_grant_fops);
	if (IS_ERR(ugow_grant_file))
		return PTR_ERR(ugow_grant_file);

	ugow_revoke_file = securityfs_create_file("revoke", 0200, ugow_dir,
						 NULL, &ugow_revoke_fops);
	if (IS_ERR(ugow_revoke_file))
		return PTR_ERR(ugow_revoke_file);

	ugow_list_file = securityfs_create_file("grants", 0400, ugow_dir,
						NULL, &ugow_list_fops);
	if (IS_ERR(ugow_list_file))
		return PTR_ERR(ugow_list_file);

	ugow_devices_file = securityfs_create_file("devices", 0600, ugow_dir,
						   NULL, &ugow_devices_fops);
	if (IS_ERR(ugow_devices_file))
		return PTR_ERR(ugow_devices_file);

	ugow_features_file = securityfs_create_file("features", 0400, ugow_dir,
						    NULL, &ugow_features_fops);
	if (IS_ERR(ugow_features_file))
		return PTR_ERR(ugow_features_file);

	return 0;
}

/*
 * Since 6.8 an LSM identifies itself by a struct lsm_id rather than its name.
 * Upstream hands out IDs from 100 upward in sequence (uapi/linux/lsm.h), so
 * UGOW takes one far from that range.  The kernel only compares IDs; userspace
 * sees them through lsm_list_modules(2).
 */
#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 8, 0)
#ifndef LSM_ID_UGOW
#define LSM_ID_UGOW	0x55474f57	/* "UGOW" */
#endif
static const struct lsm_id ugow_lsmid = {
	.name	= UGOW_NAME,
	.id	= LSM_ID_UGOW,
};
#define UGOW_LSM_ID	(&ugow_lsmid)
#else
#define UGOW_LSM_ID	UGOW_NAME
#endif

/* Set once the hooks are armed; see ugow_fs_init(). */
static bool ugow_initialized __ro_after_init;

static int __init ugow_init(void)
{
	security_add_hooks(ugow_hooks, ARRAY_SIZE(ugow_hooks), UGOW_LSM_ID);
	ugow_initialized = true;
	pr_info("ugow: W-bit LSM initialized (no device enforced until registered)\n");
	return 0;
}

DEFINE_LSM(ugow) = {
	.name  = UGOW_NAME,
	.init  = ugow_init,
};

/*
 * securityfs cannot be touched from the LSM .init callback: security_init()
 * runs before vfs_caches_init() in start_kernel(), so mnt_init() has not
 * happened and securityfs_create_dir() would fault trying to pin its
 * filesystem.  Every in-tree LSM registers its interface from a later
 * initcall for this reason (AppArmor's aa_create_aafs, TOMOYO's
 * tomoyo_initerface_init, SELinux's init_sel_fs).
 *
 * Arming the hooks first is harmless here: no device is enforced until one is
 * registered through this very interface, so an interface that failed to
 * appear leaves the system unchanged rather than read-only.
 */
static int __init ugow_fs_init(void)
{
	int err;

	/*
	 * An LSM left out of the boot order -- by lsm=, by CONFIG_LSM, or for
	 * want of a static call slot -- never has ugow_init() called, but this
	 * initcall still runs.  Creating the interface anyway would let the CLI
	 * detect the kmod and accept grants that no hook will ever check.
	 */
	if (!ugow_initialized) {
		pr_warn("ugow: not in the active LSM list; control interface not created, nothing is enforced\n");
		return 0;
	}

	err = ugow_securityfs_init();

	if (err) {
		ugow_remove_securityfs();
		pr_err("ugow: securityfs setup failed (%d); no grants can be added, so nothing will be enforced\n",
		       err);
	}
	return err;
}

fs_initcall(ugow_fs_init);
