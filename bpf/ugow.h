/* SPDX-License-Identifier: GPL-2.0 */
#ifndef UGOW_H
#define UGOW_H

/*
 * Shared types between BPF programs and the userspace loader.
 *
 * Grants are keyed by (inode number, device number, uid) so the BPF
 * program never touches path strings -- everything is a fixed-size
 * integer lookup.  The userspace loader resolves paths to (ino, dev)
 * via stat() and populates the maps.
 */

/*
 * Levels the grant walk climbs before giving up (and denying).  Counted from
 * the target up toward the drive root, so it bounds how deep a tree an
 * ancestor grant still reaches -- deep dependency trees (nested node_modules)
 * exceed 32.  Raising it costs verifier budget, not runtime.
 */
#define MAX_PATH_DEPTH 64

/*
 * A Windows drive can be mounted more than once -- WSL itself mounts each one
 * a second time, in another mount namespace, for elevated terminals -- and
 * every 9p mount gets a device number of its own.  So a 9p mount of a drive is
 * identified by its letter instead: MKDEV(UGOW_DRIVE_MAJOR, letter), with the
 * letter in lower case.  4095 is the highest major a dev_t can hold and Linux
 * assigns none above 511, so this cannot collide with a real device.
 *
 * permstore.py and kmod/ugow_lsm.c derive the same number; keep them in step.
 */
#define UGOW_DRIVE_MAJOR 4095
#define UGOW_DRIVE_DEV(letter) (((unsigned int)UGOW_DRIVE_MAJOR << 20) | (letter))

/* The kernel's limit on nested PID namespaces (MAX_PID_NS_LEVEL). */
#define MAX_PIDNS_DEPTH 32

struct grant_key {
	unsigned long	ino;
	unsigned int	dev;
	unsigned int	uid;
};

#endif /* UGOW_H */
