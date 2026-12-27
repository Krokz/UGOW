#!/bin/bash
# Mount the raw DrvFs that the FUSE shim serves: mount-backing.sh <letter> [uid] [gid]
set -euo pipefail

LETTER="$1"
OWNER_UID="${2:-0}"
OWNER_GID="${3:-0}"
BACKING_ROOT="${UGOW_BACKING_ROOT:-/mnt/.ugow}"
BACKING="$BACKING_ROOT/$LETTER"

# The raw drive has no write gating, so only root may reach it. That is done
# with a closed parent directory rather than a umask on the mount: DrvFs applies
# the umask to every file without Linux metadata, and the shim passes those
# modes on, so umask=077 made /mnt/<letter> unreadable for everyone but root.
mkdir -p "$BACKING_ROOT"
chmod 0700 "$BACKING_ROOT"
mkdir -p "$BACKING"

mountpoint -q "$BACKING" && exit 0

# uid/gid: the owner reported for files without metadata, as WSL's own
# automount sets it. Without them root would own every existing file and the
# launching user could not chmod any.
# nosuid,nodev: any granted user can write here through the shim, so the
# backing store must never be able to carry privilege bits or device nodes.
for n in $(seq 1 5); do
    mount -t drvfs "$(echo "$LETTER" | tr a-z A-Z):" "$BACKING" \
        -o "metadata,uid=$OWNER_UID,gid=$OWNER_GID,nosuid,nodev" && exit 0
    sleep 2
done

echo "drvfs mount failed after 5 attempts" >&2
exit 1
