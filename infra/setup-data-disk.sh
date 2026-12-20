#!/bin/bash
# Encrypts the second disk with LUKS2, unlocks it with the VM's TPM, and moves Docker, containerd and app data onto it.
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

apt-get update -qq
apt-get install -y -qq tpm2-tools cryptsetup rsync >/dev/null
test -e /dev/tpmrm0 || { echo "NO TPM DEVICE"; exit 1; }

# Find the new, empty disk: a whole disk with no partitions and no filesystem, not holding root.
ROOTDISK=$(lsblk -no PKNAME "$(findmnt -no SOURCE /boot)" | head -1)
DISK=""
for d in $(lsblk -dno NAME,TYPE | awk '$2=="disk"{print $1}'); do
  [ "$d" = "$ROOTDISK" ] && continue
  if [ "$(lsblk -no NAME "/dev/$d" | wc -l)" -eq 1 ] && ! blkid "/dev/$d" >/dev/null 2>&1; then DISK="/dev/$d"; fi
done
[ -n "$DISK" ] || { echo "NO EMPTY DISK FOUND"; exit 1; }
echo "Data disk: $DISK ($(lsblk -dno SIZE "$DISK")), root disk: $ROOTDISK"

KEYF=$(mktemp); head -c 64 /dev/urandom > "$KEYF"
cryptsetup luksFormat --type luks2 --batch-mode --key-file "$KEYF" "$DISK"
systemd-cryptenroll --unlock-key-file="$KEYF" --tpm2-device=auto --tpm2-pcrs= "$DISK"   # no PCR binding: PCR 7 failed at boot on Hyper-V (TPM_RC_PCR_CHANGED)
umask 077
systemd-cryptenroll --unlock-key-file="$KEYF" --recovery-key "$DISK" > /root/recovery-key.txt 2>/dev/null
systemd-cryptenroll --unlock-key-file="$KEYF" --wipe-slot=0 "$DISK"
shred -u "$KEYF"
umask 022

UUID=$(blkid -s UUID -o value "$DISK")
echo "appdata UUID=$UUID none tpm2-device=auto,discard,nofail" >> /etc/crypttab
systemctl daemon-reload
systemctl start systemd-cryptsetup@appdata.service
mkfs.ext4 -q -L appdata /dev/mapper/appdata
mkdir -p /data
echo "/dev/mapper/appdata /data ext4 defaults,nofail,x-systemd.device-timeout=60s 0 2" >> /etc/fstab
systemctl daemon-reload
mount /data

# Move Docker, containerd and the app folder onto the encrypted disk, bind-mounted back in place.
systemctl stop docker.socket docker containerd
for p in /var/lib/docker /var/lib/containerd /srv/m365tool; do
  n=/data/$(basename "$p")
  mkdir -p "$n" "$p"
  rsync -aHAX "$p/" "$n/"
  find "$p" -mindepth 1 -delete
  echo "$n $p none bind,nofail,x-systemd.requires-mounts-for=/data 0 0" >> /etc/fstab
done
systemctl daemon-reload
mount /var/lib/docker; mount /var/lib/containerd; mount /srv/m365tool
for s in docker containerd; do
  mkdir -p /etc/systemd/system/$s.service.d
  printf '[Unit]\nRequiresMountsFor=/data /var/lib/docker /var/lib/containerd\n' > /etc/systemd/system/$s.service.d/encrypted-data.conf
done

# Turn off swap so memory pages never land unencrypted on the root disk.
swapoff -a
sed -i '/swap/ s/^\([^#]\)/#\1/' /etc/fstab
rm -f /swap.img

systemctl daemon-reload
systemctl start containerd docker
docker run --rm hello-world | grep -m1 Hello
echo "--- status"
cryptsetup status appdata | sed -n '1,4p'
systemd-cryptenroll "$DISK"
for m in /data /var/lib/docker /var/lib/containerd /srv/m365tool; do findmnt -no TARGET,SOURCE "$m"; done
swapon --show; echo "swap lines active: $(grep -v '^#' /etc/fstab | grep -c swap || true)"
echo "SETUP OK"
