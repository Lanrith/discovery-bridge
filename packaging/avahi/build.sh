#!/bin/sh
set -eu
root=$(pwd)
archive=${1:-target/avahi.tar.gz}
mkdir -p target
if [ ! -f "$archive" ]; then
  curl -fsSL https://deb.debian.org/debian/pool/main/a/avahi/avahi_0.8.orig.tar.gz -o "$archive"
fi
echo "060309d7a333d38d951bc27598c677af1796934dbd98e1024e7ad8de798fedda  $archive" | sha256sum -c -
src=$(mktemp -d "$root/target/avahi-build.XXXXXX")
tar --no-same-owner -xzf "$archive" -C "$src" --strip-components=1
cd "$src"
patch --batch --fuzz=0 -p1 < "$root/packaging/avahi/probe-only.patch"
# Keep the random build directory out of the daemon's debug information.
export CFLAGS="${CFLAGS:--O2 -g} -ffile-prefix-map=$src=/usr/src/avahi"
export SOURCE_DATE_EPOCH="${SOURCE_DATE_EPOCH:-0}"
user=avahi
if [ "${2:-}" = lab ]; then user=root; fi
./configure --with-avahi-user="$user" --with-avahi-group="$user" --prefix=/usr --sysconfdir=/etc --localstatedir=/var --disable-shared --enable-static \
  --disable-glib --disable-gobject --disable-gtk --disable-gtk3 --disable-qt3 --disable-qt4 \
  --disable-qt5 --disable-python --disable-python-dbus --disable-gdbm --disable-mono --disable-manpages --disable-doxygen-doc \
  --disable-libevent --disable-autoipd --disable-nls --with-distro=none \
  --with-systemdsystemunitdir=no
make -j4 -C avahi-common
make -j4 -C avahi-core
make -j4 -C avahi-daemon
if [ "${2:-}" = lab ]; then
  install -Dm755 avahi-daemon/avahi-daemon "$root/target/lab-avahi-daemon"
  exit 0
fi
install -Dm755 avahi-daemon/avahi-daemon "$root/dist/avahi-daemon"
