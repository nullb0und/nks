#!/usr/bin/env bash
set -euo pipefail

export DEBIAN_FRONTEND=noninteractive
deb="/packages/saw-$BETA_VERSION-linux-x86_64.deb"
appimage="/packages/saw-$BETA_VERSION-linux-x86_64.AppImage"
package=$(dpkg-deb --field "$deb" Package)
apt-get update -qq
apt-get install -y "$deb" xvfb xauth dbus-x11

test "$(sa-supervisor --version)" = "$BETA_VERSION"
sa-supervisor mcp --selftest
files=$(dpkg-query -L "$package")
for file in saw-claude-linux-x86_64.mcpb saw-claude-windows-x86_64.mcpb beta-release.json; do
  grep -Fq "/$file" <<< "$files"
done

useradd --create-home saw-smoke
launch() {
  local status=0
  runuser -u saw-smoke -- env HOME=/home/saw-smoke WEBKIT_DISABLE_DMABUF_RENDERER=1 \
    timeout --kill-after=5 12 dbus-run-session -- xvfb-run -a "$@" || status=$?
  test "$status" -eq 124
}
launch /usr/bin/saw
dpkg --purge "$package"
test ! -e /usr/bin/saw
test ! -e /usr/bin/sa-supervisor
test ! -e /usr/bin/supervisor

work=$(mktemp -d)
chmod 0755 "$work"
cp "$appimage" "$work/saw.AppImage"
chmod 0755 "$work/saw.AppImage"
cd "$work"
./saw.AppImage --appimage-extract > /dev/null
launch "$work/squashfs-root/AppRun"
