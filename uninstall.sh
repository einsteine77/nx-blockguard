#!/bin/bash
# Removes NX BlockGuard. Your ASL3 denylists stay in the Asterisk database untouched.
#   sudo ./uninstall.sh          keep logs and fleet list in /var/lib/blockguard
#   sudo ./uninstall.sh --purge  remove those too
set -u
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
[ -x /usr/local/bin/blockguard-install-hook ] && /usr/local/bin/blockguard-install-hook --remove || true
systemctl disable --now blockguard.service 2>/dev/null
rm -f /etc/systemd/system/blockguard.service; systemctl daemon-reload
if [ -f /etc/apache2/conf-available/blockguard.conf ]; then a2disconf -q blockguard; rm -f /etc/apache2/conf-available/blockguard.conf; systemctl reload apache2; fi
rm -rf /opt/blockguard /usr/local/bin/blockguard /usr/local/bin/blockguard-hit /usr/local/bin/blockguard-install-hook
[ "${1:-}" = "--purge" ] && rm -rf /var/lib/blockguard /etc/blockguard
echo "NX BlockGuard removed. Denylist entries are still in AstDB (asl-menu → node settings)."
