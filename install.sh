#!/bin/bash
# NX BlockGuard installer for AllStarLink 3 (Debian 12 / Raspberry Pi OS)
#   sudo ./install.sh              full install (agent + dashboard + Apache + knock-log hook)
#   sudo ./install.sh --no-hook    skip editing extensions.conf
#   sudo ./install.sh --no-apache  don't add the /blockguard/ Apache proxy (use :8732 directly)
#
# Remote node that joins your main dashboard in one go:
#   sudo ./install.sh --join http://192.168.35.199:8732 --join-token <MAIN TOKEN> \
#        --name "Weather 1996" --allow-from 192.168.35.199
#   --join URL         main dashboard's agent URL; this server adds itself to its fleet
#   --join-token TOK   main dashboard's token (printed by its installer / blockguard --show-token)
#   --name NAME        label shown in the dashboard (default: hostname)
#   --allow-from CIDR  only accept agent traffic from these addresses (comma-separated)
set -euo pipefail
[ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }
HERE="$(cd "$(dirname "$0")" && pwd)"
HOOK=1; APACHE=1; PORT=8732; JOIN=""; JOIN_TOKEN=""; NAME=""; ALLOW=""
while [ $# -gt 0 ]; do
  case "$1" in
    --no-hook) HOOK=0;;
    --no-apache) APACHE=0;;
    --join) JOIN="$2"; shift;;
    --join-token) JOIN_TOKEN="$2"; shift;;
    --name) NAME="$2"; shift;;
    --allow-from) ALLOW="$2"; shift;;
    *) echo "unknown option: $1"; exit 1;;
  esac; shift
done
if [ -n "$JOIN" ] && [ -z "$JOIN_TOKEN" ]; then echo "--join needs --join-token"; exit 1; fi

c(){ printf '\033[1;31m▸\033[0m %s\n' "$*"; }
command -v python3 >/dev/null || { c "Installing python3"; apt-get update -qq && apt-get install -y -qq python3; }
command -v asterisk >/dev/null || c "warning: asterisk not found — is this an ASL3 node?"

c "Installing files to /opt/blockguard"
install -d -m 755 /opt/blockguard/agent /opt/blockguard/web /etc/blockguard /var/lib/blockguard
install -m 755 "$HERE/agent/blockguard.py" /opt/blockguard/agent/blockguard.py
install -m 644 "$HERE/web/index.html" /opt/blockguard/web/index.html
install -m 755 "$HERE/bin/blockguard-hit" /usr/local/bin/blockguard-hit
install -m 755 "$HERE/bin/blockguard-install-hook" /usr/local/bin/blockguard-install-hook
cat > /usr/local/bin/blockguard <<'EOF'
#!/bin/sh
BLOCKGUARD_CONFIG=/etc/blockguard/config.json exec /usr/bin/python3 /opt/blockguard/agent/blockguard.py "$@"
EOF
chmod 755 /usr/local/bin/blockguard

# knock log must be writable by Asterisk (the dialplan hook runs as the asterisk user)
touch /var/lib/blockguard/hits.jsonl
if id asterisk >/dev/null 2>&1; then chown asterisk:asterisk /var/lib/blockguard/hits.jsonl; fi
chmod 664 /var/lib/blockguard/hits.jsonl

if [ ! -f /etc/blockguard/config.json ]; then
  TOKEN="$(python3 -c 'import secrets;print(secrets.token_urlsafe(24))')"
  printf '{\n  "bind": "0.0.0.0",\n  "port": %s,\n  "token": "%s"\n}\n' "$PORT" "$TOKEN" > /etc/blockguard/config.json
  chmod 600 /etc/blockguard/config.json
fi
# record name / allow_from in the config (keeps everything else)
BG_NAME="$NAME" BG_ALLOW="$ALLOW" python3 - <<'PY'
import json, os
p = "/etc/blockguard/config.json"
c = json.load(open(p))
if os.environ["BG_NAME"]:
    c["server_name"] = os.environ["BG_NAME"]
if os.environ["BG_ALLOW"]:
    c["allow_from"] = [x.strip() for x in os.environ["BG_ALLOW"].split(",") if x.strip()]
json.dump(c, open(p, "w"), indent=2)
PY
TOKEN="$(python3 -c 'import json;print(json.load(open("/etc/blockguard/config.json"))["token"])')"
PORT="$(python3 -c 'import json;print(json.load(open("/etc/blockguard/config.json")).get("port",8732))')"

c "Enabling systemd service"
install -m 644 "$HERE/deploy/blockguard.service" /etc/systemd/system/blockguard.service
systemctl daemon-reload
systemctl enable --now blockguard.service
systemctl restart blockguard.service

# open the agent port if a host firewall is active
open_fw(){
  if command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; then
    c "Opening port $PORT in ufw"
    if [ -n "$ALLOW" ]; then for src in ${ALLOW//,/ }; do ufw allow from "$src" to any port "$PORT" proto tcp >/dev/null; done
    else ufw allow "$PORT/tcp" >/dev/null; fi
  elif command -v firewall-cmd >/dev/null && firewall-cmd --state >/dev/null 2>&1; then
    c "Opening port $PORT in firewalld"
    if [ -n "$ALLOW" ]; then for src in ${ALLOW//,/ }; do
        firewall-cmd -q --permanent --add-rich-rule="rule family=ipv4 source address=$src port port=$PORT protocol=tcp accept"; done
    else firewall-cmd -q --permanent --add-port="$PORT/tcp"; fi
    firewall-cmd -q --reload
  fi
}
open_fw

if [ "$APACHE" = 1 ] && command -v apache2 >/dev/null; then
  c "Adding Apache proxy at /blockguard/"
  a2enmod -q proxy proxy_http >/dev/null
  install -m 644 "$HERE/deploy/apache-blockguard.conf" /etc/apache2/conf-available/blockguard.conf
  a2enconf -q blockguard >/dev/null
  apachectl configtest && systemctl reload apache2
fi

if [ "$HOOK" = 1 ] && [ -f /etc/asterisk/extensions.conf ]; then
  c "Hooking knock logging into extensions.conf (a backup is kept)"
  /usr/local/bin/blockguard-install-hook || c "hook not installed — blocking still works; see README"
fi

IP="$(hostname -I | awk '{print $1}')"
sleep 1
systemctl is-active --quiet blockguard && STATUS="running" || STATUS="NOT running — check: journalctl -u blockguard"
cat <<EOF

  ┌──────────────────────────────────────────────────────────────┐
    NX BlockGuard is $STATUS
    Dashboard : http://$IP/blockguard/   (or http://$IP:$PORT/)
    Agent URL : http://$IP:$PORT        ← use this when adding this
                                           server to another dashboard
    Token     : $TOKEN
  └──────────────────────────────────────────────────────────────┘
  Show the token again any time:  sudo blockguard --show-token
EOF

if [ -n "$JOIN" ]; then
  c "Joining main dashboard at $JOIN"
  if /usr/local/bin/blockguard --join "$JOIN" "$JOIN_TOKEN" ${NAME:+--name "$NAME"}; then
    echo "  ✓ This server now appears under Nodes & servers on the main dashboard."
  else
    echo "  ✕ Join didn't complete. Add it by hand: Nodes & servers → Add remote server,"
    echo "    URL http://$IP:$PORT and the token above."
  fi
fi
