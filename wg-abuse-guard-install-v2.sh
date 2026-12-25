#!/usr/bin/env bash
# WG Abuse Guard - conservative selective protection for WireGuard forwarding.
# Debian/Ubuntu, iptables, systemd, curl, WireGuard tools.
set -Eeuo pipefail

CONFIG="/etc/wg-abuse-guard.conf"
RULE_SCRIPT="/usr/local/sbin/wg-abuse-guard-rules"
ALERT_SCRIPT="/usr/local/sbin/wg-abuse-guard-alerts"
SERVICE_RULES="/etc/systemd/system/wg-abuse-guard-rules.service"
SERVICE_ALERTS="/etc/systemd/system/wg-abuse-guard-alerts.service"

if [[ ${EUID} -ne 0 ]]; then
  echo "Run as root: sudo bash $0"
  exit 1
fi

for bin in wg iptables systemctl journalctl curl; do
  command -v "$bin" >/dev/null || { echo "Missing required command: $bin"; exit 1; }
done

if ! wg show interfaces >/dev/null 2>&1; then
  echo "WireGuard is not available or no interfaces are configured."
  exit 1
fi

echo "WG Abuse Guard installer"
echo "This installs conservative per-source TCP SYN rate limiting."
echo "UDP is monitored only; it is NOT automatically dropped."
echo

while true; do
  read -r -p "Server number/name for Telegram reports (e.g. 1): " SERVER_ID
  SERVER_ID="${SERVER_ID//[[:space:]]/}"
  if [[ -n "$SERVER_ID" && "$SERVER_ID" =~ ^[A-Za-z0-9._-]+$ ]]; then
    break
  fi
  echo "Please enter a non-empty label using only letters, numbers, dot, underscore or dash."
done

read -r -p "Telegram bot token (leave blank to configure later): " TG_TOKEN
read -r -p "Telegram chat ID (leave blank to configure later): " TG_CHAT

install -d -m 0750 /etc/wg-abuse-guard

cat > "$CONFIG" <<EOF
# Keep this file readable only by root.
SERVER_ID="${SERVER_ID}"
TELEGRAM_BOT_TOKEN="${TG_TOKEN}"
TELEGRAM_CHAT_ID="${TG_CHAT}"

# Per-source-IP TCP SYN rate limit. Excess SYN packets are dropped;
# normal traffic and the WireGuard tunnel are not disconnected.
TCP_SYN_RATE="20/second"
TCP_SYN_BURST="60"

# UDP is alert-only to avoid breaking DNS, QUIC, calls, and games.
UDP_ALERT_RATE="100/second"
UDP_ALERT_BURST="200"

# Maximum Telegram alerts per minute from this host.
ALERT_LIMIT="6"
EOF
chmod 600 "$CONFIG"

cat > "$RULE_SCRIPT" <<'RULES'
#!/usr/bin/env bash
set -Eeuo pipefail
source /etc/wg-abuse-guard.conf

CHAIN="WGAG-SELECTIVE"
UDPCHAIN="WGAG-UDP-OBSERVE"

mapfile -t WGIFS < <(wg show interfaces | tr ' ' '\n' | sed '/^$/d')
if [[ ${#WGIFS[@]} -eq 0 ]]; then
  echo "No WireGuard interfaces found" >&2
  exit 1
fi

# Create dedicated chains without flushing unrelated firewall rules.
iptables -w -N "$CHAIN" 2>/dev/null || true
iptables -w -F "$CHAIN"
iptables -w -N "$UDPCHAIN" 2>/dev/null || true
iptables -w -F "$UDPCHAIN"

# Log only a small sample of excessive TCP SYN traffic, then drop only
# excess new SYN packets from that source IP. The rate bucket is per src IP.
iptables -w -A "$CHAIN" -p tcp --syn \
  -m hashlimit --hashlimit-above "$TCP_SYN_RATE" \
  --hashlimit-burst "$TCP_SYN_BURST" \
  --hashlimit-mode srcip --hashlimit-name WGAG_TCP \
  --hashlimit-htable-expire 60000 \
  -m limit --limit 3/min --limit-burst 3 \
  -j LOG --log-prefix "WGAG_TCP_LIMIT "

iptables -w -A "$CHAIN" -p tcp --syn \
  -m hashlimit --hashlimit-above "$TCP_SYN_RATE" \
  --hashlimit-burst "$TCP_SYN_BURST" \
  --hashlimit-mode srcip --hashlimit-name WGAG_TCP \
  --hashlimit-htable-expire 60000 \
  -j DROP

iptables -w -A "$CHAIN" -j RETURN

# UDP is deliberately observe-only in this release. No UDP packets are dropped.
iptables -w -A "$UDPCHAIN" -p udp \
  -m hashlimit --hashlimit-above "$UDP_ALERT_RATE" \
  --hashlimit-burst "$UDP_ALERT_BURST" \
  --hashlimit-mode srcip --hashlimit-name WGAG_UDP \
  --hashlimit-htable-expire 60000 \
  -m limit --limit 3/min --limit-burst 3 \
  -j LOG --log-prefix "WGAG_UDP_OBSERVE "

iptables -w -A "$UDPCHAIN" -j RETURN

for IFACE in "${WGIFS[@]}"; do
  # Remove the previous prototype jump so its older broad threshold cannot
  # continue dropping packets alongside this selective policy.
  while iptables -w -C FORWARD -i "$IFACE" -j WG-ABUSE-GUARD 2>/dev/null; do
    iptables -w -D FORWARD -i "$IFACE" -j WG-ABUSE-GUARD
  done

  # Remove duplicate jumps to these dedicated chains, then add one at the top.
  while iptables -w -C FORWARD -i "$IFACE" -j "$CHAIN" 2>/dev/null; do
    iptables -w -D FORWARD -i "$IFACE" -j "$CHAIN"
  done
  while iptables -w -C FORWARD -i "$IFACE" -j "$UDPCHAIN" 2>/dev/null; do
    iptables -w -D FORWARD -i "$IFACE" -j "$UDPCHAIN"
  done
  iptables -w -I FORWARD 1 -i "$IFACE" -j "$CHAIN"
  iptables -w -I FORWARD 2 -i "$IFACE" -j "$UDPCHAIN"
  echo "Protected/observed interface: $IFACE"
done

echo "WG Abuse Guard selective rules loaded."
RULES
chmod 700 "$RULE_SCRIPT"

cat > "$ALERT_SCRIPT" <<'ALERTS'
#!/usr/bin/env bash
set -Eeuo pipefail
source /etc/wg-abuse-guard.conf

if [[ -z "${TELEGRAM_BOT_TOKEN:-}" || -z "${TELEGRAM_CHAT_ID:-}" ]]; then
  echo "Telegram is not configured; alert watcher will remain idle." >&2
  exit 0
fi

SERVER_ID="${SERVER_ID:-Unknown}"

send_alert() {
  local msg="$1"
  curl -fsS --max-time 10 \
    -X POST "https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage" \
    --data-urlencode "chat_id=${TELEGRAM_CHAT_ID}" \
    --data-urlencode "text=${msg}" >/dev/null || true
}

# Follow kernel messages and send only WGAG events.
# TCP_LIMIT means excess SYN packets were actually dropped (not proof of an attack).
# UDP_OBSERVE means a high UDP rate was noticed; UDP packets were NOT dropped.
journalctl -k -f -n 0 -o cat | while IFS= read -r line; do
  case "$line" in
    *WGAG_TCP_LIMIT*)
      msg=$(printf '🔴 WG Abuse Guard | HIGH PRIORITY\nServer: %s\nEvent: Excess TCP SYN rate; excess SYN packets were dropped.\nNote: This is a rate-limit trigger, not proof of malicious activity.\n\n%s' "$SERVER_ID" "$line")
      send_alert "$msg"
      ;;
    *WGAG_UDP_OBSERVE*)
      msg=$(printf '🟡 WG Abuse Guard | REVIEW\nServer: %s\nEvent: Unusually high UDP rate observed.\nAction: Monitor only; no UDP packets were dropped.\nNote: This may be normal application traffic and needs review.\n\n%s' "$SERVER_ID" "$line")
      send_alert "$msg"
      ;;
  esac
  sleep 10
done
ALERTS
chmod 700 "$ALERT_SCRIPT"

cat > "$SERVICE_RULES" <<'UNIT'
[Unit]
Description=WG Abuse Guard selective firewall rules
After=network-online.target
Wants=network-online.target

[Service]
Type=oneshot
ExecStart=/usr/local/sbin/wg-abuse-guard-rules
RemainAfterExit=yes

[Install]
WantedBy=multi-user.target
UNIT

cat > "$SERVICE_ALERTS" <<'UNIT'
[Unit]
Description=WG Abuse Guard Telegram alerts
After=network-online.target wg-abuse-guard-rules.service
Wants=network-online.target

[Service]
Type=simple
ExecStart=/usr/local/sbin/wg-abuse-guard-alerts
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT

# The old prototype used a 200 SYN / 60 second threshold and can interfere
# with the new selective policy. Disable its service if it exists, but do not
# flush or modify unrelated firewall rules.
if systemctl list-unit-files wg-abuse-guard.service --no-legend 2>/dev/null | grep -q 'wg-abuse-guard.service'; then
  systemctl disable --now wg-abuse-guard.service >/dev/null 2>&1 || true
fi

systemctl daemon-reload
systemctl enable --now wg-abuse-guard-rules.service
systemctl enable --now wg-abuse-guard-alerts.service

echo
echo "Installation completed."
echo "Server label: $SERVER_ID"
echo "TCP: per-source selective rate limiting is active."
echo "UDP: monitor-only; no UDP packets are dropped."
echo "Telegram: $([[ -n "$TG_TOKEN" && -n "$TG_CHAT" ]] && echo configured || echo not configured)"
echo
echo "Check rules: iptables -vnL WGAG-SELECTIVE"
echo "Check UDP observations: iptables -vnL WGAG-UDP-OBSERVE"
echo "Check alerts: journalctl -u wg-abuse-guard-alerts -f"
echo "Edit Telegram/config: nano /etc/wg-abuse-guard.conf"
echo "After editing config: systemctl restart wg-abuse-guard-alerts"
echo
echo "IMPORTANT: This is a conservative first release, not full scan detection."
echo "It does not identify every scan pattern and does not auto-quarantine peers."
