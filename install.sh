#!/usr/bin/env bash
# Ставит/обновляет команду node-tune → /usr/local/bin/node-tune
#
#   sudo bash <(curl -fsSL https://raw.githubusercontent.com/Khalif-abd/node-tune/main/install.sh)
set -Eeuo pipefail

REPO="${NT_REPO:-Khalif-abd/node-tune}"
BRANCH="${NT_BRANCH:-main}"
BIN="${NT_BIN:-/usr/local/bin/node-tune}"

say() { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
die() { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "Запустите от root (sudo)."
command -v curl >/dev/null || die "Нужен curl."

tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

# raw.githubusercontent.com кэширует ветку несколько минут после пуша — берём конкретный коммит
ref="$BRANCH"
sha="$(curl -fsSL --max-time 10 -H 'Accept: application/vnd.github.sha' \
  "https://api.github.com/repos/${REPO}/commits/${BRANCH}" 2>/dev/null || true)"
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] && ref="$sha"

say "Скачиваю ${REPO}@${BRANCH}${sha:+ (${sha:0:7})}..."
curl -fsSL "https://raw.githubusercontent.com/${REPO}/${ref}/node-tune" -o "$tmp/node-tune" \
  || die "Не удалось скачать node-tune."
head -1 "$tmp/node-tune" | grep -q bash || die "Скачалось что-то не то."
bash -n "$tmp/node-tune" || die "Синтаксическая ошибка в node-tune — установка отменена."

install -m 755 "$tmp/node-tune" "$BIN.new.$$" && mv -f "$BIN.new.$$" "$BIN"
say "Установлено: $BIN ($("$BIN" --version))"
say "Посмотреть сервер: node-tune   ·   применить: sudo node-tune apply"
