#!/bin/sh
set -eu

project=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
binary=${1:-"$project/target/release/cache-clean"}
config=${XDG_CONFIG_HOME:-"$HOME/.config"}

if [ ! -x "$binary" ]; then
    printf '%s\n' "Build first with cargo build --release --locked, or pass an existing binary." >&2
    exit 1
fi

install -Dm755 -- "$binary" "$HOME/.local/libexec/cache-clean.new"
mv -f -- "$HOME/.local/libexec/cache-clean.new" "$HOME/.local/libexec/cache-clean"
install -Dm755 -- "$project/scripts/cache-clean" "$HOME/.local/bin/cache-clean"
install -Dm644 -- "$project/systemd/cache-clean.service" "$config/systemd/user/cache-clean.service"
install -Dm644 -- "$project/systemd/cache-clean.timer" "$config/systemd/user/cache-clean.timer"
install -Dm644 -- "$project/config/defaults.toml" "$HOME/.local/share/cache-clean/defaults.toml"
if [ ! -e "$config/cache-clean.conf" ]; then
    install -Dm644 -- "$project/config/cache-clean.conf" "$config/cache-clean.conf"
fi
printf '%s\n' 'Installed cache-clean. Reload user units with systemctl --user daemon-reload.'
