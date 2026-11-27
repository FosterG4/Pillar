#!/bin/sh
#
# Uninstall the Pillar cPanel end-user plugin.
#
#   sh uninstall.sh            # remove the plugin, keep /etc/pillar/user.conf
#   sh uninstall.sh --purge    # also remove the configuration

set -eu

PLUGIN_DIR=/usr/local/cpanel/base/3rdparty/pillar
DYNAMICUI_FILE=/usr/local/cpanel/base/frontend/jupiter/dynamicui/dynamicui_pillar.conf
CONF_FILE=/etc/pillar/user.conf

PURGE=0
for arg in "$@"; do
    case "$arg" in
        --purge) PURGE=1 ;;
        *) printf 'Unknown option: %s\n' "$arg" >&2; exit 2 ;;
    esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "must be run as root"

if [ -d "$PLUGIN_DIR" ]; then
    say "Removing $PLUGIN_DIR"
    rm -rf "$PLUGIN_DIR"
else
    say "$PLUGIN_DIR not present"
fi

if [ -f "$DYNAMICUI_FILE" ]; then
    say "Removing $DYNAMICUI_FILE"
    rm -f "$DYNAMICUI_FILE"
else
    say "$DYNAMICUI_FILE not present"
fi

if [ "$PURGE" -eq 1 ]; then
    if [ -f "$CONF_FILE" ]; then
        say "Removing $CONF_FILE (--purge)"
        rm -f "$CONF_FILE"
    fi
else
    say "Keeping $CONF_FILE (use --purge to remove it)"
fi

say ""
say "Pillar user plugin uninstalled."
