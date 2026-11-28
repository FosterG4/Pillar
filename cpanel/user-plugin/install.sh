#!/bin/sh
#
# Install the Pillar cPanel end-user plugin.
#
# Run as root on the cPanel server:
#   sh install.sh
#
# Idempotent: re-running upgrades the code but never overwrites an existing
# /etc/pillar/user.conf.

set -eu

PLUGIN_DIR=/usr/local/cpanel/base/3rdparty/pillar
DYNAMICUI_DIR=/usr/local/cpanel/base/frontend/jupiter/dynamicui
CONF_DIR=/etc/pillar
CONF_FILE=$CONF_DIR/user.conf

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)

say() { printf '%s\n' "$*"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

# --- preconditions ---------------------------------------------------------

[ "$(id -u)" -eq 0 ] || die "must be run as root"

[ -d /usr/local/cpanel ] || die "this does not look like a cPanel server (/usr/local/cpanel missing)"

[ -f "$SRC_DIR/cpanel/addon_pillar/pillar.cgi" ] || die "pillar.cgi not found next to install.sh"

# --- install the plugin ----------------------------------------------------

say "Installing Pillar user plugin to $PLUGIN_DIR"
mkdir -p "$PLUGIN_DIR/templates"

install -m 0755 "$SRC_DIR/cpanel/addon_pillar/pillar.cgi" "$PLUGIN_DIR/pillar.cgi"
install -m 0644 "$SRC_DIR/cpanel/addon_pillar/PillarUser.pm" "$PLUGIN_DIR/PillarUser.pm"

for tmpl in "$SRC_DIR"/cpanel/addon_pillar/templates/*.tmpl; do
    [ -f "$tmpl" ] || continue
    install -m 0644 "$tmpl" "$PLUGIN_DIR/templates/$(basename "$tmpl")"
done

chown -R root:root "$PLUGIN_DIR"

# --- dynamicui registration ------------------------------------------------

say "Registering the cPanel icon"
mkdir -p "$DYNAMICUI_DIR"
install -m 0644 "$SRC_DIR/dynamicui/pillar.conf" "$DYNAMICUI_DIR/dynamicui_pillar.conf"

# --- configuration ---------------------------------------------------------

mkdir -p "$CONF_DIR"
chmod 0750 "$CONF_DIR"

if [ -f "$CONF_FILE" ]; then
    say "Keeping existing $CONF_FILE"
else
    say "Creating $CONF_FILE"
    install -m 0600 "$SRC_DIR/pillar_user.conf" "$CONF_FILE"
    say ""
    say "  ACTION REQUIRED: set api_token in $CONF_FILE"
    say "  Generate one with:"
    say "    python3 -c \"import secrets; print(secrets.token_urlsafe(32))\""
    say ""
fi

# --- feature list ----------------------------------------------------------

# The dynamicui entry references feature=pillar_security, and cPanel only shows
# the icon to an account whose feature list contains that flag. Printing a
# "go add it in Feature Manager" note is not enough: on a fresh server the flag
# does not exist anywhere, so the icon never appears and the plugin looks
# broken. Add it to the standard lists here.
#
# Feature lists are plain "name=0|1" files in /var/cpanel/features/.
FEATURES_DIR=/var/cpanel/features
FEATURE=pillar_security

if [ -d "$FEATURES_DIR" ]; then
    say "Enabling the $FEATURE feature flag"
    for list in "$FEATURES_DIR/default" "$FEATURES_DIR/disabled"; do
        [ -f "$list" ] || continue
        if grep -q "^${FEATURE}=" "$list"; then
            # Already present: make sure it is enabled.
            if grep -q "^${FEATURE}=1" "$list"; then
                say "  $list already enables $FEATURE"
            else
                sed -i "s/^${FEATURE}=.*/${FEATURE}=1/" "$list"
                say "  enabled $FEATURE in $list"
            fi
        else
            printf '%s=1\n' "$FEATURE" >> "$list"
            say "  added $FEATURE to $list"
        fi
    done
    # Any additional custom lists get it too, so an account is not left without
    # the icon because it was assigned a non-default package.
    for list in "$FEATURES_DIR"/*; do
        [ -f "$list" ] || continue
        case "$(basename "$list")" in
            default|disabled) continue ;;
        esac
        grep -q "^${FEATURE}=" "$list" && continue
        printf '%s=1\n' "$FEATURE" >> "$list"
        say "  added $FEATURE to $(basename "$list")"
    done
else
    say "  NOTE: $FEATURES_DIR not found; the icon needs feature $FEATURE in the account's feature list."
fi


# --- done ------------------------------------------------------------------

say ""
say "Pillar user plugin installed."
say ""
say "Next steps:"
say "  1. Set api_token in $CONF_FILE"
say "  2. Ensure the Pillar agent is running:  systemctl status pillar-api"
say "  3. Log in to cPanel as a user and open 'Pillar Security'"
say ""
