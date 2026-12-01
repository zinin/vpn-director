#!/usr/bin/env bats

load '../test_helper'

# install.sh is sourced with --source-only, so main() never runs. The paths it
# writes to are redirected into BATS_TEST_TMPDIR by overriding the globals it
# declares at the top of the file.
load_installer() {
    source "$PROJECT_ROOT/../install.sh" --source-only
    VPD_DIR="$BATS_TEST_TMPDIR/vpn-director"
    INIT_DIR="$BATS_TEST_TMPDIR/init.d"
    # create_directories also mkdirs XRAY_CONFIG_DIR; /opt/etc is not writable here.
    XRAY_CONFIG_DIR="$BATS_TEST_TMPDIR/xray"
    mkdir -p "$VPD_DIR" "$INIT_DIR"
    WEBUI_INIT="$INIT_DIR/S98vpn-director-webui"
    # What download_scripts installs before the LAN facts are needed.
    cp -r "$SCRIPTS_DIR/lib" "$VPD_DIR/lib"
    PLATFORM=merlin
    load_platform_lib
}

# fake_init writes a stand-in init script that records its arguments and exits
# with the given code. $code is expanded now; \$1 is left for the inner script.
fake_init() {
    local code="${1:-0}"
    cat > "$WEBUI_INIT" <<EOF
#!/bin/sh
echo "\$1" >> "$BATS_TEST_TMPDIR/init.calls"
exit $code
EOF
    chmod +x "$WEBUI_INIT"
}

@test "start_webui: does nothing when the webui binary was not installed" {
    load_installer
    fake_init 0

    run start_webui

    assert_success
    [[ ! -f "$BATS_TEST_TMPDIR/init.calls" ]]
}

@test "start_webui: starts the daemon and reports the LAN address" {
    load_installer
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 0

    run start_webui

    assert_success
    assert_output --partial "https://192.168.50.1:8444"
    run cat "$BATS_TEST_TMPDIR/init.calls"
    assert_output "start"
}

@test "start_webui: a failed start is reported without aborting the installer" {
    load_installer
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 1

    run start_webui

    assert_success
    assert_output --partial "Failed to start Web UI"
    # Without the early return the installer would report the failure and then
    # go on to announce a URL for a daemon that is not running.
    refute_output --partial "Web UI started"
}

@test "start_webui: falls back to a default address when nvram has no lan_ipaddr" {
    load_installer
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 0
    # The mock answers "" for anything it does not know; an empty address in the
    # printed URL would be worse than a wrong-but-plausible default.
    NVRAM_NO_LAN_IP=1 run start_webui

    assert_success
    assert_output --partial "https://192.168.1.1:8444"
}

@test "start_webui: uses webui.port from the config when present" {
    load_installer
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 0
    printf '%s\n' '{"webui":{"port":9444}}' > "$VPD_DIR/vpn-director.json"

    run start_webui

    assert_success
    assert_output --partial "https://192.168.50.1:9444"
}

@test "start_webui: records the LAN URL in WEBUI_URL for print_next_steps" {
    load_installer
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 0

    # Deliberately not `run`: it forks a subshell, so an assignment to the
    # global would be lost and print_next_steps would take the wrong branch.
    start_webui

    assert_equal "$WEBUI_URL" "https://192.168.50.1:8444"
}

@test "setup_webui_config: copies the template when vpn-director.json is missing" {
    load_installer
    printf '%s\n' '{"webui":{"port":8444}}' > "$VPD_DIR/vpn-director.json.template"

    run setup_webui_config

    assert_success
    assert_output --partial "Created"
    [ -f "$VPD_DIR/vpn-director.json" ]
    run stat -c %a "$VPD_DIR/vpn-director.json"
    assert_output "600"
}

@test "setup_webui_config: does nothing when neither json nor template exist" {
    load_installer

    run setup_webui_config

    assert_success
    [ ! -f "$VPD_DIR/vpn-director.json" ]
}

# ============================================================================
# files.manifest parsing
# ============================================================================

write_manifest() {
    cat > "$BATS_TEST_TMPDIR/files.manifest" <<'EOF'
# comment line
common   router/opt/vpn-director/vpn-director.sh

merlin   router/jffs/scripts/firewall-start
keenetic router/opt/etc/ndm/netfilter.d/50-vpn-director.sh
common   router/opt/etc/xray/config.json.template
EOF
}

@test "manifest_files: prints common and platform paths in manifest order" {
    load_installer
    write_manifest
    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" merlin
    assert_success
    assert_line --index 0 "router/opt/vpn-director/vpn-director.sh"
    assert_line --index 1 "router/jffs/scripts/firewall-start"
    assert_line --index 2 "router/opt/etc/xray/config.json.template"
    refute_output --partial "netfilter.d"
}

@test "manifest_files: selects the other platform's files with its tag" {
    load_installer
    write_manifest
    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" keenetic
    assert_success
    assert_line --index 1 "router/opt/etc/ndm/netfilter.d/50-vpn-director.sh"
    refute_output --partial "firewall-start"
}

@test "manifest_is_executable: scripts and init files are executable" {
    load_installer
    run manifest_is_executable "router/opt/vpn-director/lib/common.sh"
    assert_success
    run manifest_is_executable "router/opt/etc/init.d/S99vpn-director"
    assert_success
    run manifest_is_executable "router/jffs/scripts/wan-event"
    assert_success
}

@test "manifest_is_executable: templates, json and the manifest are data" {
    load_installer
    run manifest_is_executable "router/opt/vpn-director/vpn-director.json.template"
    assert_failure
    run manifest_is_executable "router/opt/etc/xray/config.json.template"
    assert_failure
    run manifest_is_executable "router/opt/vpn-director/data/servers.json"
    assert_failure
    run manifest_is_executable "router/files.manifest"
    assert_failure
}

# fake_curl serves "$REPO_URL/<path>" from $BATS_TEST_TMPDIR/repo/<path>.
# install.sh calls: curl -fsSL "$url" -o "$target"
fake_curl() {
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/curl" <<EOF
#!/bin/bash
out=""; url=""
while [[ \$# -gt 0 ]]; do
    case "\$1" in
        -o) out="\$2"; shift 2 ;;
        -*) shift ;;
        *)  url="\$1"; shift ;;
    esac
done
src="$BATS_TEST_TMPDIR/repo/\${url#*/refs/tags/v1.0.0/}"
[[ -f "\$src" ]] || exit 22
cp "\$src" "\$out"
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/curl"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

@test "download_scripts: installs the manifest's common and platform files under INSTALL_ROOT" {
    load_installer
    fake_curl
    local repo="$BATS_TEST_TMPDIR/repo/router"
    mkdir -p "$repo/opt/vpn-director/lib" "$repo/jffs/scripts" "$repo/opt/etc/ndm/netfilter.d"
    cat > "$BATS_TEST_TMPDIR/repo/router/files.manifest" <<'EOF'
common   router/opt/vpn-director/lib/common.sh
common   router/opt/vpn-director/vpn-director.json.template
merlin   router/jffs/scripts/firewall-start
keenetic router/opt/etc/ndm/netfilter.d/50-vpn-director.sh
EOF
    echo "lib" > "$repo/opt/vpn-director/lib/common.sh"
    echo "{}" > "$repo/opt/vpn-director/vpn-director.json.template"
    echo "hook" > "$repo/jffs/scripts/firewall-start"
    echo "ndm" > "$repo/opt/etc/ndm/netfilter.d/50-vpn-director.sh"

    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"

    run download_scripts
    assert_success
    [ -x "$INSTALL_ROOT/opt/vpn-director/lib/common.sh" ]
    [ -f "$INSTALL_ROOT/opt/vpn-director/vpn-director.json.template" ]
    [ ! -x "$INSTALL_ROOT/opt/vpn-director/vpn-director.json.template" ]
    [ -x "$INSTALL_ROOT/jffs/scripts/firewall-start" ]
    [ ! -e "$INSTALL_ROOT/opt/etc/ndm/netfilter.d/50-vpn-director.sh" ]
}

@test "download_scripts: fails when the manifest cannot be downloaded" {
    load_installer
    fake_curl
    mkdir -p "$BATS_TEST_TMPDIR/repo/router"
    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    run download_scripts
    assert_failure
    assert_output --partial "files.manifest"
}

@test "manifest_files: keeps a last line that has no trailing newline" {
    load_installer
    # The manifest arrives over the network, and the Go parser reads an
    # unterminated last line; a `read` loop that drops it would make the two
    # disagree about what a release ships.
    printf 'common   router/opt/vpn-director/lib/common.sh\nmerlin   router/jffs/scripts/wan-event' \
        > "$BATS_TEST_TMPDIR/files.manifest"

    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" merlin

    assert_success
    assert_line --index 0 "router/opt/vpn-director/lib/common.sh"
    # Not --index 1: bats-assert reads the array unguarded, so a missing line
    # crashes it under `set -u` instead of reporting the diff. Ordering is
    # covered by "prints common and platform paths in manifest order".
    assert_line "router/jffs/scripts/wan-event"
}

@test "manifest_files: an unknown tag fails and names the offending line" {
    load_installer
    cat > "$BATS_TEST_TMPDIR/files.manifest" <<'EOF'
common   router/opt/vpn-director/lib/common.sh
comon    router/opt/vpn-director/lib/tunnel.sh
EOF

    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" merlin

    # Silently skipping the typo would drop tunnel.sh from every install, and
    # no "entry exists in the repo" check can see it: the path is fine.
    assert_failure
    assert_output --partial "line 2"
    assert_output --partial "comon"
    assert_output --partial "router/opt/vpn-director/lib/tunnel.sh"
}

@test "manifest_files: an invalid path fails and names the offending line" {
    load_installer
    cat > "$BATS_TEST_TMPDIR/files.manifest" <<'EOF'
common   router/opt/vpn-director/lib/common.sh
common   router/opt/../../etc/passwd
EOF

    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" merlin

    # The path is pasted into "${INSTALL_ROOT}/${file#router/}", so a traversal
    # would install outside the root. The Go parser refuses the same shapes.
    assert_failure
    assert_output --partial "line 2"
    assert_output --partial "router/opt/../../etc/passwd"

    printf 'common   /etc/passwd\n' > "$BATS_TEST_TMPDIR/files.manifest"

    run manifest_files "$BATS_TEST_TMPDIR/files.manifest" merlin

    assert_failure
    assert_output --partial "/etc/passwd"
}

@test "download_scripts: a misspelled tag aborts before installing anything" {
    load_installer
    fake_curl
    local repo="$BATS_TEST_TMPDIR/repo/router"
    mkdir -p "$repo/opt/vpn-director/lib"
    cat > "$repo/files.manifest" <<'EOF'
common   router/opt/vpn-director/lib/common.sh
comon    router/opt/vpn-director/lib/tunnel.sh
EOF
    echo "lib" > "$repo/opt/vpn-director/lib/common.sh"
    echo "tunnel" > "$repo/opt/vpn-director/lib/tunnel.sh"

    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"

    run download_scripts

    assert_failure
    assert_output --partial "comon"
    # The good entry is listed first, so a parser that gave up mid-loop would
    # have written it already and left a half-installed router.
    [ ! -e "$INSTALL_ROOT/opt/vpn-director/lib/common.sh" ]
}

@test "download_scripts: fails when the manifest selects no file for the platform" {
    load_installer
    fake_curl
    mkdir -p "$BATS_TEST_TMPDIR/repo/router"
    cat > "$BATS_TEST_TMPDIR/repo/router/files.manifest" <<'EOF'
# a manifest with nothing for this platform
keenetic router/opt/etc/ndm/netfilter.d/50-vpn-director.sh
EOF
    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"

    run download_scripts

    # Reporting success after installing nothing would send the installer on to
    # setup_webui_config and start_webui on top of absent scripts.
    assert_failure
    assert_output --partial "no file for platform merlin"
    refute_output --partial "Installed"
}

# ============================================================================
# Platform detection and the Keenetic prerequisites
# ============================================================================

@test "detect_platform: keenetic, merlin, or a refusal" {
    load_installer
    local root="$BATS_TEST_TMPDIR/root"
    mkdir -p "$root/opt/etc/ndm" "$root/bin"
    printf '#!/bin/sh\n' > "$root/bin/ndmc"
    chmod +x "$root/bin/ndmc"
    VPD_PROBE_ROOT="$root" detect_platform
    assert_equal "$PLATFORM" keenetic

    root="$BATS_TEST_TMPDIR/root2"
    mkdir -p "$root/jffs" "$root/bin"
    printf '#!/bin/sh\n' > "$root/bin/nvram"
    chmod +x "$root/bin/nvram"
    VPD_PROBE_ROOT="$root" detect_platform
    assert_equal "$PLATFORM" merlin

    mkdir -p "$BATS_TEST_TMPDIR/empty"
    VPD_PROBE_ROOT="$BATS_TEST_TMPDIR/empty" run detect_platform
    assert_failure
    assert_output --partial "Unsupported platform"
}

# fake_opkg <installed...> answers "opkg status <pkg>" for the named packages
# and records every "opkg install".
fake_opkg() {
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/opkg" <<EOF
#!/bin/bash
installed=" $* "
case "\$1" in
    status)  [[ "\$installed" == *" \$2 "* ]] && echo "Status: install user installed"; exit 0 ;;
    update)  exit 0 ;;
    install) shift; echo "install \$*" >> "$BATS_TEST_TMPDIR/opkg.log"; exit 0 ;;
esac
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/opkg"
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
}

@test "check_keenetic_prerequisites: refuses without the TPROXY kernel module and names the component" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    run check_keenetic_prerequisites
    assert_failure
    assert_output --partial "xt_TPROXY.ko not found"
    assert_output --partial "Kernel modules for Netfilter"
}

@test "check_keenetic_prerequisites: passes when the module and every package are there" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    : > "$VPD_MODULES_DIR/xt_TPROXY.ko"
    fake_opkg $KEENETIC_PACKAGES
    run check_keenetic_prerequisites
    assert_success
    assert_output --partial "Required Entware packages are installed"
}

@test "check_keenetic_prerequisites: without a terminal it prints the opkg command and exits 1" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    : > "$VPD_MODULES_DIR/xt_TPROXY.ko"
    fake_opkg bash curl jq iptables ipset ip-full
    INSTALL_TTY="$BATS_TEST_TMPDIR/no-tty" run check_keenetic_prerequisites
    assert_failure
    assert_output --partial "opkg update && opkg install flock coreutils-nohup"
    assert_output --partial " xray"
    [ ! -e "$BATS_TEST_TMPDIR/opkg.log" ]
}

@test "check_keenetic_prerequisites: a terminal that yields no answer prints the opkg command and exits 1" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    : > "$VPD_MODULES_DIR/xt_TPROXY.ko"
    fake_opkg bash curl jq iptables ipset ip-full
    : > "$BATS_TEST_TMPDIR/silent-tty"       # a read that yields nothing must refuse, not default to yes
    INSTALL_TTY="$BATS_TEST_TMPDIR/silent-tty" run check_keenetic_prerequisites
    assert_failure
    assert_output --partial "opkg update && opkg install"
    [ ! -e "$BATS_TEST_TMPDIR/opkg.log" ]
}

@test "check_keenetic_prerequisites: on a terminal installs the missing packages after a yes" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    : > "$VPD_MODULES_DIR/xt_TPROXY.ko"
    fake_opkg bash curl jq iptables ipset ip-full flock coreutils-nohup coreutils-base64 coreutils-sha256sum gawk procps-ng-pgrep procps-ng-pkill procps-ng-ps openssl-util
    printf '\n' > "$BATS_TEST_TMPDIR/tty"   # Enter = the default, yes
    INSTALL_TTY="$BATS_TEST_TMPDIR/tty" run check_keenetic_prerequisites
    assert_success
    run cat "$BATS_TEST_TMPDIR/opkg.log"
    assert_output "install cron xray"
}

@test "check_keenetic_prerequisites: a no on the terminal prints the command and exits 1" {
    load_installer
    export VPD_MODULES_DIR="$BATS_TEST_TMPDIR/modules"
    mkdir -p "$VPD_MODULES_DIR"
    : > "$VPD_MODULES_DIR/xt_TPROXY.ko"
    fake_opkg bash
    printf 'n\n' > "$BATS_TEST_TMPDIR/tty"
    INSTALL_TTY="$BATS_TEST_TMPDIR/tty" run check_keenetic_prerequisites
    assert_failure
    assert_output --partial "opkg update && opkg install"
    [ ! -e "$BATS_TEST_TMPDIR/opkg.log" ]
}

@test "release_arch: aarch64, armv7l and mips map to release asset suffixes" {
    load_installer
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    for m in aarch64 armv7l mips x86_64; do
        printf '#!/bin/bash\necho %s\n' "$m" > "$BATS_TEST_TMPDIR/bin/uname"
        chmod +x "$BATS_TEST_TMPDIR/bin/uname"
        PATH="$BATS_TEST_TMPDIR/bin:$PATH" run release_arch
        case "$m" in
            aarch64) assert_output arm64 ;;
            armv7l)  assert_output arm ;;
            mips)    assert_output mipsle ;;
            x86_64)  assert_failure; refute_output ;;
        esac
    done
}

@test "create_directories: hook directories per platform, under INSTALL_ROOT" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    PLATFORM=merlin run create_directories
    assert_success
    [ -d "$INSTALL_ROOT/jffs/scripts" ]
    [ ! -d "$INSTALL_ROOT/opt/etc/ndm" ]

    INSTALL_ROOT="$BATS_TEST_TMPDIR/root2"
    PLATFORM=keenetic run create_directories
    assert_success
    [ -d "$INSTALL_ROOT/opt/etc/ndm/netfilter.d" ]
    [ -d "$INSTALL_ROOT/opt/etc/ndm/wan.d" ]
    [ -d "$INSTALL_ROOT/opt/etc/ndm/iflayerchanged.d" ]
    [ ! -d "$INSTALL_ROOT/opt/etc/ndm/ifstatechanged.d" ]
    [ -d "$INSTALL_ROOT/opt/etc/cron.d" ]
    [ ! -d "$INSTALL_ROOT/jffs" ]
}

@test "lan_ip and lan_hostname: from the installed platform library, with defaults" {
    load_installer
    PLATFORM=merlin
    load_platform_lib
    run lan_ip
    assert_output "192.168.50.1"
    run lan_hostname
    assert_output "RT-AX88U-1234"
    NVRAM_NO_LAN_IP=1 run lan_ip
    assert_output "192.168.1.1"
}

@test "print_next_steps: names the login per platform" {
    load_installer
    RELEASE_TAG=v1.0.0
    WEBUI_URL="https://192.168.1.1:8444"
    PLATFORM=keenetic run print_next_steps
    assert_output --partial "root"
    assert_output --partial "Entware password"
    PLATFORM=merlin run print_next_steps
    assert_output --partial "router admin username and password"
}

# fake_watchd_init writes a stand-in for the monitor's init script that records
# its arguments and exits with the given code.
fake_watchd_init() {
    local code="${1:-0}"
    cat > "$INIT_DIR/S98vpn-director-watchd" <<EOF2
#!/bin/sh
echo "\$1" >> "$BATS_TEST_TMPDIR/watchd.calls"
exit $code
EOF2
    chmod +x "$INIT_DIR/S98vpn-director-watchd"
}

@test "start_watchd: does nothing when the monitor binary was not installed" {
    load_installer
    fake_watchd_init 0

    run start_watchd

    assert_success
    [[ ! -f "$BATS_TEST_TMPDIR/watchd.calls" ]]
}

@test "start_watchd: starts the monitor" {
    load_installer
    touch "$VPD_DIR/vpn-director-watchd"
    chmod +x "$VPD_DIR/vpn-director-watchd"
    fake_watchd_init 0

    run start_watchd

    assert_success
    assert_output --partial "Server monitor started"
    run cat "$BATS_TEST_TMPDIR/watchd.calls"
    assert_output "start"
}

@test "start_watchd: a failed start is reported without aborting the installer" {
    load_installer
    touch "$VPD_DIR/vpn-director-watchd"
    chmod +x "$VPD_DIR/vpn-director-watchd"
    fake_watchd_init 1

    run start_watchd

    assert_success
    assert_output --partial "Failed to start the server monitor"
}

@test "start_watchd: skips a missing or non-executable init script" {
    load_installer
    touch "$VPD_DIR/vpn-director-watchd"
    chmod +x "$VPD_DIR/vpn-director-watchd"

    run start_watchd
    assert_success
    assert_output --partial "Server monitor init script not found, skipping start"
    refute_output --partial "Server monitor started"

    fake_watchd_init 0
    chmod -x "$INIT_DIR/S98vpn-director-watchd"
    run start_watchd
    assert_success
    assert_output --partial "Server monitor init script not found, skipping start"
    [[ ! -f "$BATS_TEST_TMPDIR/watchd.calls" ]]
}

# All download and process commands are sandbox stubs, including the fallback
# killall; the liveness marker never represents a real process.
watchd_download_sandbox() {
    RELEASE_ASSET_URL="https://releases.example/v1.0.0"
    export WATCHD_ARCH=aarch64 WATCHD_DOWNLOAD_EXIT=0 WATCHD_STOP_EXIT=0 WATCHD_STOP_SURVIVES=0
    mkdir -p "$BATS_TEST_TMPDIR/bin"
    cat > "$BATS_TEST_TMPDIR/bin/curl" <<'EOF'
#!/bin/bash
out=""; url=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        -o) out="$2"; shift 2 ;;
        -*) shift ;;
        *) url="$1"; shift ;;
    esac
done
[[ $url == https://releases.example/v1.0.0/vpn-director-watchd-* ]] || exit 99
[[ $out == "$BATS_TEST_TMPDIR/vpn-director/vpn-director-watchd.tmp" ]] || exit 99
printf '%s\n' "$url" > "$BATS_TEST_TMPDIR/watchd.url"
printf 'curl\n' >> "$BATS_TEST_TMPDIR/watchd.events"
printf 'new monitor\n' > "$out"
exit "$WATCHD_DOWNLOAD_EXIT"
EOF
    cat > "$BATS_TEST_TMPDIR/bin/uname" <<'EOF'
#!/bin/sh
[ "$1" = -m ] || exit 99
printf '%s\n' "$WATCHD_ARCH"
EOF
    cat > "$BATS_TEST_TMPDIR/bin/pidof" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = vpn-director-watchd ] || exit 99
if [ -f "$BATS_TEST_TMPDIR/watchd.running" ]; then
    printf 'pidof:alive\n' >> "$BATS_TEST_TMPDIR/watchd.events"
    printf '12345\n'
    exit 0
fi
printf 'pidof:gone\n' >> "$BATS_TEST_TMPDIR/watchd.events"
exit 1
EOF
    cat > "$BATS_TEST_TMPDIR/bin/killall" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = vpn-director-watchd ] || exit 99
printf 'stop:killall\n' >> "$BATS_TEST_TMPDIR/watchd.events"
if [ "$WATCHD_STOP_SURVIVES" = 0 ]; then
    rm -f "$BATS_TEST_TMPDIR/watchd.running"
fi
exit "$WATCHD_STOP_EXIT"
EOF
    cat > "$BATS_TEST_TMPDIR/bin/sleep" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = 1 ] || exit 99
printf 'sleep:1\n' >> "$BATS_TEST_TMPDIR/watchd.events"
EOF
    chmod +x "$BATS_TEST_TMPDIR/bin/"{curl,uname,pidof,killall,sleep}
    export PATH="$BATS_TEST_TMPDIR/bin:$PATH"
    hash -r
    local file
    for file in telegram-bot webui vpn-director.json watchd.unrelated.tmp; do
        printf 'unrelated %s\n' "$file" > "$VPD_DIR/$file"
    done
}

fake_watchd_stop_init() {
    cat > "$INIT_DIR/S98vpn-director-watchd" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] && [ "$1" = stop ] || exit 99
printf 'stop:init\n' >> "$BATS_TEST_TMPDIR/watchd.events"
if [ "$WATCHD_STOP_SURVIVES" = 0 ]; then
    rm -f "$BATS_TEST_TMPDIR/watchd.running"
fi
exit "$WATCHD_STOP_EXIT"
EOF
    chmod +x "$INIT_DIR/S98vpn-director-watchd"
}

old_watchd_binary() {
    printf 'old monitor\n' > "$VPD_DIR/vpn-director-watchd"
    chmod 711 "$VPD_DIR/vpn-director-watchd"
    touch "$BATS_TEST_TMPDIR/watchd.running"
}

assert_watchd_preserved() {
    assert_success
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "old monitor"
    assert_output --partial "Warning: Failed to stop the server monitor"
    refute_output --partial "Installed the server monitor"
    [[ -f "$BATS_TEST_TMPDIR/watchd.running" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$VPD_DIR/vpn-director-watchd")" "$old_identity"
    local file
    for file in telegram-bot webui vpn-director.json watchd.unrelated.tmp; do
        assert_equal "$(cat "$VPD_DIR/$file")" "unrelated $file"
    done
}

@test "download_watchd: installs the correct optional asset for every supported architecture" {
    load_installer
    watchd_download_sandbox
    local spec arch suffix
    for spec in "aarch64 arm64" "armv7l arm" "mips mipsle"; do
        read -r arch suffix <<< "$spec"
        export WATCHD_ARCH="$arch"
        run download_watchd
        assert_success
        assert_output --partial "Installed the server monitor"
        assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.url")" "$RELEASE_ASSET_URL/vpn-director-watchd-$suffix"
        assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "new monitor"
        [[ -x "$VPD_DIR/vpn-director-watchd" ]]
        [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    done
    run cat "$BATS_TEST_TMPDIR/watchd.events"
    refute_output --partial "stop:"
}

@test "download_watchd: an unsupported architecture skips download and preserves a running monitor" {
    load_installer
    watchd_download_sandbox
    old_watchd_binary
    export WATCHD_ARCH=x86_64

    run download_watchd

    assert_success
    assert_output --partial "Architecture x86_64 not supported for the server monitor (optional component)"
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "old monitor"
    [[ -f "$BATS_TEST_TMPDIR/watchd.running" ]]
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.events" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
}

@test "download_watchd: a partial failed download is optional and never stops an old monitor" {
    load_installer
    watchd_download_sandbox
    export WATCHD_DOWNLOAD_EXIT=22

    run download_watchd
    assert_success
    assert_output --partial "Warning: Failed to download the server monitor (optional component)"
    [[ ! -e "$VPD_DIR/vpn-director-watchd" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]

    old_watchd_binary
    fake_watchd_stop_init
    run download_watchd
    assert_success
    assert_output --partial "Warning: Failed to download the server monitor (optional component)"
    refute_output --partial "Installed the server monitor"
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "old monitor"
    [[ -f "$BATS_TEST_TMPDIR/watchd.running" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.events")" $'curl\ncurl'
}

@test "download_watchd: stops a running monitor through its init script before replacement" {
    load_installer
    watchd_download_sandbox
    old_watchd_binary
    fake_watchd_stop_init

    run download_watchd

    assert_success
    assert_output --partial "Installed the server monitor"
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "new monitor"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    run cat "$BATS_TEST_TMPDIR/watchd.events"
    assert_output --partial $'curl\npidof:alive\nstop:init\nsleep:1'
    refute_output --partial "stop:killall"
}

@test "download_watchd: a failed init stop may replace the binary when the process is gone" {
    load_installer
    watchd_download_sandbox
    old_watchd_binary
    fake_watchd_stop_init
    export WATCHD_STOP_EXIT=1

    run download_watchd

    assert_success
    assert_output --partial "Installed the server monitor"
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "new monitor"
    [[ -x "$VPD_DIR/vpn-director-watchd" ]]
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
}

@test "download_watchd: preserves the old binary while the monitor survives either init stop result" {
    load_installer
    watchd_download_sandbox
    old_watchd_binary
    fake_watchd_stop_init
    export WATCHD_STOP_SURVIVES=1
    local old_identity code
    old_identity="$(stat -c '%d:%i:%s:%a:%Y' "$VPD_DIR/vpn-director-watchd")"
    for code in 1 0; do
        export WATCHD_STOP_EXIT="$code"
        run download_watchd
        assert_watchd_preserved
        run cat "$BATS_TEST_TMPDIR/watchd.events"
        assert_output --partial "stop:init"
        refute_output --partial "stop:killall"
    done
}

@test "download_watchd: uses killall when init is missing or non-executable and accepts a gone process" {
    load_installer
    watchd_download_sandbox
    local code
    for code in 0 1; do
        old_watchd_binary
        export WATCHD_STOP_EXIT="$code"
        if [[ $code == 1 ]]; then
            fake_watchd_stop_init
            chmod -x "$INIT_DIR/S98vpn-director-watchd"
        fi
        run download_watchd
        assert_success
        assert_output --partial "Installed the server monitor"
        assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "new monitor"
        [[ ! -e "$BATS_TEST_TMPDIR/watchd.running" ]]
        [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    done
    run cat "$BATS_TEST_TMPDIR/watchd.events"
    assert_output --partial $'curl\npidof:alive\nstop:killall\nsleep:1'
    refute_output --partial "stop:init"
}

@test "download_watchd: preserves the old binary while the monitor survives either killall result" {
    load_installer
    watchd_download_sandbox
    old_watchd_binary
    export WATCHD_STOP_SURVIVES=1
    local old_identity code
    old_identity="$(stat -c '%d:%i:%s:%a:%Y' "$VPD_DIR/vpn-director-watchd")"
    for code in 1 0; do
        export WATCHD_STOP_EXIT="$code"
        run download_watchd
        assert_watchd_preserved
        run cat "$BATS_TEST_TMPDIR/watchd.events"
        assert_output --partial "stop:killall"
        refute_output --partial "stop:init"
    done
}

# Bats run suppresses errexit in shell functions; a fresh Bash keeps it active.
watchd_install_failure_case() {
    local failed_operation="$1" invocation="$2" old_identity protected_identity expected_events
    watchd_download_sandbox
    old_watchd_binary
    old_identity="$(stat -c '%d:%i:%s:%a:%Y' "$VPD_DIR/vpn-director-watchd")"
    cat > "$INIT_DIR/S98vpn-director-watchd" <<'EOF'
#!/bin/sh
[ "$#" = 1 ] || exit 99
printf 'init:%s\n' "$1" >> "$BATS_TEST_TMPDIR/watchd.events"
case "$1" in
    stop) rm -f "$BATS_TEST_TMPDIR/watchd.running" ;;
    start|restart) touch "$BATS_TEST_TMPDIR/watchd.running" ;;
    *) exit 99 ;;
esac
EOF
    chmod +x "$INIT_DIR/S98vpn-director-watchd"
    protected_identity="$(stat -c '%d:%i:%s:%a:%Y' "$INIT_DIR/S98vpn-director-watchd" \
        "$VPD_DIR/"{telegram-bot,webui,vpn-director.json,watchd.unrelated.tmp})"

    run bash -e -c '
        source "$1" --source-only
        VPD_DIR="$2"
        INIT_DIR="$3"
        RELEASE_ASSET_URL="$4"
        failed_operation="$5"
        mv() {
            printf "%s\n" "$@" > "$BATS_TEST_TMPDIR/watchd.mv.calls"
            printf "mv\n" >> "$BATS_TEST_TMPDIR/watchd.events"
            [[ $# == 2 && $1 == "$VPD_DIR/vpn-director-watchd.tmp" &&
                $2 == "$VPD_DIR/vpn-director-watchd" ]] || return 99
            [[ $failed_operation != mv ]] || return 1
            command mv "$@"
        }
        chmod() {
            printf "%s\n" "$@" > "$BATS_TEST_TMPDIR/watchd.chmod.calls"
            printf "chmod\n" >> "$BATS_TEST_TMPDIR/watchd.events"
            [[ $# == 2 && $1 == +x && $2 == "$VPD_DIR/vpn-director-watchd" ]] || return 99
            [[ $failed_operation != chmod ]] || return 1
            command chmod "$@"
        }
        rm() {
            local path
            for path in "$@"; do
                case "$path" in -*) continue ;; esac
                printf "%s\n" "$path" >> "$BATS_TEST_TMPDIR/watchd.rm.calls"
                [[ $path == "$BATS_TEST_TMPDIR/"* && $path != *"/../"* ]] || return 99
            done
            command rm "$@"
        }
        case "$6" in
            errexit) download_watchd ;;
            conditional)
                if download_watchd; then
                    :
                else
                    exit 90
                fi
                ;;
            *) exit 99 ;;
        esac
        printf "installer continued\n"
    ' bash "$PROJECT_ROOT/../install.sh" "$VPD_DIR" "$INIT_DIR" "$RELEASE_ASSET_URL" \
        "$failed_operation" "$invocation"

    assert_success
    assert_output --partial "installer continued"
    case "$failed_operation" in
        mv)
            assert_output --partial "Warning: Failed to move the server monitor binary (optional component)"
            assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "old monitor"
            assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$VPD_DIR/vpn-director-watchd")" "$old_identity"
            [[ ! -e "$BATS_TEST_TMPDIR/watchd.chmod.calls" ]]
            assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.rm.calls")" "$VPD_DIR/vpn-director-watchd.tmp"
            ;;
        chmod)
            assert_output --partial "Warning: Failed to make the server monitor executable (optional component)"
            assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "new monitor"
            [[ ! -x "$VPD_DIR/vpn-director-watchd" ]]
            assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.chmod.calls")" $'+x\n'"$VPD_DIR/vpn-director-watchd"
            [[ ! -e "$BATS_TEST_TMPDIR/watchd.rm.calls" ]]
            ;;
    esac
    assert_watchd_repair_hint
    refute_output --partial "Installed the server monitor"
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    [[ ! -f "$BATS_TEST_TMPDIR/watchd.running" ]]
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.mv.calls")" \
        "$VPD_DIR/vpn-director-watchd.tmp"$'\n'"$VPD_DIR/vpn-director-watchd"
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "$INIT_DIR/S98vpn-director-watchd" \
        "$VPD_DIR/"{telegram-bot,webui,vpn-director.json,watchd.unrelated.tmp})" "$protected_identity"
    local file
    for file in telegram-bot webui vpn-director.json watchd.unrelated.tmp; do
        assert_equal "$(cat "$VPD_DIR/$file")" "unrelated $file"
    done
    expected_events=$'curl\npidof:alive\ninit:stop\nsleep:1\npidof:gone\nmv'
    if [[ $failed_operation == chmod ]]; then
        expected_events+=$'\nchmod'
    fi
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.events")" "$expected_events"
}

@test "download_watchd: a failed mv is optional under real errexit and preserves the installed binary" {
    load_installer
    watchd_install_failure_case mv errexit
}

@test "download_watchd: a failed mv is optional for a conditional caller and preserves the installed binary" {
    load_installer
    watchd_install_failure_case mv conditional
}

@test "download_watchd: a failed chmod is optional under real errexit and keeps the moved binary" {
    load_installer
    watchd_install_failure_case chmod errexit
}

@test "download_watchd: a failed chmod is optional for a conditional caller and keeps the moved binary" {
    load_installer
    watchd_install_failure_case chmod conditional
}

# Missing automation must name both the lost function and a recovery action.
assert_watchd_repair_hint() {
    assert_output --partial "automatic failover"
    assert_output --regexp '[Uu]navailable'
    assert_output --regexp '[Rr]einstall|[Rr]epair|[Rr]estore'
}

# Installed files do not establish whether an older daemon is still running.
assert_watchd_partial_start_context() {
    assert_output --partial "automatic failover"
    assert_output --regexp '[Cc]annot start|[Uu]nable to start'
    assert_output --regexp '[Rr]untime state is unconfirmed|[Ww]atchd is (already |still )?running'
    assert_output --regexp '[Rr]einstall|[Rr]epair|[Rr]estore'
    refute_output --regexp '[Mm]onitoring and automatic failover are unavailable'
}

watchd_start_alive_sandbox() {
    watchd_download_sandbox
    old_watchd_binary
    printf 'first-owner-12345\n' > "$BATS_TEST_TMPDIR/watchd.running"
    fake_watchd_init 0
    printf '%s\n' '{"xray":{"clients":["192.168.1.8"]},"monitor":{"enabled":true}}' > "$VPD_DIR/vpn-director.json"
    cat > "$VPD_DIR/vpn-director-watchd" <<'EOF'
#!/bin/sh
printf 'daemon spawn\n' >> "$BATS_TEST_TMPDIR/watchd-start.effects"
exit 99
EOF
    chmod 711 "$VPD_DIR/vpn-director-watchd"
    local file command
    for file in xray.running xray.ready stopped failover_ready routes.state; do
        printf 'preserve %s\n' "$file" > "$BATS_TEST_TMPDIR/$file"
        chmod 600 "$BATS_TEST_TMPDIR/$file"
    done
    for command in nohup pkill ip iptables ip6tables ipset; do
        cat > "$BATS_TEST_TMPDIR/bin/$command" <<'EOF'
#!/bin/sh
printf 'unexpected %s %s\n' "$0" "$*" >> "$BATS_TEST_TMPDIR/watchd-start.effects"
exit 99
EOF
        chmod +x "$BATS_TEST_TMPDIR/bin/$command"
    done
}

watchd_start_alive_case() {
    local component="$1" state="$2" failed_path
    watchd_start_alive_sandbox
    case "$component" in
        binary) failed_path="$VPD_DIR/vpn-director-watchd" ;;
        init) failed_path="$INIT_DIR/S98vpn-director-watchd" ;;
        *) return 99 ;;
    esac
    case "$state" in
        missing) rm "$failed_path" ;;
        non-executable) chmod 600 "$failed_path" ;;
        *) return 99 ;;
    esac
    local -a protected=("$BATS_TEST_TMPDIR/watchd.running" "$VPD_DIR/vpn-director.json"
        "$VPD_DIR/telegram-bot" "$VPD_DIR/webui" "$VPD_DIR/watchd.unrelated.tmp"
        "$BATS_TEST_TMPDIR/xray.running" "$BATS_TEST_TMPDIR/xray.ready"
        "$BATS_TEST_TMPDIR/stopped" "$BATS_TEST_TMPDIR/failover_ready" "$BATS_TEST_TMPDIR/routes.state")
    [[ ! -e "$VPD_DIR/vpn-director-watchd" ]] || protected+=("$VPD_DIR/vpn-director-watchd")
    [[ ! -e "$INIT_DIR/S98vpn-director-watchd" ]] || protected+=("$INIT_DIR/S98vpn-director-watchd")
    local identity contents
    identity="$(stat -c '%d:%i:%s:%a:%Y' "${protected[@]}")"
    contents="$(cat "${protected[@]}")"

    run bash -c '
        source "$1" --source-only
        VPD_DIR="$2" INIT_DIR="$3"
        kill() {
            printf "unexpected kill %s\n" "$*" >> "$BATS_TEST_TMPDIR/watchd-start.effects"
            return 99
        }
        start_watchd
    ' bash "$PROJECT_ROOT/../install.sh" "$VPD_DIR" "$INIT_DIR"

    assert_success
    assert_equal "$(stat -c '%d:%i:%s:%a:%Y' "${protected[@]}")" "$identity"
    assert_equal "$(cat "${protected[@]}")" "$contents"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.running")" "first-owner-12345"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.calls" ]]
    [[ ! -e "$BATS_TEST_TMPDIR/watchd-start.effects" ]]
    if [[ -e "$BATS_TEST_TMPDIR/watchd.events" ]]; then
        assert_equal "$(sed '/^pidof:alive$/d' "$BATS_TEST_TMPDIR/watchd.events")" ""
    fi
    case "$state" in
        missing) [[ ! -e "$failed_path" ]] ;;
        non-executable) [[ ! -x "$failed_path" ]] ;;
    esac
    assert_watchd_partial_start_context
    assert_output --partial "$failed_path"
    assert_output --partial "$INIT_DIR/S98vpn-director-watchd start"
    refute_output --partial "Server monitor started"
}

@test "watchd install: missing binary preserves a synthetic live owner and reports start-only failure" {
    load_installer
    watchd_start_alive_case binary missing
}

@test "watchd install: non-executable binary preserves a synthetic live owner and reports start-only failure" {
    load_installer
    watchd_start_alive_case binary non-executable
}

@test "watchd install: missing init preserves a synthetic live owner and reports start-only failure" {
    load_installer
    watchd_start_alive_case init missing
}

@test "watchd install: non-executable init preserves a synthetic live owner and reports start-only failure" {
    load_installer
    watchd_start_alive_case init non-executable
}

@test "watchd install: independent startup and visible partial installation" {
    load_installer
    fake_watchd_init 0
    printf '{}\n' > "$VPD_DIR/vpn-director.json"
    touch "$VPD_DIR/vpn-director-watchd"
    chmod +x "$VPD_DIR/vpn-director-watchd"

    run start_watchd

    assert_success
    assert_output --partial "Server monitor started"
    assert_output --partial "automatic failover"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.calls")" "start"
    [[ ! -e "$VPD_DIR/telegram-bot" ]]
    [[ ! -e "$VPD_DIR/telegram-bot.json" ]]

    printf '%s\n' '{"bot_token":"","allowed_users":[],"log_level":"info","update_check_interval":"1h"}' > "$VPD_DIR/telegram-bot.json"
    run start_watchd

    assert_success
    assert_output --partial "Server monitor started"
    assert_output --partial "automatic failover"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.calls")" $'start\nstart'
    assert_equal "$(cat "$VPD_DIR/telegram-bot.json")" '{"bot_token":"","allowed_users":[],"log_level":"info","update_check_interval":"1h"}'
}

@test "watchd install: missing or non-executable binary explains start failure and runtime uncertainty" {
    load_installer
    fake_watchd_init 0
    local state
    for state in missing non-executable; do
        if [[ $state == non-executable ]]; then
            printf 'partial monitor\n' > "$VPD_DIR/vpn-director-watchd"
            chmod 600 "$VPD_DIR/vpn-director-watchd"
        fi

        run start_watchd

        assert_success
        assert_watchd_partial_start_context
        assert_output --partial "$VPD_DIR/vpn-director-watchd"
        assert_output --partial "$INIT_DIR/S98vpn-director-watchd start"
        refute_output --partial "Server monitor started"
        [[ ! -e "$BATS_TEST_TMPDIR/watchd.calls" ]]
    done
    assert_equal "$(cat "$VPD_DIR/vpn-director-watchd")" "partial monitor"
    [[ ! -x "$VPD_DIR/vpn-director-watchd" ]]
}

@test "watchd install: missing or non-executable init explains start failure and runtime uncertainty" {
    load_installer
    touch "$VPD_DIR/vpn-director-watchd"
    chmod +x "$VPD_DIR/vpn-director-watchd"
    local state
    for state in missing non-executable; do
        if [[ $state == non-executable ]]; then
            fake_watchd_init 0
            chmod -x "$INIT_DIR/S98vpn-director-watchd"
        fi

        run start_watchd

        assert_success
        assert_output --partial "Server monitor init script not found, skipping start"
        assert_watchd_partial_start_context
        assert_output --partial "$INIT_DIR/S98vpn-director-watchd start"
        refute_output --partial "Server monitor started"
        [[ ! -e "$BATS_TEST_TMPDIR/watchd.calls" ]]
    done
}

@test "watchd install: failed start explains unavailable automation without stopping Web UI" {
    load_installer
    touch "$VPD_DIR/"{webui,vpn-director-watchd}
    chmod +x "$VPD_DIR/"{webui,vpn-director-watchd}
    fake_init 0
    fake_watchd_init 1

    run bash -c '
        source "$1" --source-only
        VPD_DIR="$2" INIT_DIR="$3"
        lan_ip() { printf "192.0.2.1\n"; }
        start_watchd
        start_webui
        printf "installer continued\n"
    ' bash "$PROJECT_ROOT/../install.sh" "$VPD_DIR" "$INIT_DIR"

    assert_success
    assert_output --partial "Failed to start the server monitor"
    assert_watchd_repair_hint
    assert_output --partial "/tmp/vpn-director-watchd.log"
    assert_output --partial "Web UI started: https://192.0.2.1:8444"
    assert_output --partial "installer continued"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.calls")" "start"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/init.calls")" "start"
}

@test "watchd install: failed first download is visible and main still starts Web UI" {
    load_installer
    watchd_download_sandbox
    export WATCHD_DOWNLOAD_EXIT=22
    touch "$VPD_DIR/webui"
    chmod +x "$VPD_DIR/webui"
    fake_init 0
    fake_watchd_init 0
    local step
    for step in print_header detect_platform check_environment resolve_release_tag create_directories \
        download_scripts load_platform_lib download_telegram_bot download_webui generate_tls_cert print_next_steps; do
        eval "$step() { printf '%s\\n' '$step' >> \"\$BATS_TEST_TMPDIR/main.calls\"; }"
    done
    setup_webui_config() {
        printf '{}\n' > "$VPD_DIR/vpn-director.json"
    }

    run main

    assert_success
    assert_output --partial "Warning: Failed to download the server monitor (optional component)"
    assert_watchd_repair_hint
    assert_output --partial "Web UI started"
    refute_output --partial "Server monitor started"
    assert_equal "$(cat "$BATS_TEST_TMPDIR/init.calls")" "start"
    [[ ! -e "$BATS_TEST_TMPDIR/watchd.calls" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd" ]]
    [[ ! -e "$VPD_DIR/vpn-director-watchd.tmp" ]]
    assert_equal "$(cat "$BATS_TEST_TMPDIR/watchd.events")" "curl"
}

@test "main: downloads the optional monitor and starts it only after the config exists" {
    load_installer
    local step
    for step in print_header detect_platform check_environment resolve_release_tag create_directories \
        download_scripts load_platform_lib install_hooks repair_modes download_telegram_bot download_webui \
        download_watchd generate_tls_cert start_webui print_next_steps; do
        eval "$step() { printf '%s\\n' '$step' >> \"\$BATS_TEST_TMPDIR/main.calls\"; }"
    done
    setup_webui_config() {
        printf '{}\n' > "$VPD_DIR/vpn-director.json"
        printf 'setup_webui_config\n' >> "$BATS_TEST_TMPDIR/main.calls"
    }
    start_watchd() {
        [[ -f "$VPD_DIR/vpn-director.json" ]] || return 1
        printf 'start_watchd\n' >> "$BATS_TEST_TMPDIR/main.calls"
    }

    run main

    assert_success
    run cat "$BATS_TEST_TMPDIR/main.calls"
    assert_output $'print_header\ndetect_platform\ncheck_environment\nresolve_release_tag\ncreate_directories\nrepair_modes\ndownload_scripts\nload_platform_lib\ninstall_hooks\ndownload_telegram_bot\ndownload_webui\ndownload_watchd\ngenerate_tls_cert\nsetup_webui_config\nstart_webui\nstart_watchd\nprint_next_steps'
}

# Asuswrt-Merlin's /jffs/scripts hooks are shared with the owner and other
# add-ons: the installer has vpn-director.sh put one line of ours into each,
# keeping the rest, rather than copying a file over them.
@test "install_hooks: runs vpn-director.sh hooks for the detected platform" {
    load_installer
    printf '#!/bin/sh\necho "$VPD_PLATFORM $*" >> "%s/hooks.calls"\n' "$BATS_TEST_TMPDIR" > "$VPD_DIR/vpn-director.sh"
    chmod +x "$VPD_DIR/vpn-director.sh"
    PLATFORM=keenetic
    run install_hooks
    assert_success
    assert_output --partial "Firmware hooks set"
    run cat "$BATS_TEST_TMPDIR/hooks.calls"
    assert_output "keenetic hooks"
}

@test "install_hooks: a failure is a warning, not the end of the install" {
    load_installer
    printf '#!/bin/sh\nexit 1\n' > "$VPD_DIR/vpn-director.sh"
    chmod +x "$VPD_DIR/vpn-director.sh"
    run install_hooks
    assert_success
    assert_output --partial "run $VPD_DIR/vpn-director.sh hooks"
}

# Asuswrt-Merlin runs everything under umask 0, and an earlier install left what it created
# writable by every process: the directories of /opt/vpn-director 0777, its files and our runtime
# files in /tmp and /var/lock 0666, telegram-bot.json - the bot token - among them.
make_world_writable_install() {
    mkdir -p "$VPD_DIR/lib" "$VPD_DIR/data/ipsets" "$VPD_DIR/backup-v0.10.0" \
        "$INSTALL_ROOT/tmp/tunnel_director" "$INSTALL_ROOT/tmp/xray_tproxy" "$INSTALL_ROOT/var/lock"
    printf 'x\n' > "$VPD_DIR/data/ipsets/ru.dump"
    printf 'x\n' > "$VPD_DIR/backup-v0.10.0/vpn-director.sh"
    printf '1 ovpnc4\n' > "$INSTALL_ROOT/tmp/tunnel_director/tun_dir_tables"
    printf 'ok\n' > "$INSTALL_ROOT/tmp/xray_tproxy/ready"
    printf 'log\n' > "$INSTALL_ROOT/tmp/vpn-director.log"
    : > "$INSTALL_ROOT/var/lock/vpn-director.lock"
    printf '{}\n' > "$VPD_DIR/telegram-bot.json"
    chmod 777 "$VPD_DIR" "$VPD_DIR/lib" "$VPD_DIR/data" "$VPD_DIR/data/ipsets" "$VPD_DIR/backup-v0.10.0" \
        "$VPD_DIR/backup-v0.10.0/vpn-director.sh" \
        "$INSTALL_ROOT/tmp/tunnel_director" "$INSTALL_ROOT/tmp/xray_tproxy"
    chmod 666 "$VPD_DIR/data/ipsets/ru.dump" "$INSTALL_ROOT/tmp/tunnel_director/tun_dir_tables" \
        "$INSTALL_ROOT/tmp/xray_tproxy/ready" "$INSTALL_ROOT/tmp/vpn-director.log" \
        "$INSTALL_ROOT/var/lock/vpn-director.lock" "$VPD_DIR/telegram-bot.json"
}

@test "repair_modes: takes group and other write away from what an earlier install left" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    make_world_writable_install

    run repair_modes

    assert_success
    run find "$VPD_DIR" "$INSTALL_ROOT/tmp/tunnel_director" "$INSTALL_ROOT/tmp/xray_tproxy" \
        "$INSTALL_ROOT/tmp/vpn-director.log" "$INSTALL_ROOT/var/lock/vpn-director.lock" ! -type l -perm /022
    assert_output ""
    assert_equal "$(stat -c %a "$VPD_DIR/telegram-bot.json")" 600
    assert_equal "$(stat -c %a "$VPD_DIR/lib")" 755
    assert_equal "$(stat -c %a "$VPD_DIR/data/ipsets/ru.dump")" 644
    assert_equal "$(stat -c %a "$VPD_DIR/backup-v0.10.0/vpn-director.sh")" 755
}

@test "repair_modes: a symlink in the tree leaves its target's mode alone" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    printf 'x\n' > "$BATS_TEST_TMPDIR/outside"
    chmod 666 "$BATS_TEST_TMPDIR/outside"
    ln -s "$BATS_TEST_TMPDIR/outside" "$VPD_DIR/link"

    run repair_modes

    assert_success
    assert_equal "$(stat -c %a "$BATS_TEST_TMPDIR/outside")" 666
}

# chmod follows a symlink named on its command line, -R included: a /tmp/xray_tproxy any process
# planted as a link to / would have the write taken from everything under it.
@test "repair_modes: a symlink at one of our paths is left alone, whatever it points to" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local elsewhere="$BATS_TEST_TMPDIR/elsewhere"
    mkdir -p "$elsewhere" "$INSTALL_ROOT/tmp"
    printf 'x\n' > "$elsewhere/file"
    chmod 777 "$elsewhere"
    chmod 666 "$elsewhere/file"
    ln -s "$elsewhere" "$INSTALL_ROOT/tmp/tunnel_director"
    ln -s "$elsewhere/file" "$INSTALL_ROOT/tmp/vpn-director.log"
    ln -s "$elsewhere/file" "$VPD_DIR/telegram-bot.json"

    run repair_modes

    assert_failure
    assert_output --partial "$INSTALL_ROOT/tmp/tunnel_director is a symlink"
    assert_equal "$(stat -c %a "$elsewhere")" 777
    assert_equal "$(stat -c %a "$elsewhere/file")" 666
}

# Our directories in /tmp hold plain files only, and the repair never walks them: chmod -R goes
# by name, and a subdirectory another process swaps for a symlink mid-walk would take root's chmod
# anywhere. A subdirectory planted in one, and what it holds, keep their modes.
@test "repair_modes: a subdirectory in one of our /tmp directories is not descended into" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local dir="$INSTALL_ROOT/tmp/tunnel_director"
    mkdir -p "$dir/planted"
    printf '1 ovpnc4\n' > "$dir/tun_dir_tables"
    printf 'x\n' > "$dir/planted/file"
    chmod 777 "$dir" "$dir/planted"
    chmod 666 "$dir/tun_dir_tables" "$dir/planted/file"

    run repair_modes

    assert_success
    assert_equal "$(stat -c %a "$dir")" 755
    assert_equal "$(stat -c %a "$dir/tun_dir_tables")" 644
    assert_equal "$(stat -c %a "$dir/planted")" 777
    assert_equal "$(stat -c %a "$dir/planted/file")" 666
}

@test "repair_modes: a file where one of our /tmp directories belongs is left as it is, with a warning" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    mkdir -p "$INSTALL_ROOT/tmp"
    printf 'x\n' > "$INSTALL_ROOT/tmp/xray_tproxy"
    chmod 666 "$INSTALL_ROOT/tmp/xray_tproxy"

    run repair_modes

    assert_failure
    assert_output --partial "Warning: $INSTALL_ROOT/tmp/xray_tproxy is a symlink, no directory or another user's; left as it is"
    assert_equal "$(stat -c %a "$INSTALL_ROOT/tmp/xray_tproxy")" 666
}

# Any process can create /tmp/xray_tproxy before we do: root leaves a directory another user owns
# as it is, as ensure_owned_dir does. Only root can make a directory of another user's here.
@test "repair_modes: one of our /tmp directories that another user owns is left as it is, with a warning" {
    [[ $EUID -eq 0 ]] || skip "only root can make a directory of another user's"
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local dir="$INSTALL_ROOT/tmp/xray_tproxy"
    mkdir -p "$dir"
    printf 'ok\n' > "$dir/ready"
    chmod 777 "$dir"
    chmod 666 "$dir/ready"
    chown -R nobody "$dir"

    run repair_modes

    assert_failure
    assert_output --partial "Warning: $dir is a symlink, no directory or another user's; left as it is"
    assert_equal "$(stat -c %a "$dir")" 777
    assert_equal "$(stat -c %a "$dir/ready")" 666
}

# While the tree was 0777 any process could put a file of its own in place of one of ours, and
# chmod never changes an owner: the repair takes the write away all the same, never chowns, and
# names each entry another user owns - the first ten, then a count. Only root can make one.
@test "repair_modes: entries under VPD_DIR another user owns are named, ten at most, then a count" {
    [[ $EUID -eq 0 ]] || skip "only root can make a file of another user's"
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local i
    mkdir -p "$VPD_DIR/data"
    for i in 1 2 3 4 5 6 7 8 9 10 11 12; do
        printf 'x\n' > "$VPD_DIR/data/f$i"
    done
    chmod 666 "$VPD_DIR"/data/f*
    chown nobody "$VPD_DIR"/data/f*

    run repair_modes

    assert_failure
    assert_equal "$(grep -c "is another user's: its owner can still write to it whatever its mode; replace it from a trusted copy" <<< "$output")" 10
    assert_output --partial "Warning: ... and 2 more entries under $VPD_DIR are another user's"
    assert_equal "$(stat -c %a "$VPD_DIR/data/f1")" 644
    assert_equal "$(stat -c %U "$VPD_DIR/data/f1")" nobody
}

@test "_repair_path: a path another user owns loses write for others, and is named" {
    [[ $EUID -eq 0 ]] || skip "only root can make a file of another user's"
    load_installer
    local file="$BATS_TEST_TMPDIR/vpn-director.log"
    printf 'log\n' > "$file"
    chmod 666 "$file"
    chown nobody "$file"

    run _repair_path "$file" go-w

    assert_failure
    assert_output --partial "Warning: $file is another user's: its owner can still write to it whatever its mode"
    assert_equal "$(stat -c %a "$file")" 644
    assert_equal "$(stat -c %U "$file")" nobody
}

@test "download_scripts: a file another user owns is named, and the download goes on" {
    [[ $EUID -eq 0 ]] || skip "only root can make a file of another user's"
    load_installer
    fake_curl
    local repo="$BATS_TEST_TMPDIR/repo/router"
    mkdir -p "$repo/opt/etc/init.d" "$repo/opt/etc/xray"
    cat > "$repo/files.manifest" <<'MANIFEST'
common   router/opt/etc/init.d/S99vpn-director
common   router/opt/etc/xray/config.json.template
MANIFEST
    echo "init" > "$repo/opt/etc/init.d/S99vpn-director"
    echo "{}" > "$repo/opt/etc/xray/config.json.template"
    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local init="$INSTALL_ROOT/opt/etc/init.d/S99vpn-director"
    mkdir -p "$INSTALL_ROOT/opt/etc/init.d"
    echo "old" > "$init"
    chmod 777 "$init"
    chown nobody "$init"

    run download_scripts

    assert_success
    assert_output --partial "Warning: $init is another user's: its owner can still write to it whatever its mode"
    assert_equal "$(cat "$init")" "init"
    assert_equal "$(stat -c %a "$init")" 755
    assert_equal "$(cat "$INSTALL_ROOT/opt/etc/xray/config.json.template")" "{}"
}

# data_dir comes from vpn-director.json, which earlier releases left writable by every process:
# outside VPD_DIR root only reads the path and warns, and every mode there stays as it is.
@test "repair_modes: a data_dir outside VPD_DIR that others can write to is named, and left as it is" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local dd="$BATS_TEST_TMPDIR/elsewhere"
    mkdir -p "$dd/ipsets"
    printf 'x\n' > "$dd/ipsets/ru.dump"
    chmod 755 "$dd" "$dd/ipsets"
    chmod 666 "$dd/ipsets/ru.dump"
    jq -n --arg dd "$dd" '{data_dir: $dd}' > "$VPD_DIR/vpn-director.json"

    run repair_modes

    assert_failure
    assert_output --partial "Warning: data_dir $dd lies outside $VPD_DIR, which the repair does not touch, and group or others can write to something in it; if it holds VPN Director's data alone, run chmod -R go-w $dd"
    assert_equal "$(stat -c %a "$dd/ipsets/ru.dump")" 666
}

@test "repair_modes: a data_dir outside VPD_DIR that nobody else can write to, or no config, is no warning" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local dd="$BATS_TEST_TMPDIR/elsewhere"
    mkdir -p "$dd/ipsets"
    printf 'x\n' > "$dd/ipsets/ru.dump"
    chmod 755 "$dd" "$dd/ipsets"
    chmod 644 "$dd/ipsets/ru.dump"
    jq -n --arg dd "$dd" '{data_dir: $dd}' > "$VPD_DIR/vpn-director.json"

    run repair_modes

    assert_success
    refute_output --partial "Warning"

    rm "$VPD_DIR/vpn-director.json"
    chmod 666 "$dd/ipsets/ru.dump"

    run repair_modes

    assert_success
    refute_output --partial "Warning"
}

# The tree's repair covers a data_dir under VPD_DIR; its chmod failing here keeps a file there
# writable, and still no data_dir warning comes.
@test "repair_modes: a data_dir under VPD_DIR is the tree's, with no data_dir warning" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    mkdir -p "$VPD_DIR/data/ipsets"
    printf 'x\n' > "$VPD_DIR/data/ipsets/ru.dump"
    chmod 666 "$VPD_DIR/data/ipsets/ru.dump"
    jq -n --arg dd "$VPD_DIR/data" '{data_dir: $dd}' > "$VPD_DIR/vpn-director.json"
    chmod() {
        [[ "$*" == "-R go-w $VPD_DIR/" ]] && return 1
        command chmod "$@"
    }

    run repair_modes

    assert_failure
    assert_output --partial "Warning: could not remove write access for others from $VPD_DIR"
    refute_output --partial "data_dir"
}

@test "repair_modes: a fresh install has nothing to repair and no warning" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"

    run repair_modes

    assert_success
    refute_output --partial "Warning"
}

@test "repair_modes: a chmod that fails is a warning, and every other path is still repaired" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    printf '{}\n' > "$VPD_DIR/telegram-bot.json"
    chmod 666 "$VPD_DIR/telegram-bot.json"
    chmod() {
        [[ "$*" == "-R go-w $VPD_DIR/" ]] && return 1
        command chmod "$@"
    }

    run repair_modes

    assert_failure
    assert_output --partial "Warning: could not remove write access for others from $VPD_DIR"
    assert_equal "$(stat -c %a "$VPD_DIR/telegram-bot.json")" 600
}

# curl -o writes into a file that is there and keeps its mode: an earlier install under Merlin's
# umask 0 left the init scripts 0777 and the Xray template 0666 outside /opt/vpn-director, which
# root runs or reads, and a reinstall must not keep them so.
@test "download_scripts: a file an earlier install left writable by others loses that write" {
    load_installer
    fake_curl
    local repo="$BATS_TEST_TMPDIR/repo/router"
    mkdir -p "$repo/opt/etc/init.d" "$repo/opt/etc/xray"
    cat > "$repo/files.manifest" <<'MANIFEST'
common   router/opt/etc/init.d/S99vpn-director
common   router/opt/etc/xray/config.json.template
MANIFEST
    echo "init" > "$repo/opt/etc/init.d/S99vpn-director"
    echo "{}" > "$repo/opt/etc/xray/config.json.template"
    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    mkdir -p "$INSTALL_ROOT/opt/etc/init.d" "$INSTALL_ROOT/opt/etc/xray"
    echo "old" > "$INSTALL_ROOT/opt/etc/init.d/S99vpn-director"
    echo "old" > "$INSTALL_ROOT/opt/etc/xray/config.json.template"
    chmod 777 "$INSTALL_ROOT/opt/etc/init.d/S99vpn-director"
    chmod 666 "$INSTALL_ROOT/opt/etc/xray/config.json.template"

    run download_scripts

    assert_success
    assert_equal "$(stat -c %a "$INSTALL_ROOT/opt/etc/init.d/S99vpn-director")" 755
    assert_equal "$(stat -c %a "$INSTALL_ROOT/opt/etc/xray/config.json.template")" 644
}

# A repair that fails is a warning, never a failed install: under set -e a chmod that fails would
# end the installer right after the download.
@test "download_scripts: a chmod that fails is a warning, and every file is still installed" {
    load_installer
    fake_curl
    local repo="$BATS_TEST_TMPDIR/repo/router"
    mkdir -p "$repo/opt/etc/init.d" "$repo/opt/etc/xray"
    cat > "$repo/files.manifest" <<'MANIFEST'
common   router/opt/etc/init.d/S99vpn-director
common   router/opt/etc/xray/config.json.template
MANIFEST
    echo "init" > "$repo/opt/etc/init.d/S99vpn-director"
    echo "{}" > "$repo/opt/etc/xray/config.json.template"
    REPO_URL="https://raw.example/zinin/vpn-director/refs/tags/v1.0.0"
    PLATFORM="merlin"
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    chmod() {
        [[ "$*" == "go-w $INSTALL_ROOT/opt/etc/init.d/S99vpn-director" ]] && return 1
        command chmod "$@"
    }

    run download_scripts

    assert_success
    assert_output --partial "Warning: could not remove write access for others from $INSTALL_ROOT/opt/etc/init.d/S99vpn-director"
    assert_equal "$(cat "$INSTALL_ROOT/opt/etc/init.d/S99vpn-director")" "init"
    assert_equal "$(cat "$INSTALL_ROOT/opt/etc/xray/config.json.template")" "{}"
}

# Asuswrt-Merlin runs /jffs/scripts/<hook> as root on every firewall start, and the hook line's
# rewrite keeps the file's mode (cp -p): one an earlier release left 0777 stays so. In a 0777
# /jffs/scripts any process can replace a hook, whatever its mode.
@test "repair_modes: /jffs/scripts and the shared hooks in it lose write for others, an owner's +x kept" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    mkdir -p "$INSTALL_ROOT/jffs/scripts"
    printf '#!/bin/sh\n' > "$INSTALL_ROOT/jffs/scripts/firewall-start"
    printf '#!/bin/sh\n' > "$INSTALL_ROOT/jffs/scripts/nat-start"
    printf '#!/bin/sh\n' > "$INSTALL_ROOT/jffs/scripts/openvpn-event"
    printf '#!/bin/sh\n' > "$INSTALL_ROOT/jffs/scripts/wgclient-start"
    chmod 777 "$INSTALL_ROOT/jffs/scripts" "$INSTALL_ROOT/jffs/scripts/firewall-start" \
        "$INSTALL_ROOT/jffs/scripts/openvpn-event"
    chmod 666 "$INSTALL_ROOT/jffs/scripts/nat-start" "$INSTALL_ROOT/jffs/scripts/wgclient-start"

    run repair_modes

    assert_success
    assert_equal "$(stat -c %a "$INSTALL_ROOT/jffs/scripts")" 755
    assert_equal "$(stat -c %a "$INSTALL_ROOT/jffs/scripts/firewall-start")" 755
    assert_equal "$(stat -c %a "$INSTALL_ROOT/jffs/scripts/nat-start")" 644
    # The VPN clients' hooks carry our line too, and the firmware runs them as root.
    assert_equal "$(stat -c %a "$INSTALL_ROOT/jffs/scripts/openvpn-event")" 755
    assert_equal "$(stat -c %a "$INSTALL_ROOT/jffs/scripts/wgclient-start")" 644
}

# BusyBox's chmod -R, given a symlink to a directory, changes that directory alone and exits 0: an
# owner who moved /opt/vpn-director elsewhere and linked it back would keep every file in it
# writable by everyone.
@test "repair_modes: a VPD_DIR that is a symlink is repaired all the way down, by BusyBox's chmod too" {
    command -v busybox >/dev/null || skip "busybox not installed"
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local elsewhere="$BATS_TEST_TMPDIR/elsewhere"
    mkdir -p "$elsewhere/lib"
    printf 'x\n' > "$elsewhere/lib/common.sh"
    chmod 777 "$elsewhere/lib"
    chmod 666 "$elsewhere/lib/common.sh"
    rm -rf "$VPD_DIR"
    ln -s "$elsewhere" "$VPD_DIR"
    chmod() { busybox chmod "$@"; }

    run repair_modes

    assert_success
    assert_equal "$(stat -c %a "$elsewhere/lib")" 755
    assert_equal "$(stat -c %a "$elsewhere/lib/common.sh")" 644
}

# merlin_find is find as Asuswrt-Merlin 388 has it: BusyBox v1.25.1, whose find --help on an
# RT-AX86U lists -L, -H, -follow, !, -a, -o, -name, -iname, -mtime, -print, -print0 and -exec, the
# last ended by ";" alone, and nothing else - no -type, no -perm - and which an ssh session there
# finds ahead of Entware's. It refuses everything else the way that find does, and notes each
# refused call in $BATS_TEST_TMPDIR/find.refused.
merlin_find() {
    local a skip=0 in_exec=0
    for a in "$@"; do
        if (( in_exec )); then
            if [[ $a == ';' ]]; then
                in_exec=0
            fi
            continue
        fi
        if (( skip )); then
            skip=0
            continue
        fi
        case $a in
            -L | -H | -follow | '!' | -a | -o | -print | -print0) ;;
            -name | -iname | -mtime) skip=1 ;;
            -exec) in_exec=1 ;;
            -* | '(' | ')')
                echo "find: unrecognized: $a" >&2
                echo "$*" >> "$BATS_TEST_TMPDIR/find.refused"
                return 1
                ;;
        esac
    done
    command find "$@"
}

# The installer runs with the PATH of an ssh session, and on Asuswrt-Merlin that finds BusyBox's
# find, which knows no -type and no -perm, ahead of Entware's: the repair has to make do with what
# it knows. A symlink in the tree to a file of another user's - /etc/passwd, root's, for a test that
# does not run as root - is no entry of another user's: chmod -R does not follow it, and it is not
# ours to replace.
@test "repair_modes: under Asuswrt-Merlin's BusyBox find, no find it runs is refused and a data_dir others can write to is still named" {
    load_installer
    INSTALL_ROOT="$BATS_TEST_TMPDIR/root"
    local dd="$BATS_TEST_TMPDIR/elsewhere"
    mkdir -p "$dd/ipsets"
    printf 'x\n' > "$dd/ipsets/ru.dump"
    chmod 755 "$dd" "$dd/ipsets"
    chmod 666 "$dd/ipsets/ru.dump"
    jq -n --arg dd "$dd" '{data_dir: $dd}' > "$VPD_DIR/vpn-director.json"
    ln -s /etc/passwd "$VPD_DIR/lib/passwd"
    find() { merlin_find "$@"; }

    run repair_modes
    unset -f find

    if [[ -e $BATS_TEST_TMPDIR/find.refused ]]; then
        fail "the repair ran a find Asuswrt-Merlin's BusyBox refuses: $(cat "$BATS_TEST_TMPDIR/find.refused")"
    fi
    assert_failure
    assert_output --partial "Warning: data_dir $dd lies outside $VPD_DIR, which the repair does not touch, and group or others can write to something in it"
    if (( EUID != 0 )); then
        refute_output --partial "another user's"
    fi
}
