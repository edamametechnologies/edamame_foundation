#!/usr/bin/env bash
# The posture-only build of this crate (no `monitoring` feature) must not
# depend on flodbadd, on a crate that captures, scans or resolves the
# network, nor on Sentry, on any platform: read from the locked dependency
# graph. It must have the managed configuration: read from the tests of the
# compiled build.
set -euo pipefail
cd "$(dirname "$0")/.."

posture_only=(--no-default-features --features "platform_certs,model-signatures")
banned='flodbadd|l7_ebpf_program|pcap|netstat2|pnet[a-z_]*|arp-toolkit|wez-mdns|network-interface|endpoint-sec|aya|dns-parser|hickory-resolver|sentry[a-z-]*'

tree() { cargo tree --locked --target all -e normal,build --prefix none "$@"; }

# The same search finds flodbadd and Sentry in the default build: if it does
# not, the search is broken and an empty result below would prove nothing.
default_build="$(tree)"
for crate in flodbadd sentry; do
    if ! grep -Eq "^${crate} v" <<< "$default_build"; then
        echo "error: $crate was not found in the default build: this check no longer reads the graph" >&2
        exit 1
    fi
done

found="$(tree "${posture_only[@]}" | grep -E "^(${banned}) v" | sort -u || true)"
if [ -n "$found" ]; then
    echo "error: the posture-only build depends on:" >&2
    echo "$found" >&2
    exit 1
fi
echo "posture-only build: no flodbadd, no network capture or scan crate and no Sentry, on any target"

tests="$(cargo test --locked "${posture_only[@]}" --lib -- --list)"
if ! grep -q '^managed_config::' <<< "$tests"; then
    echo "error: the posture-only build does not have managed_config" >&2
    exit 1
fi
echo "posture-only build: managed_config is compiled"
