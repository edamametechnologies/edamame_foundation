#!/usr/bin/env bash
# The posture-only build of this crate (no `monitoring` feature) must not
# depend on flodbadd, nor on a crate that captures, scans or resolves the
# network, on any platform. Reads the locked dependency graph, builds nothing.
set -euo pipefail
cd "$(dirname "$0")/.."

banned='flodbadd|l7_ebpf_program|pcap|netstat2|pnet[a-z_]*|arp-toolkit|wez-mdns|network-interface|endpoint-sec|aya|dns-parser|hickory-resolver'

tree() { cargo tree --locked --target all -e normal,build --prefix none "$@"; }

# The same search finds flodbadd in the default build: if it does not, the
# search is broken and an empty result below would prove nothing.
if ! tree | grep -Eq '^flodbadd v'; then
    echo "error: flodbadd was not found in the default build: this check no longer reads the graph" >&2
    exit 1
fi

found="$(tree --no-default-features --features platform_certs,model-signatures | grep -E "^(${banned}) v" | sort -u || true)"
if [ -n "$found" ]; then
    echo "error: the posture-only build depends on:" >&2
    echo "$found" >&2
    exit 1
fi
echo "posture-only build: no flodbadd and no network capture or scan crate, on any target"
