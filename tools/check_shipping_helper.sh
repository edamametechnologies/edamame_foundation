#!/usr/bin/env bash
# Check that a helper build does not carry the `caller-check-test-peers`
# feature (a helper that accepts any local peer on its channel), before it
# is signed and shipped.
#
# Usage: check_shipping_helper.sh <crate directory> [artefact ...]
#
#   <crate directory>  the crate whose build is shipped (the helper's), where
#                      `cargo tree` resolves the features of the release build;
#                      CARGO_TREE_ARGS adds the build's own arguments (target,
#                      features), e.g. "--target x86_64-pc-windows-msvc".
#   [artefact ...]     the built binaries (or packages that hold them
#                      uncompressed): none may contain the test build's marker.
#
# Prints one line per check and exits 1 when any fails.
set -u

crate_dir=${1:?usage: check_shipping_helper.sh <crate directory> [artefact ...]}
shift
feature="caller-check-test-peers"
marker="edamame-helper-caller-check-test-peers-build"
failed=0

# 1. The release build's resolved features.
# shellcheck disable=SC2086
tree=$(cd "$crate_dir" && cargo tree -e features -i edamame_foundation ${CARGO_TREE_ARGS:-} 2>&1)
status=$?
if [ $status -ne 0 ]; then
    echo "check_shipping_helper: cargo tree failed:"
    echo "$tree" | tail -5
    failed=1
elif echo "$tree" | grep -q "\"$feature\""; then
    echo "check_shipping_helper: FAIL the build enables edamame_foundation/$feature:"
    echo "$tree" | grep "\"$feature\"" | head -5
    failed=1
else
    echo "check_shipping_helper: ok the build does not enable edamame_foundation/$feature"
fi

# 2. The artefacts: the test build's marker is compiled into it alone.
for artefact in "$@"; do
    if [ ! -f "$artefact" ]; then
        echo "check_shipping_helper: FAIL no artefact at $artefact"
        failed=1
    elif LC_ALL=C grep -a -q "$marker" "$artefact"; then
        echo "check_shipping_helper: FAIL $artefact carries the test build's marker"
        failed=1
    else
        echo "check_shipping_helper: ok $artefact carries no test build marker"
    fi
done

exit $failed
