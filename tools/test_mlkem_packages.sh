#!/bin/sh
# Exercise Git dependencies, where Blood also checks uncalled functions for
# host access. Test the committed packages in HEAD from outside the workspace.
set -eu
repo=$(git rev-parse --show-toplevel)
rev=$(git rev-parse HEAD)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/blood-pq-packages.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
export BLOOD_PKG_ALLOW_LOCAL=1

check_package() (
    name=$1
    mkdir "$tmp/$name"
    cd "$tmp/$name"
    if [ "$name" = mlkem_core ]; then
        echo 'Package { name: "app", caps: [] }' > package.blood
        cat > main.blood <<'BLOOD'
namespace app

pub fn main() -> u8 {
    // Fixed inputs for this installation test only.
    let keys = mlkem_core.keygen_from_seed(.Mlkem768, [7u8; 64])
    try {
        mlkem_core.check_encaps_key(.Mlkem768, keys.encaps_key)?
        mlkem_core.check_decaps_key(.Mlkem768, keys.decaps_key)?
        let sent = mlkem_core.encapsulate_deterministic(.Mlkem768, keys.encaps_key, [9u8; 32])?
        let received = mlkem_core.decapsulate(.Mlkem768, keys.decaps_key, sent.ciphertext)?
        if received == sent.shared_secret { 0 } else { 1 }
    } catch { _ => 2 }
}
BLOOD
        blood pkg add "file://$repo" --rev "$rev" --path "$name" --name "$name"
        blood check
        blood run --release app.main
    else
        echo 'Package { name: "app", caps: [.Random, .Stdio] }' > package.blood
        git -C "$repo" show "$rev:examples/$2/main.blood" > main.blood
        git -C "$repo" show "$rev:examples/$2/main_tests.blood" > main_tests.blood
        blood pkg add "file://$repo" --rev "$rev" --path "$name" --name "$name" --caps Random
        blood check
        blood test --release
    fi
)

check_package mlkem_core
check_package mlkem sealed-note
check_package xwing hybrid-session
