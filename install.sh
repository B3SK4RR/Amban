#!/bin/sh
set -e
cd "$(dirname "$0")"
cargo build --release
sudo install -m 0755 target/release/beskar /usr/local/bin/beskar
echo "installed: $(command -v beskar)"
