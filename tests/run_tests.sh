#!/bin/bash
# Сборка и автопроверка

set -e
cd "$(dirname "$0")/.." || exit 1
rm -rf bin
make all
./bin/test_system
