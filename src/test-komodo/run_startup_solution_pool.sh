#!/usr/bin/env bash
# Run from repository root; explicit output directory keeps builds isolated.
set -euo pipefail
out=${1:?Usage: bash src/test-komodo/run_startup_solution_pool.sh /absolute/build/output}
mkdir -p "$out"
flags=(-std=c++17 -DHAVE_CONFIG_H -I./src/config -I./src/cryptoconditions/include
       -I./src -I./src/obj -I./src/leveldb/include -I./src/univalue/include
       -I./src/secp256k1/include -I./depends/x86_64-pc-linux-gnu/include -pthread)
"${CXX:-g++}" "${flags[@]}" -DENABLE_VERUS_ISA -c src/txdb.cpp -o "$out/txdb.o"
echo 'PASS: compiled real txdb.cpp'
"${CXX:-g++}" "${flags[@]}" -DENABLE_VERUS_ISA -c src/init.cpp -o "$out/init.o"
echo 'PASS: compiled real init.cpp'
"${CXX:-g++}" "${flags[@]}" -ffunction-sections -fdata-sections -Wl,--gc-sections \
    src/test-komodo/startup_solution_pool_standalone.cpp src/uint256.cpp \
    src/utilstrencodings.cpp src/support/cleanse.cpp src/crypto/sha256.cpp \
    -o "$out/disk-pool-test"
"$out/disk-pool-test"
"${CXX:-g++}" "${flags[@]}" src/test-komodo/startup_pool_ownership_test.cpp -o "$out/pool-ownership-test"
"$out/pool-ownership-test"
"${CXX:-g++}" "${flags[@]}" -ffunction-sections -fdata-sections -Wl,--gc-sections \
    src/test-komodo/startup_pool_summary_test.cpp src/uint256.cpp \
    src/utilstrencodings.cpp src/support/cleanse.cpp src/crypto/sha256.cpp \
    -o "$out/pool-summary-test"
python3 - "$out/pool-summary-test" <<'PY'
import pathlib, re, subprocess, sys
source = pathlib.Path('src/txdb.cpp').read_text()
formats = re.findall(r'LogPrintf\("(LoadBlockIndexGuts: workers=[^"\n]+)"', source)
assert len(formats) == 1
subprocess.run([sys.argv[1], formats[0].replace(r'\n', '\n')], check=True)
PY
