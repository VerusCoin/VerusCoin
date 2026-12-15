#!/usr/bin/env bash
# Run from repository root; outputs stay outside the checkout.
set -euo pipefail
out=${1:?Usage: bash src/test-komodo/run_startup_slot_array.sh /absolute/build/output}
mkdir -p "$out"
flags=(-std=c++17 -DHAVE_CONFIG_H -I./src/config -I./src/cryptoconditions/include
       -I./src -I./src/obj -I./src/leveldb/include -I./src/univalue/include
       -I./src/secp256k1/include -I./depends/x86_64-pc-linux-gnu/include -pthread)
"${CXX:-g++}" "${flags[@]}" -DENABLE_VERUS_ISA -fsyntax-only src/txdb.cpp
echo 'PASS: real txdb.cpp syntax gate'
sources=(src/test-komodo/startup_slot_array_standalone.cpp src/uint256.cpp
         src/utilstrencodings.cpp src/support/cleanse.cpp src/crypto/sha256.cpp)
link=(-ffunction-sections -fdata-sections -Wl,--gc-sections)
"${CXX:-g++}" "${flags[@]}" "${link[@]}" "${sources[@]}" -o "$out/slot-test"
"$out/slot-test"
# Separate sanitizers make a failing runtime unambiguous.
for sanitizer in address undefined; do
    "${CXX:-g++}" "${flags[@]}" "${link[@]}" -g -O1 -fno-omit-frame-pointer \
        -fsanitize="$sanitizer" -fno-sanitize-recover=all "${sources[@]}" -o "$out/slot-$sanitizer"
    ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=halt_on_error=1 "$out/slot-$sanitizer"
    echo "PASS: $sanitizer"
done
# Check the actual production release format and unchanged serial fallback body.
"${CXX:-g++}" "${flags[@]}" "${link[@]}" src/test-komodo/startup_slot_summary_test.cpp \
    src/uint256.cpp src/utilstrencodings.cpp src/support/cleanse.cpp src/crypto/sha256.cpp \
    -o "$out/slot-summary-test"
python3 - "$out/slot-summary-test" <<'PY'
import pathlib, re, subprocess, sys
s=pathlib.Path('src/txdb.cpp').read_text()
fmt=re.findall(r'LogPrintf\("(LoadBlockIndexGuts slots:[^"\n]+)"',s)
assert len(fmt)==1
subprocess.run([sys.argv[1],fmt[0].replace(r'\n','\n')],check=True)
for label in ('logical_consumed_bytes=%d','mapped_bytes=%d','observed_rss_delta_bytes=%d','rss_sample_available=%d'):
    assert label in fmt[0]
assert 'new Record' not in s
start='bool CBlockTreeDB::LoadBlockIndexGutsSerial('
baseline=subprocess.check_output(['git','show','9920f328e:src/txdb.cpp'],text=True)
assert s[s.index(start):]==baseline[baseline.index(start):], 'serial path changed'
assert s.index('pool.Finish(); // drains verification') < s.index('auto diskOwner=record->Disk()')
print('PASS: production telemetry fields, join-before-commit, byte-identical serial implementation')
PY
