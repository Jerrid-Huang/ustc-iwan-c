#!/usr/bin/env bash
# Fast local pre-filter for the iWAN NT driver sources.
# A pass here does not mean the driver builds; see tools/kernel-stubs/README.md.
set -u
cd "$(dirname "$0")/.." || exit 1

# --sanitize rebuilds every host test with the address and undefined-behaviour
# checkers. It is slower and it needs the sanitizer runtime, so it is not the
# default; run it before trusting a change to the index arithmetic.
sanitize=0
if [ "${1:-}" = "--sanitize" ]; then
    sanitize=1
fi

stub=tools/kernel-stubs
status=0

for src in driver/*.c; do
    case "$(basename "$src")" in
        # The NDIS miniport body needs far more of ndis.h than the stub
        # surface covers; it is validated by the WDK build only.
        iwan_nt_miniport.c) continue ;;
    esac
    printf '%-28s ' "$(basename "$src")"
    # -fshort-wchar makes wchar_t two bytes, as it is on Windows, so L"..."
    # initialises a WCHAR array instead of an int array.
    if out=$(gcc -fsyntax-only -std=c11 -DIWAN_NT_KERNEL -fshort-wchar -I"$stub" \
                -Wall -Wextra -Wshadow -Wconversion -Wdeclaration-after-statement \
                -Wno-unused-parameter "$src" 2>&1); then
        echo OK
    else
        echo FAIL
        printf '%s\n' "$out" | head -20
        status=1
    fi
done

# Every kernel-free module with a host unit test runs here. A module that is
# not listed is only syntax-checked above, which proves nothing about its
# behaviour.
run_host_test() {
    local name=$1
    local main=$2
    shift 2
    [ -f "$main" ] || return 0
    local flags="-Wall -Wextra -Werror"
    if [ "$sanitize" = 1 ]; then
        flags="$flags -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=all"
    fi
    printf '%-28s ' "$main"
    if out=$(gcc -std=c11 $flags -I driver -I user -I tests \
                "$main" "$@" -o "/tmp/iwan_nt_${name}_test" 2>&1) && \
       out=$("/tmp/iwan_nt_${name}_test" 2>&1); then
        echo "OK ($out)"
    else
        echo FAIL
        printf '%s\n' "$out" | head -20
        status=1
    fi
}

run_host_test frame tests/frame_test.c driver/iwan_nt_frame.c
run_host_test demux tests/demux_test.c driver/iwan_nt_demux.c driver/iwan_nt_frame.c
run_host_test mtu tests/mtu_test.c driver/iwan_nt_mtu.c
run_host_test prefix tests/prefix_test.c driver/iwan_nt_prefix.c
run_host_test ring tests/ring_test.c driver/iwan_nt_ring.c
run_host_test route tests/route_test.c driver/iwan_nt_route.c
run_host_test agg tests/agg_test.c driver/iwan_nt_agg.c
run_host_test batch tests/batch_test.c driver/iwan_nt_batch.c
run_host_test ingress tests/ingress_test.c driver/iwan_nt_ingress.c driver/iwan_nt_demux.c driver/iwan_nt_frame.c driver/iwan_nt_ring.c
run_host_test inet tests/inet_test.c user/iwan_nt_inet.c
run_host_test crypto tests/crypto_test.c driver/iwan_nt_crypto.c
run_host_test session tests/session_test.c driver/iwan_nt_session.c driver/iwan_nt_crypto.c
run_host_test peer tests/peer_test.c driver/iwan_nt_peer.c driver/iwan_nt_session.c driver/iwan_nt_crypto.c
run_host_test pipeline tests/pipeline_test.c driver/iwan_nt_ingress.c driver/iwan_nt_demux.c driver/iwan_nt_frame.c driver/iwan_nt_ring.c driver/iwan_nt_session.c driver/iwan_nt_crypto.c
run_host_test conformance tests/conformance_test.c driver/iwan_nt_session.c driver/iwan_nt_crypto.c driver/iwan_nt_frame.c
run_host_test stress tests/stress_test.c driver/iwan_nt_ingress.c driver/iwan_nt_demux.c driver/iwan_nt_frame.c driver/iwan_nt_ring.c

# iwan_nt_miniport.c needs the full ndis.h and is compiled on the CI runner only.
# The two mistakes that cost a round trip every time are a wrong parameter name
# (the file used to mix Adapter and adapter) and a misplaced brace, and the first
# one is greppable: every local pointer in that file is now lower case.
# Every driver translation unit must be listed in the vcxproj, or the CI link
# fails with unresolved symbols for a file that compiles fine on its own.
missing=0
for unit in driver/*.c; do
    base=$(basename "$unit")
    if ! grep -q "ClCompile Include=\"$base\"" driver/iwan_nt.vcxproj; then
        echo "$base is missing from iwan_nt.vcxproj"
        missing=1
    fi
done
if [ "$missing" -ne 0 ]; then
    status=1
fi

if grep -n 'Adapter->' driver/iwan_nt_miniport.c 2>/dev/null | grep -q .; then
    echo "iwan_nt_miniport.c mixes Adapter and adapter:"
    grep -n 'Adapter->' driver/iwan_nt_miniport.c | head -5
    status=1
fi

if grep -rlP '[^\x00-\x7F]' driver tools 2>/dev/null | grep -v '\.vcxproj$' | grep -q .; then
    echo "non-ASCII source found:"
    grep -rlP '[^\x00-\x7F]' driver tools | grep -v '\.vcxproj$'
    status=1
fi

exit $status
