#!/system/bin/sh
# swap-3des-sa.sh -- bench experiment, run as root ON THE HANDSET.
#
# Replaces the four ESP states the IMS stack has just installed (AES-CBC
# placeholders, see joan_ipsec_3des_lab) with des-ede3-cbc states that
# have the same addresses, SPIs, reqid and integrity key. The 3DES key is
# CK1 || CK2 || CK1 (TS 33.203 Annex I), CK being the placeholder's AES
# key. Keys are read from the kernel and handed back to it; they are
# never printed.
#
#   adb root
#   adb push scripts/lab/swap-3des-sa.sh /data/local/tmp/
#   adb shell sh /data/local/tmp/swap-3des-sa.sh [seconds-to-wait]
#
# Not part of the product: Android cannot create a 3DES SA, which is the
# question this script exists to answer a different way.
WAIT=${1:-900}
end=$(( $(date +%s) + WAIT ))
rounds=0
while [ "$(date +%s)" -lt "$end" ]; do
    n=$(ip xfrm state 2>/dev/null | grep -c 'enc cbc(aes)')
    if [ "$n" -lt 4 ]; then
        usleep 100000
        continue
    fi
    t0=$(date +%s.%N | cut -c1-14)
    ip xfrm state | awk '
        /^src / { src=$2; dst=$4 }
        /proto esp spi/ { spi=$4; reqid=$6; sub(/\(.*/, "", reqid) }
        /auth-trunc hmac\(sha1\)/ { ak=$3 }
        /enc cbc\(aes\)/ { print src, dst, spi, reqid, ak, $3 }
    ' | while read -r src dst spi reqid ak ek; do
        ck=${ek#0x}
        k3="0x${ck}$(echo "$ck" | cut -c1-16)"
        ip xfrm state delete src "$src" dst "$dst" proto esp spi "$spi" \
            && ip xfrm state add src "$src" dst "$dst" proto esp spi "$spi" \
                reqid "$reqid" mode transport \
                auth-trunc 'hmac(sha1)' "$ak" 96 \
                enc 'cbc(des3_ede)' "$k3" \
            || echo "swap failed for one state"
    done
    rounds=$((rounds + 1))
    echo "round $rounds at $t0: 3des states now $(ip xfrm state | grep -c 'enc cbc(des3_ede)'), aes left $(ip xfrm state | grep -c 'enc cbc(aes)')"
    # Wait for this set to be torn down before looking for the next.
    while [ "$(ip xfrm state 2>/dev/null | grep -c 'enc cbc(des3_ede)')" -gt 0 ] \
            && [ "$(date +%s)" -lt "$end" ]; do
        usleep 200000
    done
done
echo "done: $rounds round(s)"
