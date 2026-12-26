#!/usr/bin/env bash
set -euo pipefail
source config/sources.lock
fetch_rev() {
    git init -q "$1"
    git -C "$1" fetch -q --depth=1 "$2" "$3"
    git -C "$1" checkout -q --detach FETCH_HEAD
    test "$(git -C "$1" rev-parse HEAD)" = "$3"
}
fetch_rev openwrt https://github.com/LiBwrt/openwrt-6.x.git "$OPENWRT_REV"
fetch_rev openwrt/package/gecoos-suite https://github.com/laipeng668/luci-app-gecoosac.git "$AC_REV"
cp config/feeds.lock openwrt/feeds.conf
cd openwrt
grep -q 93b05e0b65d91c23c5aa8fdde378df1f174ec71d package/network/services/uhttpd/Makefile
grep -q "$AC_HASH" package/gecoos-suite/gecoosac/Makefile
# The fork enables FullCone by default. Restore stock firewall4 behavior.
rm package/network/config/firewall4/patches/001-firewall4-add-support-for-fullcone-nat.patch
sed -i 's/ +kmod-nft-fullcone / /' package/network/config/firewall4/Makefile
# Avoid the redundant ipk-style version expression. The pinned core is a direct dependency.
sed -i '/^LUCI_EXTRA_DEPENDS/d;s/ +gecoosac-files +gecoosac-common//' package/gecoos-suite/luci-app-gecoosac/Makefile
sed -i '/^define Device\/zn_m2$/,/^endef$/s/DEVICE_PACKAGES := ipq-wifi-zn_m2/DEVICE_PACKAGES := -ipq-wifi-zn_m2 -kmod-ath11k -kmod-ath11k-ahb -kmod-ath11k-pci -ath11k-firmware-ipq6018 -wpad-openssl/' target/linux/qualcommax/image/ipq60xx.mk
# Do not strip or otherwise transform the prebuilt AC binary.
sed -i '/^include .*package.mk/a RSTRIP:=:' package/gecoos-suite/gecoosac/Makefile
./scripts/feeds update -a
while read -r type name spec; do
    test "$(git -C "feeds/$name" rev-parse HEAD)" = "$(echo "$spec" | cut -d^ -f2)"
done < feeds.conf
./scripts/feeds install -a
fetch_rev package/luci-theme-argon https://github.com/jerrykuku/luci-theme-argon.git "$ARGON_REV"
python3 ../scripts/prepare-enhanced.py
# Ensure no unrestricted UPnP window before initial setup.
sed -i -E "s/^([[:space:]]*option enabled[[:space:]]+).*/\10/" feeds/packages/net/miniupnpd/files/upnpd.config
# feeds may run oldconfig and discard packages that have not been indexed yet.
cp ../config/zn-m2.diffconfig .config
if [[ ${ENABLE_CCACHE:-false} == true ]]; then printf '%s\n' CONFIG_DEVEL=y CONFIG_CCACHE=y >> .config; fi
if [[ ${BUILD_IMAGEBUILDER:-false} == true ]]; then echo CONFIG_IB=y >> .config; fi
make defconfig
if [[ ${ENABLE_CCACHE:-false} == true ]]; then
    grep -Fxq CONFIG_DEVEL=y .config
    grep -Fxq CONFIG_CCACHE=y .config
fi
if [[ ${BUILD_IMAGEBUILDER:-false} == true ]]; then grep -Fxq CONFIG_IB=y .config; fi
./scripts/diffconfig.sh > ../effective.diffconfig
grep -E '^(CONFIG_TARGET_qualcommax_ipq60xx_DEVICE|CONFIG_USE_APK|CONFIG_PACKAGE_(.*ath11k|wpad|.*fullcone|gecoosac|luci-app-gecoosac|miniupnpd|kmod-qca-nss-ecm|ddns-scripts|luci-proto-wireguard))' .config
grep -qx CONFIG_TARGET_qualcommax_ipq60xx_DEVICE_zn_m2=y .config
grep -qx CONFIG_USE_APK=y .config

missing=0
for pkg in luci-theme-argon luci-theme-bootstrap luci-app-argon-config luci-i18n-argon-config-zh-cn luci-app-{ttyd,wol,nlbwmon,samba4} luci-i18n-{ttyd,wol,nlbwmon,samba4}-zh-cn ttyd etherwake nlbwmon samba4-server iperf3 htop nano mtr-nojson curl gecoosac luci-app-gecoosac luci-i18n-gecoosac-zh-cn miniupnpd-nftables luci-app-upnp luci-i18n-upnp-zh-cn luci-app-ddns ddns-scripts-cloudflare ddns-scripts-dnspod ddns-scripts-dnspod-v3 luci-proto-wireguard kmod-wireguard kmod-qca-nss-ecm kmod-usb3 uhttpd-mod-ubus; do
    grep -qx "CONFIG_PACKAGE_$pkg=y" .config || { echo "::error::Missing $pkg"; missing=1; }
done
if grep -E '^CONFIG_PACKAGE_([^=]*(ath11k|fullcone|lucky|turboacc)|wpad[^=]*|hostapd[^=]*)=y$' .config; then exit 1; fi
exit "$missing"
