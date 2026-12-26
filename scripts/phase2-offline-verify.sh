#!/usr/bin/env bash
set -euo pipefail
cd "${1:?candidate directory required}"
sha256sum -c SHA256SUMS.txt
python3 - <<'PY'
from pathlib import Path
import json, hashlib, tarfile, re
def one(pattern):
    files=list(Path('.').glob(pattern))
    assert len(files)==1,files
    return files[0]
profile=json.loads(Path('profiles.json').read_text())
assert profile['target']=='qualcommax/ipq60xx'
board=profile['profiles']['zn_m2']
assert 'zn,m2' in board['supported_devices']
for kind in ('factory.ubi','sysupgrade.bin'):
    f=one('*zn_m2*'+kind)
    h=hashlib.sha256(f.read_bytes()).hexdigest()
    assert any(i['name']==f.name and i['sha256']==h for i in board['images'])
    assert 0<f.stat().st_size<96.5*1024**2
    if kind=='factory.ubi':
        assert f.read_bytes()[:4]==b'UBI#' and f.stat().st_size%131072==0
    else:
        with tarfile.open(f) as tf:
            for name in ['kernel','root']:
                assert any(m.name.endswith('/'+name) and m.size>0 for m in tf)
    print(f,f.stat().st_size,h)
pkgs={line.split()[0]:line.split()[-1] for line in one('*.manifest').read_text().splitlines() if line.strip()}
required="""kernel uhttpd uhttpd-mod-ubus firewall4 ppp-mod-pppoe luci-app-gecoosac gecoosac luci-i18n-gecoosac-zh-cn kmod-usb3 kmod-usb-dwc3 kmod-usb-dwc3-qcom kmod-usb-storage kmod-fs-ext4 kmod-fs-exfat kmod-qca-nss-ecm kmod-qca-nss-drv kmod-qca-nss-drv-pppoe nss-firmware-ipq60xx miniupnpd-nftables luci-app-upnp luci-i18n-upnp-zh-cn luci-app-ddns ddns-scripts-cloudflare ddns-scripts-dnspod ddns-scripts-dnspod-v3 kmod-wireguard wireguard-tools luci-proto-wireguard""".split()
if 'ARGON_REV=' in Path('sources.lock').read_text():
    required += "luci-theme-argon luci-theme-bootstrap luci-app-argon-config luci-i18n-argon-config-zh-cn ttyd etherwake nlbwmon samba4-server iperf3 htop nano mtr-nojson curl".split()
    for app in ("ttyd","wol","nlbwmon","samba4"):
        required += ["luci-app-"+app,"luci-i18n-"+app+"-zh-cn"]
    assert pkgs.get('luci-theme-argon','').startswith('3.2.3-')
missing=set(required)-pkgs.keys()
bad=[k for k in pkgs if re.search('ath11k|wpad|hostapd|ipq-wifi|lucky|fullcone|turboacc|shortcut-fe|kmod-mac80211',k)]
assert not missing and not bad,(missing,bad)
assert pkgs['kernel'].startswith('6.12.122')
assert pkgs['gecoosac'].startswith('2.2.20251015')
for k in ('uhttpd','uhttpd-mod-ubus'):
    assert '93b05e0b' in pkgs[k],pkgs[k]
assert 'CONFIG_USE_APK=y' in Path('build.config').read_text()
print('PASS: offline only, no flashing authorization')
PY
