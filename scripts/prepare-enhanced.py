"""Apply the exact Run 3 build-time changes in a disposable, indexed OpenWrt tree."""
from pathlib import Path
from shutil import move

# The pinned LuCI feed has its own older Argon. Keep a single recipe for each name.
old = Path('package/feeds/luci/luci-theme-argon')
if old.is_symlink():
    old.unlink()
elif old.exists():
    raise SystemExit('Expected a feed symlink, refusing to replace a real directory')
argon = Path('package/luci-theme-argon')
assert 'PKG_VERSION:=3.2.3' in (argon/'Makefile').read_text()
assert (argon/'po/zh_Hans/argon-config.po').is_file()
assert (argon/'root/usr/share/luci/menu.d/luci-app-argon-config.json').is_file()
assert 'set luci.main.mediaurlbase=/luci-static/argon' in (argon/'root/etc/uci-defaults/30_luci-theme-argon').read_text()
# Argon 3 embeds the whole settings UI. Only its same-release empty migration APK
# may coexist. Surface it as a top-level recipe even on shallow package scans.
compat = argon/'compat/luci-app-argon-config'
assert 'PKG_VERSION:=3.2.3' in (compat/'Makefile').read_text()
move(compat, Path('package/luci-app-argon-config'))

# Use OpenWrt's own disabled-services argument, also for per-device roots.
for name in ['package/Makefile', 'include/image.mk']:
    f = Path(name)
    lines = f.read_text().splitlines(keepends=True)
    i, = [i for i, line in enumerate(lines) if '$(call prepare_rootfs,' in line and '$(TOPDIR)/files)' in line]
    lines[i] = lines[i].replace('$(TOPDIR)/files)', '$(TOPDIR)/files,samba4 ttyd gecoosac miniupnpd)')
    f.write_text(''.join(lines))
# Defense in depth: an accidental service start before provisioning should not
# open a terminal. The private setup enables it only behind management ACLs.
ttyd = Path('feeds/packages/utils/ttyd/files/ttyd.config')
assert "option command '/bin/login'" in ttyd.read_text()
ttyd.write_text("""config ttyd
	option enable '0'
	option interface '@lan'
	option port '7681'
	option ipv6 '0'
	option check_origin '1'
	option url_arg '0'
	option command '/bin/login'
""")
# Include only the pinned profile's optional packages in this firmware.
for name in ['luci-app-ttyd','luci-app-nlbwmon','luci-app-wol','luci-app-samba4']:
    assert list((Path('feeds/luci/applications')/name/'po/zh_Hans').glob('*.po')), name
