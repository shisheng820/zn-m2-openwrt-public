# 兆能 ZN-M2 · OpenWrt 25.12 满血 NSS 有线主路由

适用于高通 IPQ6018 的自维护固件，基于 LiBwrt 25.12 NSS 分支，内核 Linux 6.12.122。集成集客 AC、Argon 3.2.3 和 USB 支持，适合由主路由负责拨号、转发和管理外接 AP 的网络。**本机不提供 Wi-Fi**，需要机身无线功能的用户请选用其他固件。

## 刷前先看

- 推荐扩容至 **512 MB 或 1 GB 内存**。本项目面向采用 **96.5 MiB 大分区 U-Boot** 的设备。请先核实实际分区布局，原厂小分区或布局不明时不要刷入。
- **先备份全部分区，单独保存本机 ART 校准分区**，将备份复制到设备外并确认能恢复。发布包不含引导器。
- 首次启动请隔离外网，用电脑直连 LAN 设置管理员口令，再接入现有网络。集客 AC、Samba、ttyd 和 UPnP 默认停用，按需启用。

## 下载与核验

在仓库的 **Releases** 页面下载固件和同一版本的 `SHA256SUMS.txt`。在下载目录执行 `sha256sum -c SHA256SUMS.txt --ignore-missing`，确认所选镜像显示 OK。Windows 可用 `Get-FileHash .\固件文件名 -Algorithm SHA256` 与发布页逐字核对。

| 文件 | 用途 |
| --- | --- |
| `*factory.ubi` | 首刷，仅用于明确支持该格式和分区布局的引导器 |
| `*sysupgrade.bin` | 从兼容的 OpenWrt 系统升级。跨分支建议不保留配置，兼容性检查失败时不要强刷 |
| `*.manifest`、`profiles.json` | 查看软件包版本、目标机型和镜像摘要 |
| `build.config`、`effective.diffconfig`、`*.lock` | 核对本次构建的配置及源码版本 |

## 功能与限制

- 集成 NSS 固件、驱动、ECM 和 PPPoE 支持。实际加速效果取决于流量类型与网络配置，部分加速流量可能未计入软件统计。
- 集客 AC 管理外接 AP。内置 USB 3.0、存储、ext4、exFAT、Samba、WireGuard、DDNS、网络唤醒和流量统计。
- 使用 firewall4，移除上游默认 FullCone 补丁。uHTTPd 固定到已修复 [GHSA-788h-w5m4-j5xv](https://github.com/openwrt/uhttpd/security/advisories/GHSA-788h-w5m4-j5xv) 的版本。离线检查覆盖镜像结构、大小、摘要与关键软件包，无法替代实机测试。

## 在 GitHub Actions 复现构建

1. Fork 仓库并启用 Actions。在对应发布标签查看源码，`config/sources.lock` 固定主树、集客 AC 和主题，`config/feeds.lock` 固定软件源，`config/zn-m2.diffconfig` 保存机型配置。
2. 选择 **Actions → ZN-M2 OpenWrt 25.12 NSS → Run workflow**，选择目标分支。复现旧版时先从相应标签创建分支。启用 `enable_ccache` 可复用 3 GB 编译缓存，勾选 `build_imagebuilder` 可额外生成 ImageBuilder。
3. 默认仅保留 Actions 构建产物 7 天。ImageBuilder 位于归档的 `imagebuilder/`。需要公开发布时勾选 `publish_release`，填写新标签或留空自动生成 `v25.12-r3-YYYYMMDD-运行编号`。
4. 编译完成后，`scripts/phase2-offline-verify.sh` 检查候选镜像。校验成功才会启动发布任务。每周上游检查只报告变更，不会自动修改锁定版本。

锁定源码和配置便于重建相同的软件组合，云端工具链和时间戳仍可能影响最终摘要。

## 致谢与许可

感谢 [LiBwrt/openwrt-6.x](https://github.com/LiBwrt/openwrt-6.x) 提供 NSS 主树、[laipeng668/luci-app-gecoosac](https://github.com/laipeng668/luci-app-gecoosac) 提供集客 AC 集成，以及 [jerrykuku/luci-theme-argon](https://github.com/jerrykuku/luci-theme-argon) 提供 Argon 主题。

本仓库原创构建脚本与配置采用 [GPL-2.0-only](LICENSE)。上游软件、NSS 固件和集客 AC 预编译组件各自遵循原有许可。
