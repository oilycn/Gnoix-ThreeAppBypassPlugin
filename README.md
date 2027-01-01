# Gnoix-ThreeAppBypassPlugin

[Gnoix](https://github.com/oilycn/Gnoix) 的 **无界面后台插件**，只做一件事：在免费 Apple ID 安装独立自签应用被 3 应用上限拦截时，自动移除限制标记并让宿主重试安装。

## 功能

- 无独立 Tab / 无设置页面，只向宿主注册 `GnoixThreeAppBypassProviding` 后台能力
- 宿主在免费 Apple ID 安装被 `installd` 的 3 应用上限拦截时，自动调用 `executeBypass()`，成功后重试安装一次
- 自动获取并校验当前机型 / 系统 Build 对应的 lara-f2 签名 Profile（Ed25519 + SHA-256），本地缓存；支持自定义镜像
- 仅包含 lara-f2 最小链路：
  1. 数据型内核读写（ANE F2）
  2. 沙盒逃逸
  3. 对带 `embedded.mobileprovision` 且确实含有 `com.apple.installd.validatedByFreeProfile` 的应用执行 APFS 属主修改
  4. 删除该 xattr，并恢复原始 `uid:gid`
- 不启用 RemoteCall、VFS、字体替换、OTA、文件管理、App Decrypt 等其他功能

## 兼容性

- **仅支持 iOS 27.0 – 27.2.1**，且 lara-f2 签名 Profile 数据库收录的机型和系统 Build
- 需要 **Gnoix 宿主 Build 227+**（包含无界面 3 App 能力接口、设置入口和安装失败自动重试逻辑）
- 内核漏洞操作仍可能导致设备重启，使用前请确认风险

## 安装

1. 将 Gnoix 宿主更新到 **Build 227 或更高版本**；
2. 将插件更新到 **1.2.8 或更高版本**（Gnoix 插件更新源会分发 `ThreeAppBypassPlugin.gnoixplugin`）；
3. 在 Gnoix 中打开：**容器 → 设置 → 签名与证书 → 3 App 自动突破**，确认 Profile 状态与「安装超过限制时自动突破」已开启。

设置项：

- **安装超过限制时自动突破**：默认开启；安装被 3 应用上限拦截时自动执行并重试安装
- **自动联网获取签名 Profile**：默认开启；关闭后仅使用本地缓存
- **刷新 Profile**：手动检查/刷新当前设备签名 Profile
- **自定义 Profile 镜像**：可选，仍用内置 Ed25519 公钥验签
- 成功执行内核突破后会显示「退出 Gnoix 以还原沙盒」入口，建议安装完成后重启一次 Gnoix

## 构建

本插件需要放入 Gnoix 宿主工程并使用宿主的插件构建脚本编译。当前仓库源码结构与 Gnoix 内的 `ThreeAppBypassPlugin/` 目录一致：

```bash
# 1. 在 Gnoix 工程根目录放置插件源码（目录名必须为 ThreeAppBypassPlugin）
git clone https://github.com/oilycn/Gnoix-ThreeAppBypassPlugin.git ThreeAppBypassPlugin

# 2. 同步插件 Info.plist
cp ThreeAppBypassPlugin/ThreeAppBypassPlugin-Info.plist PluginSupport/ThreeAppBypassPlugin-Info.plist

# 3. 编译打包（Gnoix 主工程需包含 ThreeAppBypassPlugin target 与共享 Scheme）
./scripts/build_plugins.sh ThreeAppBypassPlugin
```

产物：`dist/plugins/ThreeAppBypassPlugin.gnoixplugin`。

> 注：Gnoix 宿主 Build 227+ 的 `PluginKit/Plugin/GnoixPluginCapability.swift` 提供 `GnoixThreeAppBypassProviding` 能力接口与注册方法；宿主侧自动触发逻辑位于 `Gnoix/AutoSign/Managers/AutoSignManager+ThreeAppBypass.swift` 与 `AutoSignManager+Install.swift`。

## 工作原理与安全边界

- 限制标记是 installd 写入 App 包目录的扩展属性 `com.apple.installd.validatedByFreeProfile`，免费 Apple ID 签名应用会被计入 3 个独立安装名额；
- 插件只对确实含有该 xattr 的应用执行 APFS ownership 变更与删除，完成后恢复原始属主；
- 每次新安装/续签一批应用后系统可能重新写入标记，因此后续安装再次触发宿主自动调用；
- 沙盒逃逸作用于当前 Gnoix 宿主进程；1.2.8 起尝试将已逃逸的 read-write extension 置为零长度并 consume 目标路径 token，优先尝试直接删除 xattr
- 每次运行结束会还原沙盒扩展改写并调用 `ds_fini()` 清理内核会话/carrier，但仍建议重启宿主还原沙盒；
- 不解除 10 个 App ID 上限，也不延长 7 天签名有效期。

## 许可

- 本项目按 **GNU Affero General Public License v3.0（AGPL-3.0）** 开源，详见 [LICENSE](./LICENSE)。
- 上游 lara-f2 与 Terminus 衍生部分许可与修改说明见 [NOTICE](./NOTICE) 及 `Sources/Licenses/`。
- `GnoixPluginKit` 插件 SDK 采用 MIT 许可。

## 免责声明

本项目为独立安全研究/自签工具插件，与 Apple Inc. 无关联。使用本项目可能造成设备不稳定、重启、数据损坏或违反 Apple 使用条款；请仅在你有权测试的设备上使用，风险自负。
