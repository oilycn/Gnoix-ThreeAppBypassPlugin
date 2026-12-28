//
//  ThreeAppBypassPluginEntry.swift
//  ThreeAppBypassPlugin
//
//  无界面后台插件入口：只向宿主注册 3 App 突破能力提供者，不创建任何 Tab/设置页。
//

import Foundation
import GnoixPluginKit

@objc(GnoixThreeAppBypassPlugin)
public final class GnoixThreeAppBypassPluginEntry: NSObject, GnoixPluginEntryPoint {
    @MainActor
    public static func register() {
        GnoixPluginCapabilityRegistry.shared.registerThreeAppBypassProvider(ThreeAppBypassProvider())
    }
}
