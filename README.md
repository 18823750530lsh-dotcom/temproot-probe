# TempRootProbe

荣耀平板 Z5a（NDL-AL00）临时 root 可行性探测 APK。

只读检测：getprop、/proc/sys 值、SELinux 状态、su 痕迹、内核配置项，不修改系统。

## 安装

Releases 里的 `app-debug.apk`（debug 签名，需允许「未知来源」）。

## 构建

GitHub Actions 自动构建：push 到 main 触发，产物发布到 Release。

- AGP 8.5.2 / Gradle 8.7 / JDK 17 / compileSdk 34 / minSdk 24
- 单 Activity，无第三方依赖
