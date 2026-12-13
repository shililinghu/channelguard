# ChannelGuard / 信道护航

Windows x64 网络信道管理工具：本地代理、应用进程分流、独立浏览器环境和网络诊断。

## 0.2.2 · 夜航

- 主窗口采用深色原生标题栏和夜航配色。
- 可选接入本机 Clash Verge。仅检查混合端口、运行模式和监听程序，节点与规则继续在 Clash Verge 中管理。握手成功后，可在工作台选择信道并启动。规则模式可能直连，请核对实际出口。
- OpenClaw 默认为关闭。升级时旧接入会备份并停用，需要时可在插件页重新开启。
- Windows 登录自启设置会标明是否指向当前版本。

本次更新提供源码。已有 Releases 中的旧版安装包不会随源码更新。

## 运行

如需已打包的旧版本，从 Releases 下载 Windows ZIP，完整解压后双击 ChannelGuard.exe。包含运行依赖，不能只复制 EXE。首次启动创建全新的本地配置；需要用户自行识别网络、选择出口并填写自己的代理凭证。系统分流驱动需要管理员权限。

程序运行时读取本机网络以实现管理功能，这些数据保存在使用者本地，不是仓库或发行包内置的样例。

## 从源码运行 0.2.2

先准备运行依赖。仓库不包含 EXE、DLL 或系统驱动。可从项目的 [Windows 发行包](https://github.com/shililinghu/channelguard/releases) 提取 `_internal/vendor`，放在 `main.py` 旁边。只需复制该目录。请先验证发行包的 SHA-256，再核对依赖。缺少 `vendor/mihomo.exe` 时主窗口无法启动。

此版本本地验证使用 Mihomo v1.19.33 和 WinDivert 2.2.2-A。以下是验证时的文件 SHA-256，若不同请先检查版本与来源。

| 文件 | SHA-256 |
| --- | --- |
| `vendor/mihomo.exe` | `926bfea2ce48a247d6a7ce4cf641980e416202d5e40fe4ee5c949089ace0e197` |
| `vendor/process_router/ChannelGuardRoute.dll` | `74647f3d37754f473b27e60f9bc2b9428ac343636339e47a153c1fde8ab843d4` |
| `vendor/process_router/WinDivert.dll` | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `vendor/process_router/WinDivert64.sys` | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |

在 Windows 上使用独立的数据目录启动，以免读取之前的个人设置。

Python 3.10+：

```powershell
python -m pip install -r requirements.txt
python -m playwright install chromium
python main.py --data-dir .\data
```


单元测试：`python -m unittest discover -s tests -v`。
打包：`python build.py`；压缩：`python build.py --archive-only`。

## 虚构示例

[examples/channel.example.json](examples/channel.example.json) 使用文档专用地址 192.0.2.10、虚构名称和占位凭证，仅解释格式，不能作为实际可联网节点。示例不来自任何真实用户、设备或网络。

## 隐私与限制

参见 [PRIVACY.md](PRIVACY.md) 和 [KNOWN_LIMITATIONS.txt](KNOWN_LIMITATIONS.txt)。本公开版不包含真实配置、订阅、代理密码、连接记录、设备识别信息或旧的本机验收报告。应用源码遵循 GPL-3.0；第三方组件保留原许可证。
