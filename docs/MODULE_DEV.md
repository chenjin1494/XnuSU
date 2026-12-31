# XnuSU 插件（模块）制作指南

本指南面向在 **UniXNU iOS / iPadOS**（`sheng` / `iPadOS 27.3.1` `24C101` / `xnu-12377` / `arm64e` / `16 KiB` 页）上开发 XnuSU 模块的开发者，前半部分通过一个 **SpringBoard Tweak** 实战跑通从零编写到真机生效的全流程，后半部分提供 `module.prop`、`Filter` plist、三阶段钩子、VFS `overlay/`、授权规则、热部署、`kern.unixnu_xnusu_diag` 诊断与常见踩坑的完整参考。

相关文档：[架构说明](ARCHITECTURE.md) · [控制协议](PROTOCOL.md) · [仓库总览](../README.md)

---

## 1. 核心模型速览

与 Android KernelSU 或传统 Rootless 越狱（`jb=1`）相比，XnuSU 插件有三个核心约束：

1. **独立隐藏根目录**：所有文件位于 `/private/var/db/.xnusu.4b8f1d7c`（短路径 `/var/db/.xnusu.4b8f1d7c`），模块目录为 `/private/var/db/.xnusu.4b8f1d7c/modules/<module-id>/`，与旧 `jb=1`（`/private/var/db/.sysdata.9c4e7a2b`）完全隔离。
2. **默认零注入（双层门禁）**：目标进程必须**同时**满足以下三项，`XnuSULoader.dylib` 才会被内核写入 `DYLD_INSERT_LIBRARIES`：
   - 处于非安全模式（`safe=0`）；
   - 命中内核 `allowlist` 规则且该规则包含 `XNUSU_PROF_TWEAK_INJECT`（`tweak`，`1 << 2`）；
   - 命中内核 `XSTF` 过滤表（由各启用模块的 `tweaks/*.plist` 汇总生成）。
3. **无须 `/bin/sh`**：精简 iPadOS 默认无 `/bin/sh`，因此模块生命周期钩子推荐编译为**原生 `arm64e` Mach-O 可执行文件**；`.sh` 仅在旧 `jb=1` 的 Procursus shell 存在时作为回退执行。

---

## 2. Quickstart：从零制作并部署一个 SpringBoard Tweak

本节复用仓库现有 [modules/sheng-display-fixes/](../modules/sheng-display-fixes/build_module.py) 的编译与打包模式（`arm64e` + `-Wl,-segalign,0x4000` + `codesign --pagesize 16384`），演示一个最小 SpringBoard Tweak 插件 `hello-sb-tweak`。

### 2.1 目录准备

在宿主机新建工作目录（任意临时目录即可）：

```sh
mkdir -p hello-sb-tweak/tweaks
```

编写 `hello-sb-tweak/module.prop`：

```ini
id=hello-sb-tweak
name=Hello SpringBoard Tweak
version=1.0.0
versionCode=1
author=YourName
description=Minimal arm64e SpringBoard tweak example for XnuSU.
```

> 关键约束：`id` 必须与模块目录名一致，且仅包含 `[A-Za-z0-9_.-]`、长度 `< 64`、不得包含 `..` 或等于 `.`/`..`。

### 2.2 编写 Tweak 源码与 Filter plist

编写 `hello-sb-tweak/HelloSBTweak.m`（遵循零文件日志、仅使用 `os_log` 或内存状态）：

```objc
#import <Foundation/Foundation.h>
#import <os/log.h>

__attribute__((constructor))
static void hello_sb_tweak_init(void) {
    os_log(OS_LOG_DEFAULT, "[hello-sb-tweak] loaded into %{public}@ (pid=%d)",
           [[NSBundle mainBundle] bundleIdentifier], getpid());
}
```

编写与 dylib **同名**的过滤配置 `hello-sb-tweak/tweaks/HelloSBTweak.plist`：

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Filter</key>
    <dict>
        <key>Bundles</key>
        <array>
            <string>com.apple.springboard</string>
        </array>
    </dict>
</dict>
</plist>
```

### 2.3 编译与 16 KiB 页签名

iPadOS 27 `24C101` 运行于 **16 KiB CPU 页 + `arm64e`**，必须同时传 `-Wl,-segalign,0x4000` 和 `codesign --pagesize 16384`，否则 AMFI / `dyld` 会拒绝加载：

```sh
SDK="$(xcrun --sdk iphoneos --show-sdk-path)"
CLANG="$(xcrun --sdk iphoneos --find clang)"

"$CLANG" \
  -arch arm64e \
  -miphoneos-version-min=17.0 \
  -isysroot "$SDK" \
  -dynamiclib -fobjc-arc -O2 \
  -Wall -Wextra \
  -Wl,-segalign,0x4000 \
  -Wl,-install_name,@rpath/HelloSBTweak.dylib \
  -framework Foundation \
  hello-sb-tweak/HelloSBTweak.m \
  -o hello-sb-tweak/tweaks/HelloSBTweak.dylib

codesign --force --sign - \
  --identifier org.example.hellosbtweak \
  --pagesize 16384 \
  hello-sb-tweak/tweaks/HelloSBTweak.dylib

codesign --verify --strict hello-sb-tweak/tweaks/HelloSBTweak.dylib
```

如果插件直接复用 `UniXNU-sheng/tools/rootless-jb/src/` 中的源码，可直接参考 [modules/sheng-display-fixes/build_module.py](../modules/sheng-display-fixes/build_module.py) 调用现有构建脚本并传入 `--out-dir`：

```sh
python3 XnuSU/modules/sheng-display-fixes/build_module.py
# 输出至 XnuSU/out/modules/sheng-display-fixes/
```

### 2.4 确认目标进程已获得注入授权

在设备上（SSH `root@127.0.0.1:12222`）查看现有规则：

```sh
/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu allow list
```

`sheng` 实机通常已存在零 `root` 的 `SpringBoard` 规则（`id=2`）：

```sh
# 若尚未添加，可执行以下命令（只给 module + tweak，不给 root/no-sandbox）：
/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu allow add \
  --id 2 \
  --path /System/Library/CoreServices/SpringBoard.app/SpringBoard \
  --mode signing-id \
  --signing-id com.apple.springboard \
  --profile module,tweak \
  --note "SpringBoard tweaks"
```

### 2.5 热部署到平板并生效

`unixnu-sh` **不支持 `scp`，也不支持远端管道 `|`**，请用标准输入重定向逐文件上传并保持原子权限（先传 `.tmp` 再 `mv`）：

```sh
SSH="ssh -o BatchMode=yes -o ConnectTimeout=5 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p 12222 root@127.0.0.1"
MOD="/private/var/db/.xnusu.4b8f1d7c/modules/hello-sb-tweak"

$SSH "mkdir -p $MOD/tweaks"
$SSH "cat > $MOD/module.prop.tmp" < hello-sb-tweak/module.prop
$SSH "cat > $MOD/tweaks/HelloSBTweak.plist.tmp" < hello-sb-tweak/tweaks/HelloSBTweak.plist
$SSH "cat > $MOD/tweaks/HelloSBTweak.dylib.tmp" < hello-sb-tweak/tweaks/HelloSBTweak.dylib
$SSH "chmod 0644 $MOD/module.prop.tmp $MOD/tweaks/HelloSBTweak.plist.tmp"
$SSH "chmod 0755 $MOD/tweaks/HelloSBTweak.dylib.tmp"
$SSH "mv $MOD/module.prop.tmp $MOD/module.prop"
$SSH "mv $MOD/tweaks/HelloSBTweak.plist.tmp $MOD/tweaks/HelloSBTweak.plist"
$SSH "mv $MOD/tweaks/HelloSBTweak.dylib.tmp $MOD/tweaks/HelloSBTweak.dylib"
```

通知 `xnusud` 重新扫描模块、重建 `tweaks.bin` 与 `.tweak-manifest.plist`，并重启 `SpringBoard` 使新 dylib 注入：

```sh
# 启用模块（若此前禁用过）并触发 xnusud reload（xnusu module enable/disable 会自动发 SIGUSR1）
$SSH "/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu module list"
$SSH "/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu module enable hello-sb-tweak"
$SSH "/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu kernel tweaks"

# 重启 SpringBoard（先查 PID，不要使用管道）
$SSH "ps"
$SSH "kill <SpringBoard-PID>"
```

验证是否加载成功：

```sh
$SSH "sysctl -n kern.unixnu_xnusu_diag"
```

若 `injects` 递增且 `sb_exec` 末尾记录 `r=0 v=1 add=1`，同时 `hdeny` 未异常增长，说明 `XnuSULoader.dylib` 与模块过滤已命中。可通过 `XnuSUManager` App 的「模块」页确认模块已显示为启用，或在设备上检查日志 `cat /private/var/db/.xnusu.4b8f1d7c/var/log/xnusud.log`。

---

## 3. 模块目录结构与 `module.prop` 规范

```text
/private/var/db/.xnusu.4b8f1d7c/modules/<module-id>/
├── module.prop            # 必填：元数据（最大键名 31 B）
├── disable                # 可选标记文件：存在则模块禁用（保留目录）
├── remove                 # 可选标记文件：存在则下次扫描删除整个目录
├── update                 # 可选标记文件：记录 XNUSU_MOD_FLAG_UPDATE
├── post-fs-data           # 可选：原生可执行钩子（优先于 .sh，同步等待 ≤15 s）
├── post-fs-data.sh        # 可选：Shell 回退钩子（仅当 Procursus sh 存在时执行）
├── service                # 可选：后台服务原生可执行文件（kqueue 托管）
├── service.sh             # 可选：后台服务 Shell 回退
├── boot-completed         # 可选：启动完成原生可执行钩子（同步等待 ≤15 s）
├── boot-completed.sh      # 可选：启动完成 Shell 回退
├── customize / .sh        # 可选：ZIP 安装/升级时在 staging 目录内执行（非零退出回滚）
├── uninstall / .sh        # 可选：模块移除前执行（删目录前运行）
├── action / .sh           # 可选：由 CLI/Manager/WebUI 触发，捕获输出（≤15 s）
├── webroot/               # 可选：离线管理面板（入口 index.html，经 xnusu-mod://<id>/ 只读加载）
│   └── index.html
├── overlay/               # 可选：per-process VFS 虚拟覆盖树
│   └── <abs-target-path>  # 例：overlay/private/var/foo/bar.conf -> /private/var/foo/bar.conf
└── tweaks/                # 可选：XnuSULoader 注入插件（dylib 与 plist 必须同名）
    ├── MyTweak.dylib
    └── MyTweak.plist
```

### 3.1 `module.prop` 字段与上限（`core/module.c` / `include/xnusu/types.h`）

| 字段 | 必填 | 长度/类型上限 | 说明 |
| --- | --- | --- | --- |
| `id` | 是 | `< 64 B` | 字符集 `[A-Za-z0-9_.-]`；禁含 `..`、不得为 `.`/`..`；**必须与目录名完全一致**（否则 `xnusud` 跳过） |
| `name` | 否 | `< 96 B` | 显示名；留空时默认回退为 `id` |
| `version` | 否 | `< 32 B` | 语义化版本字符串 |
| `versionCode` | 否 | 十进制 `uint32_t` | 出现该键时不得为空或含非数字字符，否则解析报错跳过模块 |
| `author` | 否 | `< 64 B` | 作者名 |
| `description` | 否 | `< 160 B` | 简介（供 CLI 和 Manager 展示） |
| `updateJson` | 否 | `< 256 B` | 仅允许 `https://` 地址，供 Manager **手动**检查更新（对比 `versionCode`，不自动后台下载） |

空行和 `#` 开头的注释行会被忽略；键值两侧空白自动裁剪。

### 3.2 模块标志位（`XNUSU_MOD_FLAG_*`）

| 标志位 | 值 | 含义 |
| --- | --- | --- |
| `XNUSU_MOD_FLAG_DISABLED` | `1 << 0` | 存在 `disable` 文件 |
| `XNUSU_MOD_FLAG_REMOVE` | `1 << 1` | 存在 `remove` 文件（扫描时立即 `remove_tree` 删除目录） |
| `XNUSU_MOD_FLAG_UPDATE` | `1 << 2` | 存在 `update` 文件 |
| `XNUSU_MOD_FLAG_OVERLAY` | `1 << 3` | 存在 `overlay` 目录 |
| `XNUSU_MOD_FLAG_TWEAKS` | `1 << 4` | 存在 `tweaks` 目录 |
| `XNUSU_MOD_FLAG_POST_FS_DATA` | `1 << 5` | 存在可执行 `post-fs-data` 或常规文件 `post-fs-data.sh` |
| `XNUSU_MOD_FLAG_SERVICE` | `1 << 6` | 存在可执行 `service` 或常规文件 `service.sh` |
| `XNUSU_MOD_FLAG_BOOT_COMPLETE` | `1 << 7` | 存在可执行 `boot-completed` 或常规文件 `boot-completed.sh` |
| `XNUSU_MOD_FLAG_CUSTOMIZE` | `1 << 8` | 存在可执行 `customize` 或常规文件 `customize.sh` |
| `XNUSU_MOD_FLAG_UNINSTALL` | `1 << 9` | 存在可执行 `uninstall` 或常规文件 `uninstall.sh` |
| `XNUSU_MOD_FLAG_ACTION` | `1 << 10` | 存在可执行 `action` 或常规文件 `action.sh` |
| `XNUSU_MOD_FLAG_WEBROOT` | `1 << 11` | 存在 `webroot/index.html` |

模块仅在 `safe_mode == false` 且未设置 `DISABLED` / `REMOVE` 时处于激活状态。

---

## 4. Tweak 插件与 `Filter` plist 完整参考

### 4.1 过滤机制（双端协作）

1. **内核端（`XSTF` 粗筛）**：`xnusud` 扫描所有启用模块的 `tweaks/*.plist`，通过 `xnusu_tweak_filter_parse_simple()` 提取顶层 `<key>Filter</key><dict>...</dict>` 下的 `Bundles`、`Executables`、`Mode`、`Classes`，打包成 `tweaks.bin`（最多 `XNUSU_MAX_TWEAK_RULES = 64` 条，每条最多 `4` 个 bundle + `4` 个 exec，单串 `< 64 B`）并推送给内核 `XNUSU_CMD_SET_TWEAK_FILTERS`。
   - `Mode=Any`（默认）：`OR` 模式自动按每批最多 `4` 个 bundle / `4` 个 exec 拆分进多条内核规则，避免截断；
   - `Mode=All`：`AND` 模式单条上限为 `4` 个 bundle 且 `4` 个 exec，超过返回 `XNUSU_ERR_FULL`；
   - **`OR + Classes` 防退化规则**：当 `plist` 同时写了显式目标（`Bundles`/`Executables`）与 `Classes` 时，内核不会将其退化为匹配所有进程的通配规则（只有完全无 `Bundles`/`Executables` 且含 `Classes` 时才会放行内核粗筛，最终仍由用户态 `NSClassFromString` 精筛）。
2. **用户态端（`XnuSULoader.dylib` 精筛）**：
   - 优先读取 `xnusud` 预编译的 `/private/var/db/.xnusu.4b8f1d7c/modules/.tweak-manifest.plist`（`<array><dict><key>dylib</key>...<key>plist</key>...</dict></array>`），仅在 manifest 缺失时才遍历 `modules/` 目录；
   - 仅加载前缀为 `/private/var/db/.xnusu.4b8f1d7c/modules/` 且**同名 `.dylib` 与 `.plist` 同时存在**的条目；
   - 使用 `dlopen(path, RTLD_LAZY | RTLD_GLOBAL)` 加载。

### 4.2 `Filter` plist 支持的键

| 键名 | 类型 | 内核 `XSTF` 使用 | `XnuSULoader` 使用 | 说明 |
| --- | --- | --- | --- | --- |
| `Bundles` | `array<string>` | 是（比对 `signing_id`） | 是（比对 `mainBundle.bundleIdentifier`） | 推荐用于 App / SpringBoard |
| `Executables` | `array<string>` | 是（比对可执行文件名 basename） | 是（比对 `_NSGetExecutablePath` basename） | 适用于 CLI / daemon / 探针 |
| `Mode` | `string` | 是 | 是 | `"All"`（大小写不敏感）为 AND，其余为 OR |
| `Classes` | `array<string>` | 仅置 `has_classes=1` | 是（`NSClassFromString`） | 慎用单独 `Classes`，会扩大内核粗筛范围 |
| `CoreFoundationVersion` | `array<number>` | 否 | 是 | `[min]` 或 `[min, max)`，按 `kCFCoreFoundationVersionNumber` 过滤 |

> 解析器限制：`xnusu_tweak_filter_parse_simple()` 是极简注释感知 XML 解析器，**只认标准 XML plist 文本**（不支持 `bplist00` 二进制 plist），且单个过滤串长度上限 `63 B`（内核态）/ `127 B`（解析态），每类最多 `16` 项。

### 4.3 `XnuSULoader` 保护名单、环境变量与隐藏路径可见性

- **内置拒绝名单（永不加载 tweak）**：`launchd`、`amfid`、`trustd`、`securityd`、`xnusud`、`xnusu`、`su`、`ReportCrash`、`osanalyticshelper`、`xpcproxy`、`reboot-fastboot`。
- **运行时环境变量**：
  - `DISABLE_XNUSU_TWEAKS`（任意值）：跳过本次进程的 tweak 加载；
  - `XNUSU_LOADER_DEBUG`（任意值）：`dlopen` 失败时向 `stderr` 打印 `[XnuSULoader] dlopen failed ...`。
- **最小隐藏路径可见性（`xnusu_k_tweak_allow_hidden_path()`）**：仅有 `XNUSU_PROF_TWEAK_INJECT` 而无 `ROOT` 的进程（如 `SpringBoard`）在非安全模式下**只允许**访问：
  - `/.safe_mode`
  - `/usr/lib/XnuSULoader.dylib`
  - `/modules`、`/modules/`、`/modules/*`
  - `/moddata/<valid-mod-id>/config.json`（只读；`mac_vfs.c` 仍限制写操作仅 `uid=0`）
  - 含 `//`、`/../`、`/./`、末尾 `/.` 或 `/..` 的路径一律拒绝；对 `allowlist.bin`、`xnusud.log` 等其他路径均返回 `ENOENT`。
- **零文件日志原则**：被注入进程（尤其沙箱/系统服务）不得假设可写文件日志；诊断请用 `os_log` 或内存状态。

### 4.4 架构与签名要求

- **目标进程为 `arm64e` 时**（如 `SpringBoard`）：dylib 必须编为 `arm64e`，链接 `-Wl,-segalign,0x4000`，并用 `codesign --force --sign - --identifier <id> --pagesize 16384` 签名；
- **面向多架构或含 `arm64` 进程时**：可构建 FAT `arm64 + arm64e`（参见 `XnuSU/scripts/build.py` 中 `XnuSULoader.dylib` 的构建方式），且同样使用 `--pagesize 16384`；
- **避免使用 C++/ObjC 静态副作用**：构造函数（`__attribute__((constructor))`）中应尽快返回，避免阻塞进程主启动路径或触发 watchdog 超时。

---

## 5. 三阶段钩子参考（Native Mach-O / `.sh`）

所有钩子仅在 `safe_mode == false` 且模块激活时由 `xnusud` 执行，顺序为 `post-fs-data` → `service` → `boot-completed`。`stdout` / `stderr` 会重定向到 `/private/var/db/.xnusu.4b8f1d7c/var/log/xnusud.log`。

| 阶段 | 文件名（优先级） | 执行方式 | 超时 / 生命周期 |
| --- | --- | --- | --- |
| 1 | `post-fs-data` > `post-fs-data.sh` | 同步等待完成 | `15 s`，超时先发 `SIGTERM`，等 `200 ms` 后 `SIGKILL` |
| 2 | `service` > `service.sh` | 异步启动 | 由 `kqueue`（`EVFILT_PROC` `NOTE_EXIT`）回收；`xnusud` 退出时发 `SIGTERM` |
| 3 | `boot-completed` > `boot-completed.sh` | 同步等待完成 | `15 s`，超时机制同阶段 1 |

要点：
- **原生可执行文件**要求是普通文件且带可执行位（`chmod 0755`），使用 `arm64e` + `-Wl,-segalign,0x4000` + `--pagesize 16384` 签名。参考 [examples/hello-module/post-fs-data.c](../examples/hello-module/post-fs-data.c)、[service.c](../examples/hello-module/service.c)、[boot-completed.c](../examples/hello-module/boot-completed.c)。
- **`.sh` 回退**仅在检测到 `/private/var/db/.sysdata.9c4e7a2b/bin/sh` 或 `/private/var/db/.sysdata.9c4e7a2b/usr/bin/bash` 可执行时才会运行；在纯 `jb=0 xnusu=1` 环境下 `.sh` 会被跳过并记日志 `skip <mod>/<stage>.sh (no Procursus sh present)`。

---

## 6. VFS 虚拟 `overlay/` 参考

`overlay/` 通过内核逐进程 VFS 重定向实现，**零额外 `bindfs` 挂载**。`xnusud` 扫描模块时自动收集规则并生成 `overlays.bin`（`XSOV`）：

| 源项形态 | 生成规则 | 默认 `scope` | 默认 `priority` | 行为 |
| --- | --- | --- | --- | --- |
| 普通文件 `overlay/a/b` | `virtual_path = "/a/b"`, `real_path = "<mod>/overlay/a/b"` | `ALL_ALLOWED (1)` | `100` | 对含 `XNUSU_PROF_MODULE_VIEW` 的进程重定向至该文件 |
| 隐藏标记 `overlay/a/b.xnusu-whiteout` | `virtual_path = "/a/b"`, `is_whiteout = 1` | `ALL_ALLOWED (1)` | `100` | 对目标进程屏蔽原路径（返回不存在） |
| 含 `.xnusu-dir-overlay` 的目录 `overlay/dir/` | `virtual_path = "/dir"`, `is_dir = 1` | `ALL_ALLOWED (1)` | `90` | 整目录映射至 `real_path`（不再递归其子项） |

限制与边界：
- 最大规则数：`XNUSU_MAX_OVERLAYS = 128`；
- 递归深度：`depth <= 16`；
- 忽略符号链接（`S_ISLNK`）与非普通文件；
- 同 `virtual_path` 下 `priority` 高者胜出；
- 仅对含 `XNUSU_PROF_MODULE_VIEW`（`module`）的允许列表会话生效；
- **不支持替换 `dyld shared cache` 中映射的系统库**，仅适用于独立文件路径、配置文件、资源和独立工具。

---

## 7. 授权规则（`allowlist`）与能力位参考

### 7.1 匹配模式（`--mode`）

| 模式 | 枚举值 | 匹配条件 | 说明 |
| --- | --- | --- | --- |
| `cdhash`（默认） | `0` | 20 B `CDHash`（常量时间比较）+ `exec_path` | 最严格；`exec_path` 仅在 `/private/var/containers/Bundle/Application/<UUID>/...` 路径前缀下支持单个 `*` 容器 UUID 通配 |
| `signing-id` | `1` | `signing_id` + `exec_path` | 适合系统进程（如 `com.apple.springboard`），跨系统更新无需重算 `CDHash` |
| `team-id` | `2` | `team_id` + `exec_path` | 显式回退选项 |

### 7.2 能力位（`--profile` 逗号分隔）

| 名称 | 位 | 含义 |
| --- | --- | --- |
| `root` | `1 << 0` | 允许 `su` / kctl 申请 `uid/gid=0` 会话（按 `(pid, pidversion)` 绑定）与访问 `XNUSU_ROOT` |
| `module` | `1 << 1` | 开启该进程的 VFS 虚拟 `overlay/` 视图 |
| `tweak` | `1 << 2` | 允许命中 `XSTF` 过滤表时插入 `XnuSULoader.dylib` |
| `full-fs` | `1 << 3` | 显式放宽沙箱文件访问限制（按需开启） |
| `no-sandbox` | `1 << 4` | 显式 MACF 沙箱豁免（谨慎使用） |
| `platform` | `1 << 5` | 仅限 `--mode cdhash` 规则；在 `csops(CS_OPS_STATUS)` 中置 `CS_PLATFORM_BINARY` |
| `manager` | `1 << 6` | 允许通过 `org.unixnu.xnusu` 调用管理命令（如 `XnuSUManager.app`），默认不授予 `root`/`no-sandbox` |
| `net-exempt` | `1 << 7` | 豁免内核动态隐身表（端口/进程/`sysctl` 隐藏） |

未指定 `--profile` 时默认 `XNUSU_PROF_DEFAULT_ROOT`（即 `root,module`）。开发纯 Tweak 插件时**请仅给 `module,tweak` 或 `tweak`**，遵循最小权限原则。

---

## 8. 部署、启停、Manager 协同与安全模式

### 8.1 `xnusu` CLI 常用命令

二进制路径：`/private/var/db/.xnusu.4b8f1d7c/usr/bin/xnusu`

```sh
xnusu status
xnusu allow list
xnusu allow add --id <N> --path <abs> --mode <cdhash|signing-id|team-id> \
  [--cdhash <40hex>] [--signing-id <sid>] [--team-id <tid>] \
  --profile <csv> [--note <text>] [--disable]
xnusu allow del <id>

xnusu module list
xnusu module install <pkg.zip>      # 安全校验并原子安装/升级（保留 moddata/<id>/）
xnusu module health                 # 查看 mod-health.json 健康告警
xnusu module action <id> [args...]  # 执行 action / action.sh 并捕获输出
xnusu module enable <id>            # 删除 disable 并向 xnusud 发 SIGUSR1
xnusu module disable <id>           # 创建 disable 并向 xnusud 发 SIGUSR1
xnusu module remove <id>            # 创建 remove 并向 xnusud 发 SIGUSR1（先跑 uninstall 再删目录）

xnusu app list                      # 流式扫描已安装用户应用/系统应用/核心服务及 CDHash
xnusu backup <out.json>             # 导出规则、模块禁用状态与自定义模板
xnusu restore <in.json>             # 恢复配置（保留已有 manager 规则）
xnusu bugreport <out.zip>           # 打包诊断包（diag/summary/health/backup/log）
xnusu respring                      # 向 SpringBoard 发 SIGTERM
xnusu reboot                        # 触发整机重启

xnusu port {list|add|del|clear}     # 动态端口隐藏规则（ports.bin / kctl 25..26）
xnusu proc {list|add|del|clear}     # 动态进程隐藏规则（hideprocs.bin / kctl 27..28）
xnusu sysctl {list|add|del|clear}   # 动态 sysctl 隐藏规则（hidesysctl.bin / kctl 29..30）
xnusu stealth status                # 查看三张隐身规则表与命中计数

xnusu overlay list           # 磁盘/规则视图
xnusu tweak list             # 过滤规则视图

xnusu kernel allow           # 读取内核当前生效 allowlist
xnusu kernel overlay         # 读取内核当前生效 overlays
xnusu kernel tweaks          # 读取内核当前生效 XSTF 过滤表
xnusu kernel inject          # 查询当前进程是否允许注入
xnusu kernel diag            # 读取 XNU 诊断串（同 kern.unixnu_xnusu_diag）
xnusu kernel log             # 读取 8 KiB 内核日志环（xnusud.log 尾部）
xnusu kernel sync            # 查看 dirty_seq / manual_safe / pending_mod_actions

xnusu safemode [on|off|status]
xnusu boot-done
```

### 8.2 与 `XnuSUManager` App 协同

在「模块」页轻点工具栏的「＋」导入 ZIP。每个模块会显示状态、版本和作者，支持的操作会在窄窗口中自动换行。模块更改待生效时，页面顶部会提示重启选项。「授权」页的「＋」用于新增规则。「诊断」页可搜索日志和复制内容，复制按钮会短暂显示「已复制」。

`XnuSUManager`（`org.unixnu.xnusu.manager`，无 `root`、无 `no-sandbox`）通过 `org.unixnu.xnusu` kctl 管理模块：
- 点击启用/禁用/移除时调用 `XNUSU_CMD_QUEUE_MOD_ACTION (16)` 入队（上限 `16`）；
- `xnusud` 定期调用 `XNUSU_CMD_POP_MOD_ACTION (17)` 消费动作，创建/删除对应 `disable`/`remove` 文件并触发重载；
- 授权列表与手动安全模式修改通过 `policy_dirty_seq` / `safe_dirty_seq` 周期性回写磁盘（`allowlist.bin` / `.safe_mode` / `state.bin`）；**`xnusu-safe=1` 启动参数触发的安全模式不会持久化落盘**；
- `.zip` 模块安装、应用扫描、模块健康、`Action` 执行、`moddata/<id>/config.json` 读写、自定义模板、备份/恢复、`bugreport.zip` 下载与 `Respring`/重启均通过 kctl `19..24` RPC 邮箱与分片槽（`<= 16 MiB`）完成（详见 [PROTOCOL.md](PROTOCOL.md)）。

### 8.2.1 `zip` 安装包校验与 `webroot/` JS API

- **`.zip` 安全约束**：单包 `<= 16 MiB`、条目 `<= 512`、单文件 `<= 32 MiB`、总解压 `<= 64 MiB`；禁止绝对路径、`..`、`//`、`\`、`.` 与符号链接；校验 CRC-32；`tweaks/*.dylib` 及原生钩子必须含 `arm64e` 切片、段对齐 `>= 16 KiB`、`LC_CODE_SIGNATURE` 页大小 `>= 16 KiB`。升级采用 `staging/<id>.new` → 原子切换，保留 `<root>/moddata/<id>/`。
- **钩子环境变量**：`customize`/`uninstall`/`action` 注入 `XNUSU_MOD_DIR`、`XNUSU_MOD_ID`、`XNUSU_MOD_DATA_DIR`、`XNUSU_OS_BUILD=24C101`（`customize` 额外注入 `XNUSU_IS_UPGRADE=0|1`）。
- **离线 `webroot/` 与 `window.xnusu` API**：仅从 `xnusu-mod://<module-id>/` 读取本模块 `webroot/`（`realpath` 防越界、拦截外部 `http/https`）。注入的 Promise API 仅包含：
  - `window.xnusu.getEnv()` → `{ moduleId, osBuild, safeMode, connected }`
  - `window.xnusu.getConfig()` → 读取 `moddata/<id>/config.json`
  - `window.xnusu.setConfig(obj)` → 写入 `moddata/<id>/config.json`（JSON 对象，`<= 40 KiB`）
  - `window.xnusu.runAction(args)` → `{ ok, exit_code, output }`（调用 `action`/`action.sh`，`15 s` 超时）
  - `window.xnusu.requestRespring()` → 弹出用户确认框后触发 `SpringBoard` 重载
  - 严禁暴露任意 `root shell`（无 `ksu.exec`）。参考 [examples/hello-module/action.c](../examples/hello-module/action.c) 与 [webroot/index.html](../examples/hello-module/webroot/index.html)。

### 8.3 安全模式（自动防砖）

触发条件（任一满足即进入安全模式，跳过所有钩子、`overlay/` 与 `tweak` 注入）：
- `reason=1`：存在 `/private/var/db/.xnusu.4b8f1d7c/.safe_mode`（手动开启）；
- `reason=2`：内核 `boot-args` 包含 `xnusu-safe=1`；
- `reason=3`：连续 `2` 次未完成启动（`boot_attempts >= 2`）；
- `reason=4`：`state.bin` 或 `allowlist.bin` SHA-256 校验失败 / 数据损坏。

恢复步骤：排查并禁用/删除有问题的模块目录后，执行 `xnusu safemode off`（或在 `XnuSUManager` 中关闭安全模式）并重启 `SpringBoard` 或整机。

---

## 9. `kern.unixnu_xnusu_diag` 诊断与常见坑位速查

读取方式：

```sh
sysctl -n kern.unixnu_xnusu_diag
```

示例输出（来自 `sheng` `iPadOS 27.3.1` 实机）：

```text
en=1 pre=1 safe=0 rules=3 tweaks=3 ovl=3 injects=1 exec=662/1 bnull=333 sb_exec=2/1 r=0 had=0 v=1 add=1 p=/System/Library/CoreServices/SpringBoard.app/SpringBoard sid=com.apple.springboard amfi=958/4 sb_amfi=4/4 r=0 allow=1 err=0 in=0x0 out=0xff p=... sid=... hdeny=0 sb_hdeny=0 hp=
ev=1 k=1 pid=1 r=2 e=0 p=/System/Library/CoreServices/SpringBoard.app/SpringBoard s=
ev=2 k=2 pid=30 r=0 e=1 p=/System/Library/CoreServices/SpringBoard.app/SpringBoard s=com.apple.springboard
```

### 9.1 核心字段含义

| 字段 | 含义 |
| --- | --- |
| `en` | `xnusu=1` 是否启用 |
| `pre` | `1` 表示 `xnusu_boot_preload_from_disk()` 在 `exec launchd` 前已预加载策略/overlay/过滤表 |
| `safe` | `1` 表示当前处于安全模式 |
| `rules` / `tweaks` / `ovl` | 内核当前生效的 allowlist / `XSTF` / overlay 规则数 |
| `injects` | 累计向进程插入 `XnuSULoader.dylib` 的次数 |
| `exec=A/B` | `exec` 钩子总检查次数 / 命中注入次数 |
| `bnull` | `exec` 检查时 `csvnode_get_blob()` 返回 `NULL` 的累计次数 |
| `sb_exec=A/B` | 针对 `SpringBoard` 的 `exec` 检查次数 / 命中次数 |
| `r`（`sb_exec` 后） | 拒绝原因：`0` 允许、`1` 安全模式、`2` 未匹配 `allowlist`、`3` 规则无 `tweak` 位、`4` 未命中 `XSTF` 过滤表 |
| `had` / `v` / `add` | 已有 `DYLD_INSERT_LIBRARIES` / loader vnode 检查通过 / 成功写入环境变量 |
| `amfi=A/B` / `sb_amfi=A/B` | AMFI 放行检查次数 / 命中次数，`in`/`out` 为标志掩码（如 `0xff`） |
| `hdeny` / `sb_hdeny` / `hp` | 隐藏目录被拒次数 / `SpringBoard` 被拒次数 / 最近一次被拒路径 |
| `ports` / `hprocs` / `hsys` | 内核当前生效的端口 / 进程 / `sysctl` 隐身规则数 |
| `phit` / `prhit` / `shit` | 端口 / 进程 / `sysctl` 隐身规则累计命中次数 |
| `hw` / `hwhit` / `clktrap` | 硬件伪装启用状态（`0`/`1`）、内核硬件覆写累计命中次数及 ARM64 时钟寄存器（`CNTFRQ_EL0`/`CNTVCT_EL0`）仿真 trap 次数 |
| `rh` / `rphit` / `rmhit` / `rehit` / `rlshit` | Root 隐藏启用状态（`0`/`1`）及路径隐藏、挂载/SSV 对齐、环境变量清洗、`LSWorkspace` 平台标志遮蔽累计命中次数 |
| `ev=seq k=kind pid=... r=... e=... p=... s=...` | 最近 `12` 条内核事件环：`k=1` exec、`k=2` amfi、`k=3` hdeny、`k=4` manager 动作 |

### 9.2 常见故障排查表

| 现象 | 根因定位 | 处理方法 |
| --- | --- | --- |
| 冷启后首次 `SpringBoard` 未注入，`ev=1 k=1 pid=1 r=2 s=` 且 `sb_exec=1/0` | `FIX-43` 已证实的启动时序现象：即使 `pre=1`，冷启首个 `SpringBoard`（如 `PID 30`）执行时 `csvnode_get_blob()` 可能为 `NULL`，导致身份无法匹配 | `xnusud` 已内置防漏护栏：检测到 `sb_exec=1/0` 或 `injects=0` 时（即使 `SpringBoard` 启动晚于 `sync_tv`）每 boot 自动执行一次 `SIGTERM` 重启 `SpringBoard`（由 `var/run/sb-restarted` 防循环）；新进程恢复 `injects=1 sb_exec=2/1 r=0 v=1 add=1` |
| `sb_exec` 显示 `r=3` | 目标在 `allowlist` 中存在，但缺少 `tweak` 位 | `xnusu allow add ... --profile module,tweak`（或按需补 `tweak`） |
| `sb_exec` 显示 `r=4` | 目标有 `tweak` 授权，但未命中任何启用模块的 `tweaks/*.plist` | 检查 `plist` 是否为标准 XML、`Filter.Bundles`/`Executables` 拼写及 `<64 B` 限制，并用 `xnusu kernel tweaks` 核对 |
| `xnusu kernel tweaks` 有规则，但 Tweak 构造函数未执行 | dylib 与 plist 不同名、未按 `16 KiB` 页签名、架构缺少 `arm64e`、或 `.tweak-manifest.plist` 未更新 | 核验 `codesign --verify --strict` 和 `lipo -info`；执行 `xnusu module enable <id>` 重建 manifest；临时用 `XNUSU_LOADER_DEBUG=1` 启动目标进程查看 `dlerror()` |
| `module.prop` 已上传，但 `xnusu module list` 看不到 | `id` 与目录名不一致、`id` 含非法字符、`versionCode` 为空或非整数 | 核查 `xnusud.log` 中 `invalid module.prop or id mismatch` 提示并修正 |
| `.sh` 钩子未执行 | 纯 `jb=0 xnusu=1` 环境中不存在 Procursus shell | 改写为原生 C `arm64e` 可执行钩子并 `chmod 0755` |
| `hdeny` / `sb_hdeny` 增加 | 被注入进程访问了 `.xnusu.4b8f1d7c` 下非白名单路径（如 `allowlist.bin`、`xnusud.log`） | 查看 `hp=` 字段；插件只应读取自身 `modules/<id>/` 下的资源 |
| `ssh` 上传命令报 `No such file` / `exit 137` | `unixnu-sh` 不支持 `scp`、远端管道 `|`、`date` 等命令 | 改用 `$SSH "cat > <path>" < <local>` 分文件上传，过滤/排序在宿主机完成 |

---

## 10. 本地构建测试与发布检查清单

在提交或部署模块前建议完成以下核查：

1. **宿主机单测与工具链**：
   ```sh
   python3 XnuSU/scripts/build.py --host-only   # ASan/UBSan 核心库 + daemon/CLI E2E
   python3 XnuSU/scripts/build.py               # 同时构建 arm64e/FAT iOS 产物（16 KiB 页）
   ```
2. **签名与架构检查**：
   - `file MyTweak.dylib` 确认包含 `arm64e`（或 `arm64` + `arm64e`）；
   - `codesign --verify --strict MyTweak.dylib` 通过；
   - `codesign -dvvv MyTweak.dylib` 确认 `Page size: 16384`。
3. **过滤与目录检查**：
   - `id` 与目录名完全一致；
   - 每个 `tweaks/<Name>.dylib` 均有同名 XML `tweaks/<Name>.plist`；
   - `plutil -lint tweaks/*.plist` 通过；
   - 无硬编码 `/var/jb` 或 `/private/var/db/.sysdata.9c4e7a2b` 依赖（除非明确声明兼容回退）；
   - 无沙箱/被注入进程内的文件日志写入。
4. **权限最小化**：
   - 纯 Tweak 目标规则不额外授予 `root` / `no-sandbox` / `full-fs`；
   - 上线后确认 `sysctl -n kern.unixnu_xnusu_diag` 中 `safe=0`、`hdeny` 无异常上涨，且 `SpringBoard` 重启后稳定运行。
