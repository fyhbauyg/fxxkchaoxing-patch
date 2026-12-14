# fxxkchaoxing 2.1.4 逆向记录

环境：Redmi M2007J22C（arm64，Android 12，Magisk 31，LSPosed 2.2.2，学习通 7.0.7 code 10998，模块 com.yinshibai.chaoxingx 2.1.4 / versionCode 2026121411）。

## 1. 结构

- 模块主体：`classes.dex` / `classes2.dex`（Kotlin + libxposed API 102），native 库 `lib/arm64-v8a/libnative-lib.so`（3.59MB，OLLVM 风格 VM + MBA 混淆，字符串加密）。
- 激活校验全部在 native：
  - `Java_..._ModuleMain_checkActivationCode`（0xe2440）→ 内部验签 `FUN_001dfdb0`（文件偏移 0xdfdb0）→ 返回 0/1；`processAnswerNative` 走 `FUN_001cc4b8` 也调它。
  - `Java_..._ModuleMain_isAnswerGateBlocked`（0x9af5c）→ `FUN_00199544`（0x99544）。
  - `getExpiryTimestamp`（0xb2e5c）→ 真实到期时间戳（2.1.4 实测 1798343114 ≈ 2026-12-27）。
  - 激活码是 ECDSA 签名（用户截图里 `MEUCIQCE6h702u-…` 是 DER `30 45 02 21 …`），私钥在作者手里，所以只能改包。
- Java 层 `MainActivity.h1()`：长度 ≥ 20，冒号后十六进制当到期时间；`ModuleMain.D8()`（手动验证）同样检查长度 ≥ 20；页面打开时仅当已存 `activation_code` 长度 ≥ 20 才跑自动检测。

## 2. 完整性 / 反重打包体系（关键）

native 日志 TAG `native-security`（logcat）：

```
selfcert: 模块 APK 签名校验失败 got[0]=652e4053…（我们的证书）
certchk: L4 摘要不匹配（读 APK 文件）
certchk: L2 摘要不匹配（反射 PackageManager 得到的证书）
certchk: 包完整性校验失败 ⇒ 判定为重打包。expected[0]=36802352a52cd72ba1d6d0f4256b53b988abd4bd207319408f9a95860a4e5d36 count=1
textchk: executable segment digest mismatch      ← 改过 .text 也会被抓
integrity: flush-before-exit
cxGateBlocked: 敏感 getter 被拦（activated=%d, degraded=%d）→ 返回空值
DeviceFP: 包完整性校验失败 ⇒ 拒绝铸造设备码
```

结论：只要重签名或改 .text，`degraded=1`，大量敏感 getter 返回空/NULL，Java 侧表现为：

```
Hook WindowManagerGlobal 失败: null
[8c] candidates=0 (feature=0,byName=0,reflect=0)
NullPointerException: Attempt to invoke virtual method 'int java.lang.String.lastIndexOf(int)' on a null object reference
```

（`ModuleMain.Y4()` 里 `NativeString.l1II1llI1().lastIndexOf(46)`），最终 `AppSettingActivity` 的入口 hook 也装不上，设置页看不到入口。

### 修复点（arm64，2.1.4 文件偏移）

`NativeString_s`（0x8ad80）入口：

```asm
8adac  bl 0xbb1e4          ; 初始化/校验
8adb0  bl 0xbb3c4          ; 读全局标志 0x374ee4
8adb4  cbz w0, 0x8adc0
8adb8  mov x0, xzr         ; !=0 → 返回 null
```

`0xbb3c4`：`adrp x8,#0x374000; add x8,x8,#0xee4; ldar w0,[x8]; ret`。
把它改成 `mov w0,#0; ret` 后，即使 certchk/textchk 判重打包，所有 NativeString getter 也正常解密返回，入口恢复。

（v5 曾试过改 `cxGateBlocked` 所在函数 `0x93878 → mov w0,#0;ret`，实测无效，v6 起撤销。）

### 最终补丁集（scripts/so_patch_arm64.py，均为文件偏移，vaddr==file offset）

| 偏移 | 原函数 | 改成 |
|---|---|---|
| 0x0dfdb0 | FUN_001dfdb0 激活验签 | `mov w0,#1; ret` |
| 0x099544 | FUN_00199544 内部答题门 | `mov w0,#0; ret` |
| 0x09fe14 | isVipEnabledNative | `mov w0,#1; ret` |
| 0x09bbec | isModuleDisabled | `mov w0,#0; ret` |
| 0x0e2440 | JNI checkActivationCode | `mov w0,#1; ret` |
| 0x0c7f4c | JNI isCardSignatureValid | `mov w0,#1; ret` |
| 0x1037a4 | JNI verifyPackageIntegrity | `mov w0,#1; ret` |
| 0x0e6558 | JNI selfDestructIfTampered | `ret`（空函数） |
| 0x0b2e5c | getExpiryTimestamp | 返回 0x7FFFFFFFFFFFFFFF |
| 0x0bb3c4 | NativeString 守卫（读降级标志） | `mov w0,#0; ret` ← v6 起新增，入口恢复的关键 |

arm32（scripts/so_patch_arm32.py）只打了 JNI 导出 + 一个内部函数（0x5bf94），**未做** NativeString 守卫；32 位设备上的宿主内表现未验证。

## 3. Java 层改动（v7）

见 `smali_patches.md`：DeviceCode 兜底、MainActivity.w1 兜底、ModuleMain.D8 阈值 0x14→0x0、自动检测阈值 0x14→0x0。

## 4. 调试手段备忘

- `adb shell su -c 'CLASSPATH=... app_process /system/bin <类> <so>'` 可在手机上直接跑 JNI（需自己编译 dex）；用来验证 patch 前后 `checkActivationCode`、`getAnswerGateBlocked`、`getExpiryTimestamp` 返回值。
- frida 17 需自行处理（`Java` 不是全局，Module.findExportByName 已移除）；本项目用 frida-server arm64 17.31.1 于 27043 端口，hook `liblog.so!__android_log_print` 抓 `native-security` 日志的 backtrace，再按模块基址换算 so 偏移。脚本见 scripts/trace_frida.py。
- 关键偏移就是这样找到的：cxGateBlocked 日志调用点 0x9776c → 所在函数 prologue 0x93878；certchk L4 日志 0xe51f4、L2 0xe5484、selfcert 0xdb060、textchk 0xf8b5c。
