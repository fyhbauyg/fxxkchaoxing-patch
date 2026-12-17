# fxxkchaoxing-patch

对 LSPosed 模块 **fxxkchaoxing 2.1.4**（`com.yinshibai.chaoxingx`）的个人研究性补丁存档：
去掉激活码/到期校验、修掉重打包触发的 native 降级门、让设备码可显示，并保留原版全部答题功能。

> 仅作个人学习与备份用途；请勿商用或传播。

## 成品

- `fxxkchaoxing_2.1.4_cracked_v7.apk`（32,627,898 字节）——免激活码版，SHA-256 见 Release 说明。
- 安装：与官方签名不同，普通安装器会提示「签名不一致」，用核心破解（CorePatch）或卸载原版后安装；必须勾选 LSPosed 作用域 `com.chaoxing.mobile` 并强停学习通后重开。

## v7 的行为

| 项 | 行为 |
|---|---|
| 激活码 | **无需输入**：打开学习通 → 我的 → 设置 → 模块配置页，自动显示「已激活」；手动随便填任何内容点「验证」也都返回有效 |
| 到期时间 | `getExpiryTimestamp()` 恒返回 `Long.MAX_VALUE`，模块永不过期 |
| 答题门 `isAnswerGateBlocked` | 恒 `false` |
| 设备码 | Java 层兜底为固定值 `CXA1-7A3F9C21B48D6E05A1C3F7B29D4E6A80`（**是假码**，不能用于向作者买卡 / 绑定卡密） |
| 卡密 / 特殊 API | 不可用（另一套服务端密钥体系），未改 |

## 文件

```
fxxkchaoxing_2.1.4_cracked_v7.apk   成品
docs/ANALYSIS.md                    逆向记录（校验体系、偏移、日志证据）
docs/smali_patches.md               Java 层 4 处改动（文本 diff 说明）
scripts/so_patch_arm64.py           最终 arm64 so 补丁脚本（v6 起的完整补丁集）
scripts/so_patch_arm32.py           arm32 补丁脚本（仅 JNI 层 + 部分内部函数，未含 NativeString 守卫）
scripts/repatch_auto.py             版本无关的自动打洞器（按符号/调用图定位，需自备原版 APK 与签名 keystore）
scripts/repack_apk.py               替换 APK 内文件后重打包
scripts/zip_inplace_patch.py        原地等长替换（保留签名块，仅实验用，系统验签不通过）
scripts/trace_frida.py              frida 抓 native-security 日志调用栈用
```

## 重新构建（针对 2.1.4 原版）

1. 准备原版 `fxxkchaoxing_2.1.4.apk`（仓库不附带原作者 APK）。
2. `apktool d --no-res -f -o smali_cx fxxkchaoxing_2.1.4.apk`，按 `docs/smali_patches.md` 改 4 处 smali；`apktool b --no-res -o built.apk smali_cx`。
3. 解出 `lib/arm64-v8a/libnative-lib.so`，运行 `python scripts/so_patch_arm64.py lib64.so lib64_patched.so`（脚本里的偏移只对 2.1.4 有效）。
4. `python scripts/repack_apk.py built.apk unsigned.apk "lib/arm64-v8a/libnative-lib.so=lib64_patched.so" ...`，再 `zipalign -p 4` + `apksigner sign`。
5. 装到手机、装好学习通 7.0.7、LSPosed 作用域勾 `com.chaoxing.mobile`，重启学习通。

## 更新说明

模块更新后补丁不会继承（新包是作者重新签名的原始包），需要按新版本重新定位补丁点；偏移以 2.1.4 为准，仅供参考。

## 2026-12-16 追加：自动答题修复版 × 免激活合并（用户签名）

`fxxkchaoxing-2.1.4-自动答题修复版-免激活合并.apk`（32,631,992 字节）

- 基线：v7 的全部补丁（arm64 `libnative-lib.so` SHA-256 `e514facb1539f4362902e9c55a3c45f339264c9206fc68493e161cecdc6abe04`，classes.dex 与 v7 一致），
  叠加工作区「自动答题修复版」的 Java 修复：`AnswerBridge.isAnswerGateBlocked()` 调用改常量 0、`a/zi1` 的 `selfDestructIfTampered()` 置 nop、
  `Il11lIII` / `OoO00O0oO` 答题提示词改为「只输出 JSON 对象…选项序号从 1 起」。
- 签名：`my-release.jks`，别名 `wiwi`，证书 `CN=congge, C=CN`，
  SHA-256 `d1ad594193951c00d5731e8c60ac43186280094dc9134a62f9dcce4fce3e7736`（v1/v2/v3 全签）。
- APK SHA-256：`60c6e5809428415605c888f42fe6d7ce7bddebb291b11c2add96ce3a834cd2c5b`。
- 用途：无 root / 无 LSPosed 时可走 App 自带的无障碍答题模式（补丁都在 APK 内，不依赖注入）；有 root 的宿主模式同样可用。

> Release v1.1.0 的附件为 ASCII 文件名 `fxxkchaoxing-2.1.4-autoanswer-merged.apk`（同一文件，32,631,992 字节，SHA-256 `60c6e580...cd2c5b`）。

## 2026-12-16 最新：诊断版6 × 免激活合并（v1.2.0）

`fxxkchaoxing-2.1.4-诊断版6-免激活合并.apk`（32,631,992 字节，SHA-256 `d7d2bcaeeddcbf5b42e0c889729d0c8a0ae7086ac406bdbf1f32be03f613bc88`）

- 基线为用户提供的「fxxkchaoxing-2.1.4-诊断版6.apk」（Android Debug 签名，32,627,904 字节，SHA-256 `5c4b5ca9…a53a5e7`），本身已带 v7 全部 so/smali 补丁；在其上追加 **App 端 `MainActivity.h1()` 激活码长度阈值 0x14→0x0**（无 root 无障碍模式下任意非空激活码可通过，界面显示「激活有效」）。
- 诊断版6 相对上一版的改动原样保留：`xposed/Il11lIII.smali` 中 `AnswerBridge.processPipelineResponse` 调用 nop；`a11y/Il11lIII.smali` 中 `Log.w` 改为诊断叠加层输出、去掉「未激活或已过期」提示。
- 签名：`my-release.jks`，别名 `wiwi`，`CN=congge, C=CN`，证书 SHA-256 `d1ad594193951c00d5731e8c60ac43186280094dc9134a62f9dcce4fce3e7736`。
- 上一版 v1.1.0（自动答题修复版）已作废并从仓库移除。

## 2026-12-17 最新：v1.3.0 自动答题修复（真机验证可用）

`fxxkchaoxing-2.1.4-诊断版6-免激活-JSON提示词.apk`（32,631,992 字节，SHA-256 `27474f0bfca1d19fd6d79ddc356a57fb3f4e74b72ed715218b67fe35b132e749`）

在 v1.2.0（诊断版6 + 免激活）基础上修复「AI 返回 unknown / 无法解析」导致不出答案的问题：

1. **绕过恒返回 unknown 的 native 归一化**：实测 `ModuleMain.processPipelineResponse(raw, type)` 对任何输入（含标准 `{"type":"single_choice","answer":[4]}`）都返回 `{"type":"unknown","answer":[]}`。
   把 `ModuleMain.smali` 中 sendToAI 的两处 `processPipelineResponse` 调用改为调用模块自带的 Java 提取器 `ModuleMain->Z3(String)String`（整段 JSON 直接返回，或从 ```json 文本里抠出 `{...}`）。
2. **非搜索模式强制 JSON 提示词**：关掉联网搜索后 native 的 `getSystemPromptNoSearchNative()` 不要求 JSON，模型回的是 `答案：**C**` 这种纯文本。
   在 `ModuleMain.G5` 非搜索分支，把传给 `Ra()` 的系统提示词改为固定文本：只输出 JSON 对象 `{"type":"single_choice|multi_choice|true_false|fill_blank|short_answer","answer":[...]}`，单选 A=1/B=2/C=3/D=4，多选填序号数组，判断对[1]错[2]，填空/简答填字符串数组。
3. 保留 v1.2.0 的全部内容：诊断版6 的 a11y/xposed 诊断改动、v7 的 10 处 so 补丁（含 NativeString 守卫）、`ModuleMain` 免验证码阈值、`MainActivity.h1()` 任意非空激活码、`DeviceCode`/`w1()` 设备码兜底。

真机（OnePlus PLU110，Android 16，LSPosed + 学习通 7.0.7）验证：日志由 `AI 返回答案内容: {"type":"unknown","answer":[]}` 变为正确的选项 JSON，随后出现作答成功。签名 `my-release.jks` / `wiwi` / `CN=congge`（证书 SHA-256 `d1ad5941…7736`）。

> 使用提示：在模块配置里把「联网搜索」关掉（走本文修正的非搜索提示词链路）。之前的 v1.2.0 缺少这两处修复，请用 v1.3.0。

### v1.3.0 最终附件（v12）：联网搜索开启也能用

上一节记录的 v10 只修了「联网搜索关闭」分支。用户开启搜索后复测发现：

- 搜索开启时 `ModuleMain.Ra()` 内部会新建工具请求，并用 `getSystemPromptNoSearchNative()` 重新覆盖系统提示词、再把 `Il1lIIl1I.Oo0O0o0OO()` 的工具提示词拼进用户内容 → 模型仍回 `**正确答案：C**` 这种纯文本。

v12 在 `Ra()` 里把工具分支的系统提示词直接换成同一段 JSON 提示词（`const-string v7`），并把 `Il1lIIl1I.Oo0O0o0OO()` 的返回值改成空串跳过拼接。这样**搜索开关开/关都走 JSON 提示词**，实测两项均作答成功。搜索开启时不再真正调用 web_search（工具提示已清空）。

最终附件：`fxxkchaoxing-2.1.4-诊断版6-免激活-JSON提示词-Ra修正.apk`
- 32,631,992 字节
- SHA-256 `8c9485e492821027f6e611da2c68457d830e03ae2a2ee60e525245ebaf3093bf`
- 签名 `my-release.jks` / `wiwi` / `CN=congge`（证书 SHA-256 `d1ad5941…7736`）
- Release v1.3.0 附件名：`fxxkchaoxing-2.1.4-diag6-autofix.apk`（同一文件）
