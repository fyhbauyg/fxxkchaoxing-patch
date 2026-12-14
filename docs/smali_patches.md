# Java 层改动（apktool 2.11.1 `b --no-res`，classes2.dex）

全部在 `com/yinshibai/chaoxingx/` 下，三文件四处。

## 1. DeviceCode.smali — encode() 兜底设备码

`encodeNative(...)` 因包完整性校验拒绝铸造设备码时返回 null。在 `encode()` 的 `return-object p1` 前插入：

```smali
    .line 57
    if-eqz p1, :cond_devcode_ok

    const-string p1, "CXA1-7A3F9C21B48D6E05A1C3F7B29D4E6A80"

    :cond_devcode_ok
    return-object p1
```

## 2. MainActivity.smali — w1() 设备码兜底

`w1()` 读 `fingerprint` 状态；为 null/空时返回假码（界面才认为设备码就绪）：

```smali
.method private final w1()Ljava/lang/String;
    .locals 2
    iget-object v0, p0, Lcom/yinshibai/chaoxingx/MainActivity;->OoO0o0O0o:La/ub1;
    invoke-interface {v0}, La/ma2;->getValue()Ljava/lang/Object;
    move-result-object v0
    check-cast v0, Ljava/lang/String;

    if-eqz v0, :cond_devcode_ok
    invoke-virtual {v0}, Ljava/lang/String;->length()I
    move-result v1
    if-nez v1, :cond_devcode_ok
    const-string v0, "CXA1-7A3F9C21B48D6E05A1C3F7B29D4E6A80"
    :cond_devcode_ok
    return-object v0
.end method
```

## 3. ModuleMain.smali — 手动「验证」去掉长度门槛（D8）

原代码：

```smali
    move-result p1
    const/16 v0, 0x14
    if-ge p1, v0, :cond_0
    const-string p1, "\u6fc0\u6d3b\u7801\u683c\u5f0f\u4e0d\u6b63\u786e"
```

改 `const/16 v0, 0x14` → `const/16 v0, 0x0`（`p1 >= 0` 恒成立 → 总是跳到验证线程）。线程末尾调 `G8(code, button, textView, linearLayout)` → `checkActivationCode`（native 已恒真）→ 「激活码有效」。

## 4. ModuleMain.smali — 打开页面自动检测去掉长度门槛

原来：`if (!OoO00O0oO || string8.length() < 20) 跳过自动检测`，smali：

```smali
    sget-boolean v0, ...->OoO00O0oO:Z
    if-eqz v0, :cond_4
    invoke-virtual {v6}, Ljava/lang/String;->length()I
    move-result v0
    const/16 v1, 0x14
    if-lt v0, v1, :cond_4
    ; 检测中... → new Thread(kotlin.vg(...,5)) → G8 → F8(已激活)
```

改 `const/16 v1, 0x14` → `const/16 v1, 0x0`：长度 0 也进入检测，`checkActivationCode("", fingerprint)` 返回 true，F8 显示「已激活」并置 `n = true`。
