#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
fxxkchaoxing repatch — 版本无关的激活/门禁补丁器

用法:
  python repatch.py <原版.apk> [-o 输出.apk] [--ks KEYSTORE] [--ks-pass PASS]
                    [--dry-run] [--report 报告.md]
                    [--gate-addr 0xADDR --verify-addr 0xADDR]   # 自动定位不确定时人工指定(按 so 内 vaddr)

做的事:
  1. 解出 lib/<abi>/libnative-lib.so (arm64-v8a / armeabi-v7a)
  2. 用 .dynsym 找 JNI 导出，靠「调用图 + 调用计数」推出内部两个关键函数:
       - native 门  = isAnswerGateBlocked 的唯一内部 callee
       - 激活验签    = checkActivationCode 内部 callee 中，同时被 processAnswerNative 两层内调用的那个
  3. 逐个打洞(先校验 prologue 合法，否则拒绝写)
  4. 重打包 + zipalign + apksigner 自签
不依赖固定偏移、不依赖 ghidra；只依赖 capstone。
"""
import argparse
import io
import os
import re
import shutil
import struct
import subprocess
import sys
import zipfile

try:
    from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM, CS_ARCH_ARM, CS_MODE_THUMB
    from capstone.arm64 import ARM64_OP_IMM
    from capstone.arm import ARM_OP_IMM
except ImportError:
    sys.exit("需要 capstone: pip install capstone")

TOOLS = r"C:\Users\congge\.dsh\apk-reverse\tools"
ANDROID_BT = r"C:\Users\congge\AppData\Local\Android\Sdk\build-tools\36.0.0"

JNI_WANT = {
    # 导出名后缀 -> 期望返回值
    "checkActivationCode": "true",
    "isCardSignatureValid": "true",
    "isVipEnabledNative": "true",
    "isAnswerGateBlocked": "false",
    "isModuleDisabled": "false",
    "verifyPackageIntegrity": "true",
    "selfDestructIfTampered": "void",
    "getExpiryTimestamp": "maxtime",
}

# ---------------- ELF ----------------

class Elf:
    def __init__(self, data):
        self.d = data
        self.is64 = data[4] == 2
        if self.is64:
            self.shoff = struct.unpack_from('<Q', data, 0x28)[0]
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from('<HHH', data, 0x3A)
            self.phoff = struct.unpack_from('<Q', data, 0x20)[0]
            self.phentsize, self.phnum = struct.unpack_from('<HH', data, 0x36)
        else:
            self.shoff = struct.unpack_from('<I', data, 0x20)[0]
            self.shentsize, self.shnum, self.shstrndx = struct.unpack_from('<HHH', data, 0x2E)
            self.phoff = struct.unpack_from('<I', data, 0x1C)[0]
            self.phentsize, self.phnum = struct.unpack_from('<HH', data, 0x2A)
        self.sections = {}
        self.order = []
        for i in range(self.shnum):
            base = self.shoff + i * self.shentsize
            if self.is64:
                nm, typ, fl, addr, off, size, link, info, align, ent = struct.unpack_from('<IIQQQQIIQQ', data, base)
            else:
                nm, typ, fl, addr, off, size, link, info, align, ent = struct.unpack_from('<IIIIIIIIII', data, base)
            self.order.append((nm, typ, fl, addr, off, size, link, ent))
        shstr = self.order[self.shstrndx]
        names = data[shstr[4]:shstr[4] + shstr[5]]
        def nm2(o):
            e = names.find(b'\0', o)
            return names[o:e].decode('latin1')
        for nm, typ, fl, addr, off, size, link, ent in self.order:
            self.sections[nm2(nm)] = dict(addr=addr, off=off, size=size, link=link, ent=ent, type=typ)
        # PT_LOAD for va->off
        self.loads = []
        for i in range(self.phnum):
            base = self.phoff + i * self.phentsize
            if self.is64:
                p_type, p_flags, p_off, p_vaddr, p_paddr, p_fsz, p_msz, p_align = struct.unpack_from('<IIQQQQQQ', data, base)
            else:
                p_type, p_off, p_vaddr, p_paddr, p_fsz, p_msz, p_flags, p_align = struct.unpack_from('<IIIIIIII', data, base)
            if p_type == 1:
                self.loads.append((p_vaddr, p_off, p_fsz))

    def va2off(self, va):
        for v, o, sz in self.loads:
            if v <= va < v + sz:
                return o + (va - v)
        return None

    def dynsyms(self):
        out = {}
        sym = self.sections.get('.dynsym')
        dstr = self.sections.get('.dynstr')
        if not sym or not dstr:
            return out
        ds = self.d[dstr['off']:dstr['off'] + dstr['size']]
        ent = 24 if self.is64 else 16
        n = sym['size'] // ent
        for i in range(n):
            o = sym['off'] + i * ent
            if self.is64:
                nmo, info, other, shndx, value, size = struct.unpack_from('<IBBHQQ', self.d, o)
            else:
                nmo, value, size, info, other, shndx = struct.unpack_from('<IIIBBH', self.d, o)
            e = ds.find(b'\0', nmo)
            name = ds[nmo:e].decode('latin1')
            if name and shndx != 0 and (info & 0xf) == 2:   # STT_FUNC, defined
                out[name] = (value, size)
        return out

    def text_range(self):
        t = self.sections.get('.text')
        return (t['addr'], t['addr'] + t['size']) if t else (0, 0)

    def plt_range(self):
        p = self.sections.get('.plt')
        if not p:
            return (0, 0)
        return (p['addr'], p['addr'] + p['size'])

    def plt_symbols(self):
        """{plt_stub_addr: 符号名} —— 用来判断函数是否调用了 time()/strlen() 等导入"""
        out = {}
        plt = self.sections.get('.plt')
        if not plt:
            return out
        syms = []
        sec = self.sections.get('.rela.plt' if self.is64 else '.rel.plt')
        if not sec:
            return out
        dstr = self.sections.get('.dynstr')
        ds = self.d[dstr['off']:dstr['off'] + dstr['size']]
        ent = 24 if self.is64 else 8
        n = sec['size'] // ent
        for i in range(n):
            o = sec['off'] + i * ent
            if self.is64:
                r_off, r_info, r_add = struct.unpack_from('<QQq', self.d, o)
                si = r_info >> 32
            else:
                r_off, r_info = struct.unpack_from('<II', self.d, o)
                si = r_info >> 8
            sym = self.sections['.dynsym']
            so = sym['off'] + si * 24
            nmo = struct.unpack_from('<I', self.d, so)[0]
            e = ds.find(b'\0', nmo)
            syms.append(ds[nmo:e].decode('latin1'))
        # 实测布局（bionic/lld, arm64）：plt[0]=resolver(16B), plt[1]=保留(16B)，
        # 之后每 16 字节一个 stub，顺序与 .rela.plt 一致
        step = 16
        base = plt['addr'] + 2 * step
        for i, name in enumerate(syms):
            out[base + i * step] = name
        return out


def disasm_func(elf, addr, size, is64):
    """返回该函数体内的 bl 目标列表（绝对 vaddr，已去重保序）"""
    if not is64:
        addr &= ~1                      # thumb: 入口地址的 bit0 是状态位
    code = elf.d[elf.va2off(addr):elf.va2off(addr) + max(size, 16)]
    if is64:
        md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)
    else:
        md = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    tgts = []
    for ins in md.disasm(code, addr):
        m = ins.mnemonic
        if m in ('bl', 'blx') and ins.operands and ins.operands[0].type == (ARM64_OP_IMM if is64 else ARM_OP_IMM):
            t = ins.operands[0].imm
            if t not in tgts:
                tgts.append(t)
    return tgts


def count_callers(elf, targets, is64, tlo, thi):
    """统计整个 .text 里 bl 到各目标的次数"""
    cnt = {t: 0 for t in targets}
    if not targets:
        return cnt
    t = elf.sections['.text']
    code = elf.d[t['off']:t['off'] + t['size']]
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if is64 else Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    md.detail = True
    step = 4 if is64 else 2
    for ins in md.disasm(code, t['addr']):
        if ins.mnemonic in ('bl', 'blx') and ins.operands:
            tp = ARM64_OP_IMM if is64 else ARM_OP_IMM
            if ins.operands[0].type == tp and ins.operands[0].imm in cnt:
                cnt[ins.operands[0].imm] += 1
    return cnt


# ---------------- 定位 ----------------

def locate(elf, exports, is64, log):
    tlo, thi = elf.text_range()
    plo, phi = elf.plt_range()

    def internal(t):
        a = t & ~1 if not is64 else t
        return tlo <= a < thi and not (plo <= t < phi)

    def export(sub):
        for name, (va, sz) in exports.items():
            if name.endswith('_' + sub) or name.endswith('Java_' + sub):
                return va, sz
        return None

    def find_export(sub):
        for name, (va, sz) in exports.items():
            if name.endswith('ModuleMain_' + sub):
                return va, sz, name
        for name, (va, sz) in exports.items():
            if sub in name:
                return va, sz, name
        return None, None, None

    report = {}

    # 1) JNI 导出
    jni = {}
    for sub in JNI_WANT:
        va, sz, name = find_export(sub)
        if va is not None:
            jni[sub] = (va, sz, name)
    report['jni'] = jni
    log("导出命中 %d/%d: %s" % (len(jni), len(JNI_WANT), ", ".join(sorted(jni))))

    # 2) native 门 = isAnswerGateBlocked 的内部 callee
    gate = None
    if 'isAnswerGateBlocked' in jni:
        va, sz, _ = jni['isAnswerGateBlocked']
        cand = [t for t in disasm_func(elf, va, sz, is64) if internal(t)]
        log("gate 候选: %s" % [hex(c) for c in cand])
        if cand:
            gate = cand[0]
    report['gate'] = gate

    # 3) 激活验签：checkActivationCode 内部 callee ∩ processAnswerNative 两层内 callee
    verify = None
    if 'checkActivationCode' in jni:
        va, sz, _ = jni['checkActivationCode']
        cand = [t for t in disasm_func(elf, va, sz, is64) if internal(t)]
        depth2 = set()
        if 'processAnswerNative' in jni:
            pva, psz, _ = jni['processAnswerNative']
            lvl1 = [t for t in disasm_func(elf, pva, psz, is64) if internal(t)]
            depth2.update(t & ~1 if not is64 else t for t in lvl1)
            for t in lvl1:
                for t2 in disasm_func(elf, t & ~1 if not is64 else t, 4096, is64):
                    if internal(t2):
                        depth2.add(t2 & ~1 if not is64 else t2)
        cnt = count_callers(elf, [c & ~1 if not is64 else c for c in cand], is64, tlo, thi)
        norm = lambda t: (t & ~1) if not is64 else t
        plts = elf.plt_symbols() if is64 else {}
        def calls_time(t):
            """verify 的行为特征：内部必然 import 调 time()"""
            for c in disasm_func(elf, norm(t), 8192, is64):
                if c in plts and 'time' == plts[c].split('@')[0]:
                    return True
            return False
        scored = []
        for c in cand:
            key = norm(c)
            scored.append((c, key in depth2, cnt.get(key, 0), calls_time(c)))
        log("verify 候选(地址, 被答题管线调用, 全库调用次数, 内部调 time): %s" %
            [(hex(a), b, n, t_) for a, b, n, t_ in scored])
        pick = [s for s in scored if s[3]]                 # 先按行为特征
        if not pick:
            pick = [s for s in scored if s[1]]             # 再看调用图
        if not pick:
            pick = sorted(scored, key=lambda x: x[2])[:1]  # 最后按"被调用得最少"
        else:
            pick.sort(key=lambda x: (not x[3], not x[1], x[2]))
        if pick:
            verify = pick[0][0]
    report['verify'] = verify
    log("gate=%s verify=%s" % (hex(gate) if gate else None, hex(verify) if verify else None))
    return report


# ---------------- 打补丁 ----------------

TH_RET1 = bytes.fromhex('01207047')
TH_RET0 = bytes.fromhex('00207047')
TH_RETV = bytes.fromhex('7047')
TH_LONG = bytes.fromhex('001a0138' '491a0139' '4908' '7047')
A64_1 = bytes.fromhex('20008052')
A64_0 = bytes.fromhex('00008052')
A64_RET = bytes.fromhex('c0035fd6')
A64_LONG = bytes.fromhex('e0ffefd2e0ffdff2e0ffbff2e0ff9ff2c0035fd6')

PRO64 = (b'\xff\x43', b'\xff\x03', b'\xfd\x7b', b'\xfc\x6f', b'\xf3\x63', b'\xfd\x03', b'\x80\xb5')
PRO32 = (b'\xf0\xb5', b'\x80\xb5', b'\x2d\xe9', b'\x00\xb5', b'\x10\xb5', b'\x30\xb5')


def patch_bytes(is64, kind):
    if is64:
        return {'true': A64_1 + A64_RET, 'false': A64_0 + A64_RET,
                'void': A64_RET, 'maxtime': A64_LONG}[kind]
    return {'true': TH_RET1, 'false': TH_RET0, 'void': TH_RETV, 'maxtime': TH_LONG}[kind]


def apply(elf, off, data, is64, note, dry, log):
    old = elf.d[off:off + len(data)]
    # 轻校验：目标必须能被反汇编成合法指令（防止地址算错时写坏别人函数）
    md = Cs(CS_ARCH_ARM64, CS_MODE_ARM) if is64 else Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    first = next(iter(md.disasm(old[:4], 0)), None)
    if first is None or first.mnemonic in ('udf', '.word', 'b'):
        log("  !! 跳过 %s @%x: 反汇编不像正常入口 (%s)" % (note, off, old.hex()))
        return False
    log("  %-42s @%06x  %s -> %s" % (note, off, old.hex()[:24], data.hex()[:24]))
    if not dry:
        elf.d[off:off + len(data)] = data
    return True


# ---------------- 主流程 ----------------

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('apk')
    ap.add_argument('-o', '--out')
    ap.add_argument('--ks', default=r'C:\Users\congge\Documents\dsh\cx_re\cxmod.ks')
    ap.add_argument('--ks-pass', default='123456')
    ap.add_argument('--ks-alias', default='cxmod')
    ap.add_argument('--dry-run', action='store_true')
    ap.add_argument('--gate-addr', default=None)
    ap.add_argument('--verify-addr', default=None)
    ap.add_argument('--report', default=None)
    cfg = ap.parse_args()

    out = cfg.out or re.sub(r'\.apk$', '', cfg.apk) + '_cracked.apk'
    work = os.path.splitext(out)[0] + '_work'
    os.makedirs(work, exist_ok=True)
    logf = []

    def log(s):
        print(s)
        logf.append(s)

    zin = zipfile.ZipFile(cfg.apk)
    names = zin.namelist()
    libs = [n for n in names if re.match(r'lib/[^/]+/libnative-lib\.so$', n)]
    if not libs:
        sys.exit("APK 里没找到 libnative-lib.so（作者可能改名了，检查一下）")
    log("=== %s" % cfg.apk)
    log("lib: %s" % libs)

    repl = {}
    for libname in libs:
        is64 = 'arm64' in libname
        raw = bytearray(zin.read(libname))
        elf = Elf(raw)
        exports = elf.dynsyms()
        log("\n--- %s (%s, %d 导出) ---" % (libname, 'arm64' if is64 else 'arm32', len(exports)))
        rep = locate(elf, exports, is64, log)

        if cfg.gate_addr:
            rep['gate'] = int(cfg.gate_addr, 16) | (0 if is64 else 1)
        if cfg.verify_addr:
            rep['verify'] = int(cfg.verify_addr, 16) | (0 if is64 else 1)
        elif not is64:
            rep['verify'] = None      # arm32 自动判定不可靠，宁可少打也不打错

        patches = []
        for sub, kind in JNI_WANT.items():
            if sub in rep['jni']:
                va = rep['jni'][sub][0]
                patches.append((va & ~1 if not is64 else va, kind, 'JNI ' + sub))
        if rep.get('verify'):
            patches.append((rep['verify'] & ~1 if not is64 else rep['verify'], 'true',
                            '内部激活验签(答题管线共用)'))
        elif not is64 and not cfg.verify_addr:
            log("  .. arm32 内部验签不做自动判定（0x5dd9c 实测会崩，不能用调用计数猜），"
                "如需 32 位全通请用 --verify-addr 指定")
        if rep.get('gate'):
            patches.append((rep['gate'] & ~1 if not is64 else rep['gate'], 'false', '内部 native 门'))
        if not rep.get('verify') or not rep.get('gate'):
            log("  !! 内部函数没定位全，本次只打 JNI 层；用 --gate-addr/--verify-addr 补齐")

        ok = 0
        for va, kind, note in patches:
            off = elf.va2off(va & ~1 if not is64 else va)
            if off is None:
                log("  !! %s: 地址 %x 无法映射" % (note, va))
                continue
            if apply(elf, off, patch_bytes(is64, kind), is64, note, cfg.dry_run, log):
                ok += 1
        log("  => %d/%d 处已改" % (ok, len(patches)))

        dst = os.path.join(work, libname.replace('/', '_'))
        open(dst, 'wb').write(bytes(elf.d))
        repl[libname] = dst

    if cfg.dry_run:
        log("\n[dry-run] 未打包")
        return

    # 重打包
    unsigned = os.path.join(work, 'unsigned.apk')
    aligned = os.path.join(work, 'aligned.apk')
    with zipfile.ZipFile(unsigned, 'w', zipfile.ZIP_DEFLATED) as zo:
        for item in zin.infolist():
            n = item.filename.replace('\\', '/')
            data = open(repl[n], 'rb').read() if n in repl else zin.read(item.filename)
            zi = zipfile.ZipInfo(n, date_time=item.date_time)
            zi.compress_type = zipfile.ZIP_STORED if n in repl else item.compress_type
            zi.external_attr = item.external_attr
            zo.writestr(zi, data)
    zin.close()
    log("\n重打包: %s (%d 字节)" % (unsigned, os.path.getsize(unsigned)))

    run = lambda cmd: subprocess.run(cmd, capture_output=True, text=True, shell=True)
    z = os.path.join(ANDROID_BT, 'zipalign.exe')
    a = os.path.join(ANDROID_BT, 'apksigner.bat')
    r = run('"%s" -f -p 4 "%s" "%s"' % (z, unsigned, aligned))
    if r.returncode != 0:
        sys.exit("zipalign 失败: " + r.stderr)
    r = run('"%s" sign --ks "%s" --ks-pass pass:%s --key-pass pass:%s --ks-key-alias %s '
            '--v1-signing-enabled true --v2-signing-enabled true --v3-signing-enabled true '
            '--out "%s" "%s"' % (a, cfg.ks, cfg.ks_pass, cfg.ks_pass, cfg.ks_alias, out, aligned))
    if r.returncode != 0:
        sys.exit("apksigner 失败: " + r.stderr + r.stdout)
    v = run('"%s" verify "%s"' % (a, out))
    log("签名校验: %s" % ('OK' if v.returncode == 0 else 'FAILED ' + v.stderr))
    log("成品: %s (%d 字节)" % (out, os.path.getsize(out)))
    if cfg.report:
        open(cfg.report, 'w', encoding='utf-8').write('\n'.join(logf))
        print("报告: " + cfg.report)


if __name__ == '__main__':
    main()
