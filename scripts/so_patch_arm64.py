import sys

src = sys.argv[1]
dst = sys.argv[2]
d = bytearray(open(src, 'rb').read())

MOVZ_W0_1 = bytes.fromhex('20008052')
MOVZ_W0_0 = bytes.fromhex('00008052')
RET = bytes.fromhex('c0035fd6')

def p(off, data, note):
    old = bytes(d[off:off + len(data)])
    print("%08x %-52s %s -> %s" % (off, note, old.hex()[:20], data.hex()[:20]))
    d[off:off + len(data)] = data

# v3 原有补丁
p(0x0dfdb0, MOVZ_W0_1 + RET, 'activation verify -> 1')
p(0x099544, MOVZ_W0_0 + RET, 'inner helper -> 0')
p(0x09fe14, MOVZ_W0_1 + RET, 'isVipEnabledNative -> 1')
p(0x09bbec, MOVZ_W0_0 + RET, 'isModuleDisabled -> 0')
p(0x0e2440, MOVZ_W0_1 + RET, 'checkActivationCode -> 1')
p(0x0c7f4c, MOVZ_W0_1 + RET, 'isCardSignatureValid -> 1')
p(0x1037a4, MOVZ_W0_1 + RET, 'verifyPackageIntegrity -> 1')
p(0x0e6558, RET, 'selfDestructIfTampered -> void')
p(0x0b2e5c, bytes.fromhex('e0ffefd2e0ffdff2e0ffbff2e0ff9ff2c0035fd6'), 'getExpiryTimestamp -> max')

# v6：NativeString_s 第一道守卫 (0xbb3c4 读全局 0x374ee4，非零则 getter 返回 null)
# 把它改成恒返回 0（未拦截）
p(0x0bb3c4, MOVZ_W0_0 + RET, 'NativeString guard flag getter -> 0 (not blocked)')

open(dst, 'wb').write(bytes(d))
print("written", dst, len(d))
