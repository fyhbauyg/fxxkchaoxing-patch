import sys

src = sys.argv[1]
dst = sys.argv[2]

d = bytearray(open(src, 'rb').read())

TH_RET1 = bytes.fromhex('01207047')   # movs r0,#1 ; bx lr
TH_RET0 = bytes.fromhex('00207047')   # movs r0,#0 ; bx lr
TH_RETV = bytes.fromhex('7047')       # bx lr
# jlong: r0=0xffffffff, r1=0x7fffffff  -> 0x7fffffff_ffffffff
TH_LONG = bytes.fromhex('001a0138' '491a0139' '4908' '7047')

def p(off, data, note):
    old = bytes(d[off:off + len(data)])
    print("%08x %-42s %s -> %s" % (off, note, old.hex(), data.hex()))
    d[off:off + len(data)] = data

p(0x05bf94, TH_RET0, 'gate FUN(32) -> 0')
p(0x088968, TH_RET1, 'checkActivationCode -> 1')
p(0x05e470, TH_RET1, 'isVipEnabledNative -> 1')
p(0x05cee8, TH_RET0, 'isAnswerGateBlocked -> 0')
p(0x05d14c, TH_RET0, 'isModuleDisabled -> 0')
p(0x079e68, TH_RET1, 'isCardSignatureValid -> 1')
p(0x09caf4, TH_RET1, 'verifyPackageIntegrity -> 1')
p(0x08af54, TH_RETV, 'selfDestructIfTampered -> void')
p(0x06bf0c, TH_LONG, 'getExpiryTimestamp -> 0x7fffffffffffffff')

open(dst, 'wb').write(bytes(d))
print("written", dst, len(d))
