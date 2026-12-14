#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
原地替换 STORED 的 .so，不改 zip 结构、不动签名块、不动 dex。
等长替换 + 同步 CRC，产出包保留作者原签名证书（v1/v2 摘要会失配，需要 CorePatch 安装）。
"""
import struct
import sys
import zlib

src = sys.argv[1]
dst = sys.argv[2]
repl = {}
for pair in sys.argv[3:]:
    a, b = pair.split('=', 1)
    repl[a] = open(b, 'rb').read()

d = bytearray(open(src, 'rb').read())

EOCD = 0x06054b50
idx = d.rfind(struct.pack('<I', EOCD))
if idx < 0:
    sys.exit('找不到 EOCD')
cd_size, cd_off = struct.unpack_from('<II', d, idx + 12)
count = struct.unpack_from('<H', d, idx + 10)[0]
print('entries=%d cd_off=%d cd_size=%d' % (count, cd_off, cd_size))

pos = cd_off
fixed = 0
for i in range(count):
    if struct.unpack_from('<I', d, pos)[0] != 0x02014b50:
        sys.exit('中央目录损坏 @%d' % pos)
    method, = struct.unpack_from('<H', d, pos + 10)
    crc, csize, usize = struct.unpack_from('<III', d, pos + 16)
    nlen, elen, clen = struct.unpack_from('<HHH', d, pos + 28)
    lho, = struct.unpack_from('<I', d, pos + 42)
    name = d[pos + 46:pos + 46 + nlen].decode('utf-8', 'replace')
    if name in repl:
        data = repl[name]
        if method != 0:
            sys.exit('%s 不是 STORED，无法原地替换' % name)
        if usize != len(data):
            sys.exit('%s 长度不一致 %d != %d' % (name, usize, len(data)))
        # local header
        if struct.unpack_from('<I', d, lho)[0] != 0x04034b50:
            sys.exit('local header 损坏')
        lnlen, lelen = struct.unpack_from('<HH', d, lho + 26)
        data_off = lho + 30 + lnlen + lelen
        newcrc = zlib.crc32(bytes(data)) & 0xffffffff
        d[data_off:data_off + len(data)] = data
        struct.pack_into('<I', d, lho + 14, newcrc)          # local crc
        struct.pack_into('<I', d, pos + 16, newcrc)          # central crc
        print('%-42s off=%d crc %08x -> %08x' % (name, data_off, crc, newcrc))
        fixed += 1
    pos += 46 + nlen + elen + clen

open(dst, 'wb').write(bytes(d))
print('replaced=%d  输出 %s (%d 字节，与原包同长=%s)' % (fixed, dst, len(d), len(d) == len(open(src, 'rb').read())))
