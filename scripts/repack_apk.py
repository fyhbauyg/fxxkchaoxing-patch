import zipfile, sys, shutil, os

src = sys.argv[1]
dst = sys.argv[2]
repl = {}  # name -> local file
for pair in sys.argv[3:]:
    a, b = pair.split('=', 1)
    repl[a] = b

zin = zipfile.ZipFile(src, 'r')
zout = zipfile.ZipFile(dst, 'w', zipfile.ZIP_DEFLATED, 9)
count = 0
for item in zin.infolist():
    name = item.filename.replace('\\', '/')
    data = None
    if name in repl:
        data = open(repl[name], 'rb').read()
        print("REPLACE", name, item.file_size, "->", len(data))
        count += 1
    else:
        data = zin.read(item.filename)
    zi = zipfile.ZipInfo(name, date_time=item.date_time)
    zi.compress_type = item.compress_type if name not in repl else zipfile.ZIP_STORED
    zi.external_attr = item.external_attr
    zi.create_system = item.create_system
    zout.writestr(zi, data)
zin.close()
zout.close()
print("replaced", count, "->", dst, os.path.getsize(dst))
