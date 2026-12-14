import frida
import sys
import time

DEV = "127.0.0.1:27043"
PKG = "com.yinshibai.chaoxingx"
DUR = int(sys.argv[1]) if len(sys.argv) > 1 else 15
OUT = r"C:\Users\congge\Documents\dsh\cx_re\trace_spawn.txt"

JS = r"""
function modoff(a) {
    try {
        var mods = Process.enumerateModules();
        for (var i = 0; i < mods.length; i++) {
            var m = mods[i];
            if (a >= m.base && a < m.base + m.size) return m.name + "+0x" + (a - m.base).toString(16);
        }
    } catch (e) {}
    return String(a);
}
function bt(ctx, n) {
    var out = [];
    var b = Thread.backtrace(ctx, Backtracer.FUZZY);
    for (var i = 0; i < b.length && i < n; i++) out.push("      " + modoff(b[i]));
    return out.join("\n");
}
var liblog = Process.findModuleByName("liblog.so");
var p = liblog ? liblog.findExportByName("__android_log_print") : null;
console.log("logp=" + p);
if (p) {
    Interceptor.attach(p, {
        onEnter: function (args) {
            try {
                var tag = args[1].isNull() ? "" : args[1].readCString();
                var fmt = args[2].isNull() ? "" : args[2].readCString();
                if (!fmt) return;
                if (tag.indexOf("native-security") < 0) return;
                send({k: "log", tag: tag, fmt: fmt, bt: bt(this.context, 12)});
            } catch (e) {}
        }
    });
}
var libc = Process.findModuleByName("libc.so");
["openat", "open"].forEach(function (nm) {
    var f = libc ? libc.findExportByName(nm) : null;
    if (!f) return;
    Interceptor.attach(f, {
        onEnter: function (args) {
            try {
                var path = args[1].isNull() ? "" : args[1].readCString();
                if (!path || path.indexOf("apk") < 0) return;
                if (path.indexOf("yinshibai") < 0 && path.indexOf("chaoxing") < 0) return;
                send({k: "open", call: nm, path: path, bt: bt(this.context, 12)});
            } catch (e) {}
        }
    });
});
send({k: "ready"});
setTimeout(function () {
    try {
        var all = Process.enumerateModules();
        var want = all.filter(function (m) { return m.name.indexOf("native-lib") >= 0 || m.name.indexOf("dexkit") >= 0; });
        send({k: "mods", list: want.map(function (m) { return m.name + "@" + m.base + "#" + m.size; })});
    } catch (e) { send({k: "mods", err: String(e)}); }
}, 2500);
"""

out = open(OUT, "w", encoding="utf-8")

def on_msg(msg, data):
    if msg.get("type") == "send":
        p = msg.get("payload", {})
        if p.get("k") == "log":
            s = "\n[LOG] tag=%s fmt=%s\n%s" % (p.get("tag"), p.get("fmt"), p.get("bt"))
        elif p.get("k") == "open":
            s = "\n[OPEN %s] %s\n%s" % (p.get("call"), p.get("path"), p.get("bt"))
        else:
            s = "\n" + str(p)
        print(s)
        out.write(s + "\n")
    else:
        print("MSG", msg)
    out.flush()

dev = frida.get_device_manager().add_remote_device(DEV)
pid = dev.spawn([PKG])
print("spawned", pid)
sess = dev.attach(pid)
script = sess.create_script(JS)
script.on("message", on_msg)
script.load()
dev.resume(pid)
time.sleep(DUR)
try:
    sess.detach()
except Exception as e:
    print("detach", e)
out.close()
print("done ->", OUT)
