import os, re, shutil, struct, plistlib, zipfile, subprocess, telebot

TOKEN = os.getenv("BOT_TOKEN", "")
USE_CERT = False
P12_FILE = "cert.p12"
P12_PASS = "123456"
PROV_FILE = "prov.mobileprovision"

telebot.apihelper.READ_TIMEOUT = 300
telebot.apihelper.CONNECT_TIMEOUT = 60
bot = telebot.TeleBot(TOKEN)
user_files = {}

def strip_ansi(t):
    return re.sub(r'\x1b\[[0-9;]*[mK]', '', t or '')

def safe_name(n):
    return re.sub(r'[^A-Za-z0-9._-]', '_', n)

def patch_macho(data, dylib_path):
    if len(data) < 32: raise ValueError("Bad Mach-O")
    magic, _, _, _, ncmds, sizeofcmds, _, _ = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != 0xFEEDFACF: return data, False
    pb = dylib_path.encode() + b"\x00"
    pb += b"\x00" * ((8 - len(pb) % 8) % 8)
    new_sz = 24 + len(pb)
    off, end_cmds, min_s = 32, 32 + sizeofcmds, len(data)
    for _ in range(ncmds):
        cmd, csz = struct.unpack_from("<II", data, off)
        if csz == 0: break
        if cmd in (0xC, 0x80000018):
            no = struct.unpack_from("<I", data, off + 8)[0]
            se = data.find(b"\x00", off + no, off + csz)
            if se != -1 and data[off + no:se].decode(errors="ignore") == dylib_path:
                return data, True
        if cmd == 0x19 and off + 72 <= len(data):
            ns = struct.unpack_from("<I", data, off + 64)[0]
            so = off + 72
            for _ in range(ns):
                if so + 80 > len(data): break
                sv = struct.unpack_from("<I", data, so + 48)[0]
                if 0 < sv < min_s: min_s = sv
                so += 80
        off += csz
    if end_cmds + new_sz > min_s:
        raise ValueError("No header space for injection")
    data[end_cmds:end_cmds + new_sz] = struct.pack("<IIIIII", 0xC, new_sz, 24, 2, 0, 0) + pb
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + new_sz)
    return data, True

def inject_ipa(ipa_p, dylib_p, dylib_n, out_p, wdir):
    ex = os.path.join(wdir, "ex")
    with zipfile.ZipFile(ipa_p, "r") as z: z.extractall(ex)
    pl = os.path.join(ex, "Payload")
    apps = [d for d in os.listdir(pl) if d.endswith(".app")]
    if not apps: raise ValueError("No .app found")
    app = os.path.join(pl, apps[0])
    with open(os.path.join(app, "Info.plist"), "rb") as f:
        exe = plistlib.load(f).get("CFBundleExecutable")
    exe_p = os.path.join(app, exe)
    fw = os.path.join(app, "Frameworks")
    os.makedirs(fw, exist_ok=True)
    shutil.copy2(dylib_p, os.path.join(fw, dylib_n))
    lp = f"@executable_path/Frameworks/{dylib_n}"
    with open(exe_p, "rb") as f: raw = bytearray(f.read())
    if struct.unpack_from(">I", raw, 0)[0] == 0xCAFEBABE:
        nfat = struct.unpack_from(">I", raw, 4)[0]
        ok_any = False
        for i in range(nfat):
            _, _, so, ss, _ = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            sl, ok = patch_macho(bytearray(raw[so:so + ss]), lp)
            if ok: raw[so:so + ss] = sl; ok_any = True
        if not ok_any: raise ValueError("Not 64-bit Mach-O")
    else:
        raw, ok = patch_macho(raw, lp)
        if not ok: raise ValueError("Not 64-bit Mach-O")
    with open(exe_p, "wb") as f: f.write(raw)
    with zipfile.ZipFile(out_p, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zo:
        for r, _, fs in os.walk(ex):
            for fn in fs:
                fp = os.path.join(r, fn)
                zo.write(fp, os.path.relpath(fp, ex))

@bot.message_handler(commands=["start"])
def start(m):
    bot.reply_to(m, "Send .dylib first, then .ipa. (/cancel to reset)")

@bot.message_handler(commands=["cancel"])
def cancel(m):
    shutil.rmtree(f"/tmp/bot_{m.chat.id}", ignore_errors=True)
    user_files.pop(m.chat.id, None)
    bot.reply_to(m, "Cancelled.")

@bot.message_handler(content_types=["document"])
def docs(m):
    cid = m.chat.id
    on = m.document.file_name or ""
    if (m.document.file_size or 0) > 20 * 1024 * 1024:
        bot.reply_to(m, "Max file size is 20MB."); return
    wd = f"/tmp/bot_{cid}"
    os.makedirs(wd, exist_ok=True)
    user_files.setdefault(cid, {})
    try:
        fi = bot.get_file(m.document.file_id)
        data = bot.download_file(fi.file_path)
        if on.lower().endswith(".dylib"):
            dn = safe_name(on); dp = os.path.join(wd, dn)
            open(dp, "wb").write(data)
            user_files[cid] = {"dylib": dp, "name": dn}
            bot.reply_to(m, f"Got {on}. Now send .ipa")
        elif on.lower().endswith(".ipa"):
            if "dylib" not in user_files[cid]:
                bot.reply_to(m, "Send .dylib first."); return
            cn = safe_name(on); ip = os.path.join(wd, cn)
            op = os.path.join(wd, f"injected_{cn}")
            open(ip, "wb").write(data)
            msg = bot.reply_to(m, "Injecting...")
            if USE_CERT:
                cmd = ["zsign", "-k", P12_FILE, "-p", P12_PASS, "-m", PROV_FILE, "-l", user_files[cid]["dylib"], "-z", "1", "-o", op, ip]
                r = subprocess.run(cmd, capture_output=True, text=True)
                if r.returncode != 0 or not os.path.exists(op):
                    raise ValueError(strip_ansi(r.stderr or r.stdout)[-800:])
            else:
                inject_ipa(ip, user_files[cid]["dylib"], user_files[cid]["name"], op, wd)
            with open(op, "rb") as f:
                bot.send_document(cid, f, caption="Done! Ready to sign.", timeout=300)
            bot.delete_message(cid, msg.message_id)
            shutil.rmtree(wd, ignore_errors=True); user_files.pop(cid, None)
        else:
            bot.reply_to(m, "Send .dylib or .ipa only.")
    except Exception as e:
        bot.reply_to(m, f"Error:\n{strip_ansi(str(e))}")
        shutil.rmtree(wd, ignore_errors=True); user_files.pop(cid, None)

print("Bot is running...")
bot.infinity_polling()
