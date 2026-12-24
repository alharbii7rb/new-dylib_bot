import os
import re
import shutil
import struct
import plistlib
import zipfile
import subprocess
import urllib.parse
import requests
import telebot

TOKEN = os.environ["BOT_TOKEN"]

USE_CERT = False
P12_FILE = "cert.p12"
P12_PASS = "123456"
PROV_FILE = "prov.mobileprovision"

bot = telebot.TeleBot(TOKEN)
user_files = {}

MH_MAGIC_64 = 0xFEEDFACF
FAT_MAGIC = 0xCAFEBABE
LC_LOAD_DYLIB = 0xC
LC_LOAD_WEAK_DYLIB = 0x80000018
LC_SEGMENT_64 = 0x19
MAX_TG_UPLOAD = 48 * 1024 * 1024  # حد آمن تحت 50MB

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"
}


def strip_ansi(text):
    return re.sub(r'\x1b\[[0-9;]*[mK]', '', text or '')


def safe_name(name):
    return re.sub(r'[^A-Za-z0-9._-]', '_', name)


def normalize_url(url):
    """يحوّل روابط Pixeldrain و Dropbox و tmpfiles إلى روابط تحميل مباشر تلقائياً"""
    url = url.strip()
    if "pixeldrain.com/u/" in url:
        return url.replace("pixeldrain.com/u/", "pixeldrain.com/api/file/", 1)
    if "dropbox.com/" in url and "dl=0" in url:
        return url.replace("dl=0", "dl=1")
    if "tmpfiles.org/" in url and "tmpfiles.org/dl/" not in url:
        return url.replace("tmpfiles.org/", "tmpfiles.org/dl/", 1)
    return url


def extract_dylib_from_deb(deb_path, work_dir):
    """يفك ملف .deb ويستخرج أول ملف .dylib داخله"""
    deb_ex = os.path.join(work_dir, "deb_extracted")
    shutil.rmtree(deb_ex, ignore_errors=True)
    os.makedirs(deb_ex, exist_ok=True)

    res = subprocess.run(["dpkg-deb", "-x", deb_path, deb_ex], capture_output=True, text=True)
    if res.returncode != 0:
        raise ValueError(f"فشل فك ملف الـ deb:\n{strip_ansi(res.stderr or res.stdout)[-400:]}")

    found = []
    for root, _, files in os.walk(deb_ex):
        for fn in files:
            if fn.lower().endswith(".dylib"):
                found.append(os.path.join(root, fn))

    if not found:
        raise ValueError("لم يتم العثور على أي ملف .dylib داخل ملف الـ .deb.")

    return found[0]


def upload_temp(file_path):
    """يرفع الملفات الكبيرة على Gofile ويعطي رابط تحميل مباشر"""
    filename = os.path.basename(file_path)

    # 1) المحاولة الأساسية عبر Gofile (يدعم الأحجام الكبيرة مثل 500MB)
    try:
        srv_res = requests.get("https://api.gofile.io/servers", headers=HEADERS, timeout=30)
        srv_res.raise_for_status()
        server = srv_res.json()["data"]["servers"][0]["name"]

        with open(file_path, "rb") as f:
            up_res = requests.post(
                f"https://{server}.gofile.io/contents/uploadfile",
                headers=HEADERS,
                files={"file": (filename, f)},
                timeout=600
            )
        up_res.raise_for_status()
        data = up_res.json()
        if data.get("status") == "ok":
            return data["data"]["downloadPage"]
    except Exception:
        pass

    # 2) بديل احتياطي عبر tmpfiles.org
    with open(file_path, "rb") as f:
        r = requests.post(
            "https://tmpfiles.org/api/v1/upload",
            headers=HEADERS,
            files={"file": (filename, f)},
            timeout=600
        )
    r.raise_for_status()
    page_url = r.json()["data"]["url"]
    return page_url.replace("tmpfiles.org/", "tmpfiles.org/dl/", 1)


def send_result(chat_id, out_path, msg_id):
    size = os.path.getsize(out_path)
    caption = "تم الدمج والتوقيع بنجاح ✅" if USE_CERT else "تم الدمج بنجاح ✅ (بدون شهادة — جاهز للتوقيع)"
    if size <= MAX_TG_UPLOAD:
        with open(out_path, "rb") as f:
            bot.send_document(chat_id, f, caption=caption)
    else:
        bot.edit_message_text("الملف الناتج أكبر من حد تيليجرام (50MB)، جاري رفعه وإنشاء رابط مباشر... ⏳", chat_id, msg_id)
        dl_url = upload_temp(out_path)
        bot.send_message(chat_id, f"{caption}\n\n🔗 رابط التحميل:\n{dl_url}")
    bot.delete_message(chat_id, msg_id)


def patch_macho_slice(data, dylib_path):
    if len(data) < 32:
        raise ValueError("ملف التنفيذ تالف أو صغير جداً.")

    magic, cputype, cpusubtype, filetype, ncmds, sizeofcmds, flags, reserved = struct.unpack_from("<IIIIIIII", data, 0)
    if magic != MH_MAGIC_64:
        return data, False

    path_bytes = dylib_path.encode("utf-8") + b"\x00"
    pad_len = (8 - (len(path_bytes) % 8)) % 8
    path_padded = path_bytes + (b"\x00" * pad_len)
    new_cmdsize = 24 + len(path_padded)

    offset = 32
    end_cmds = 32 + sizeofcmds
    min_sect_offset = len(data)

    for _ in range(ncmds):
        if offset + 8 > len(data):
            break
        cmd, cmdsize = struct.unpack_from("<II", data, offset)
        if cmdsize == 0:
            break

        if cmd in (LC_LOAD_DYLIB, LC_LOAD_WEAK_DYLIB):
            name_off = struct.unpack_from("<I", data, offset + 8)[0]
            str_start = offset + name_off
            str_end = data.find(b"\x00", str_start, offset + cmdsize)
            if str_end != -1:
                existing = data[str_start:str_end].decode("utf-8", errors="ignore")
                if existing == dylib_path:
                    return data, True

        if cmd == LC_SEGMENT_64 and offset + 72 <= len(data):
            nsects = struct.unpack_from("<I", data, offset + 64)[0]
            sect_off = offset + 72
            for _ in range(nsects):
                if sect_off + 80 > len(data):
                    break
                s_offset = struct.unpack_from("<I", data, sect_off + 48)[0]
                if 0 < s_offset < min_sect_offset:
                    min_sect_offset = s_offset
                sect_off += 80

        offset += cmdsize

    if end_cmds + new_cmdsize > min_sect_offset:
        raise ValueError("لا توجد مساحة كافية داخل هيدر التطبيق لحقن الـ dylib.")

    new_cmd = struct.pack("<IIIIII", LC_LOAD_DYLIB, new_cmdsize, 24, 2, 0, 0) + path_padded
    data[end_cmds:end_cmds + new_cmdsize] = new_cmd
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + new_cmdsize)
    return data, True


def inject_dylib_to_ipa(ipa_path, dylib_path, dylib_filename, out_path, work_dir):
    extract_dir = os.path.join(work_dir, "extracted")
    os.makedirs(extract_dir, exist_ok=True)

    with zipfile.ZipFile(ipa_path, "r") as z:
        z.extractall(extract_dir)

    payload_dir = os.path.join(extract_dir, "Payload")
    if not os.path.isdir(payload_dir):
        raise ValueError("ملف الـ IPA لا يحتوي على مجلد Payload.")

    app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
    if not app_dirs:
        raise ValueError("لم يتم العثور على مجلد .app داخل Payload.")

    app_dir = os.path.join(payload_dir, app_dirs[0])
    info_plist_path = os.path.join(app_dir, "Info.plist")
    if not os.path.exists(info_plist_path):
        raise ValueError("ملف Info.plist غير موجود داخل التطبيق.")

    with open(info_plist_path, "rb") as f:
        info = plistlib.load(f)

    exec_name = info.get("CFBundleExecutable")
    if not exec_name:
        raise ValueError("لم يتم العثور على اسم الملف التنفيذي في Info.plist.")

    exec_path = os.path.join(app_dir, exec_name)
    if not os.path.exists(exec_path):
        raise ValueError(f"الملف التنفيذي {exec_name} غير موجود.")

    frameworks_dir = os.path.join(app_dir, "Frameworks")
    os.makedirs(frameworks_dir, exist_ok=True)
    shutil.copy2(dylib_path, os.path.join(frameworks_dir, dylib_filename))

    load_path = f"@executable_path/Frameworks/{dylib_filename}"

    with open(exec_path, "rb") as f:
        raw = bytearray(f.read())

    top_magic = struct.unpack_from(">I", raw, 0)[0]
    patched = False

    if top_magic == FAT_MAGIC:
        nfat_arch = struct.unpack_from(">I", raw, 4)[0]
        for i in range(nfat_arch):
            _, _, slice_off, slice_size, _ = struct.unpack_from(">IIIII", raw, 8 + i * 20)
            slice_data = bytearray(raw[slice_off:slice_off + slice_size])
            slice_data, ok = patch_macho_slice(slice_data, load_path)
            if ok:
                raw[slice_off:slice_off + slice_size] = slice_data
                patched = True
    else:
        raw, patched = patch_macho_slice(raw, load_path)

    if not patched:
        raise ValueError("التطبيق ليس 64-bit Mach-O أو لم يمكن حقنه.")

    with open(exec_path, "wb") as f:
        f.write(raw)

    with zipfile.ZipFile(out_path, "w", zipfile.ZIP_DEFLATED, compresslevel=1) as zout:
        for root, _, files in os.walk(extract_dir):
            for file in files:
                full = os.path.join(root, file)
                rel = os.path.relpath(full, extract_dir)
                zout.write(full, rel)


def process_injection(chat_id, ipa_path, clean_ipa, work_dir, msg_id):
    out_path = os.path.join(work_dir, f"injected_{clean_ipa}")
    if USE_CERT:
        if not (os.path.exists(P12_FILE) and os.path.exists(PROV_FILE)):
            raise ValueError("ملفات الشهادة cert.p12 أو prov.mobileprovision غير موجودة في مجلد البوت.")
        cmd = [
            "zsign", "-k", P12_FILE, "-p", P12_PASS,
            "-m", PROV_FILE, "-l", user_files[chat_id]["dylib"],
            "-z", "1", "-o", out_path, ipa_path
        ]
        res = subprocess.run(cmd, capture_output=True, text=True)
        if res.returncode != 0 or not os.path.exists(out_path):
            err = strip_ansi(res.stderr or res.stdout)[-800:]
            raise ValueError(err or "فشل zsign.")
    else:
        inject_dylib_to_ipa(
            ipa_path,
            user_files[chat_id]["dylib"],
            user_files[chat_id]["dylib_name"],
            out_path,
            work_dir
        )
    send_result(chat_id, out_path, msg_id)


@bot.message_handler(commands=["start"])
def start(message):
    bot.reply_to(
        message,
        "أهلاً! أرسل أولاً ملف التعديل (.dylib أو .deb)\n"
        "وبعدها أرسل ملف التطبيق (.ipa) مباشرة أو أرسل رابطه إذا كان أكبر من 20MB.\n\n"
        "لإلغاء العملية أرسل /cancel"
    )


@bot.message_handler(commands=["cancel"])
def cancel(message):
    chat_id = message.chat.id
    shutil.rmtree(f"/tmp/bot_{chat_id}", ignore_errors=True)
    user_files.pop(chat_id, None)
    bot.reply_to(message, "تم إلغاء العملية ومسح الملفات المؤقتة.")


@bot.message_handler(content_types=["document"])
def handle_docs(message):
    chat_id = message.chat.id
    orig_name = message.document.file_name or ""
    lower_name = orig_name.lower()
    file_size = message.document.file_size or 0

    if file_size > 20 * 1024 * 1024:
        bot.reply_to(message, "حجم الملف أكبر من 20MB (حد تيليجرام).\nارفعه على موقع رفع مثل pixeldrain.com وأرسل لي الرابط بداله.")
        return

    work_dir = f"/tmp/bot_{chat_id}"
    os.makedirs(work_dir, exist_ok=True)
    user_files.setdefault(chat_id, {})

    try:
        file_info = bot.get_file(message.document.file_id)
        downloaded = bot.download_file(file_info.file_path)

        if lower_name.endswith(".dylib"):
            clean_dylib = safe_name(orig_name)
            dylib_path = os.path.join(work_dir, clean_dylib)
            with open(dylib_path, "wb") as f:
                f.write(downloaded)
            user_files[chat_id]["dylib"] = dylib_path
            user_files[chat_id]["dylib_name"] = clean_dylib
            bot.reply_to(message, f"تم استلام {orig_name} ✅\nالحين أرسل ملف الـ .ipa أو رابطه.")

        elif lower_name.endswith(".deb"):
            msg = bot.reply_to(message, "جاري استخراج ملف .dylib من الـ deb... ⏳")
            clean_deb = safe_name(orig_name)
            deb_path = os.path.join(work_dir, clean_deb)
            with open(deb_path, "wb") as f:
                f.write(downloaded)

            extracted_path = extract_dylib_from_deb(deb_path, work_dir)
            orig_dylib = os.path.basename(extracted_path)
            clean_dylib = safe_name(orig_dylib)
            dylib_path = os.path.join(work_dir, clean_dylib)
            shutil.copy2(extracted_path, dylib_path)

            user_files[chat_id]["dylib"] = dylib_path
            user_files[chat_id]["dylib_name"] = clean_dylib
            bot.edit_message_text(
                f"تم استخراج {orig_dylib} من الـ deb بنجاح ✅\nالحين أرسل ملف الـ .ipa أو رابطه.",
                chat_id,
                msg.message_id
            )

        elif lower_name.endswith(".ipa"):
            if "dylib" not in user_files[chat_id]:
                bot.reply_to(message, "أرسل ملف الـ .dylib أو .deb أولاً قبل ملف الـ IPA.")
                return

            clean_ipa = safe_name(orig_name)
            ipa_path = os.path.join(work_dir, clean_ipa)
            with open(ipa_path, "wb") as f:
                f.write(downloaded)

            msg = bot.reply_to(message, "جاري الدمج... انتظر شوي ⏳")
            process_injection(chat_id, ipa_path, clean_ipa, work_dir, msg.message_id)
            shutil.rmtree(work_dir, ignore_errors=True)
            user_files.pop(chat_id, None)
        else:
            bot.reply_to(message, "أرسل ملف بصيغة .dylib أو .deb أو .ipa فقط.")

    except Exception as e:
        bot.reply_to(message, f"فشل الدمج ❌:\n{strip_ansi(str(e))}")
        shutil.rmtree(work_dir, ignore_errors=True)
        user_files.pop(chat_id, None)


@bot.message_handler(func=lambda m: bool(m.text and m.text.strip().startswith(("http://", "https://"))))
def handle_url(message):
    chat_id = message.chat.id
    url = normalize_url(message.text.strip())

    if "dylib" not in user_files.get(chat_id, {}):
        bot.reply_to(message, "أرسل ملف الـ .dylib أو .deb أولاً قبل ما ترسل رابط الـ IPA.")
        return

    work_dir = f"/tmp/bot_{chat_id}"
    os.makedirs(work_dir, exist_ok=True)
    msg = bot.reply_to(message, "جاري تحميل الـ IPA من الرابط... ⏳")

    try:
        parsed_path = urllib.parse.unquote(urllib.parse.urlparse(url).path)
        base_name = os.path.basename(parsed_path)
        if not base_name.lower().endswith(".ipa"):
            base_name = "app.ipa"
        clean_ipa = safe_name(base_name)
        ipa_path = os.path.join(work_dir, clean_ipa)

        with requests.get(url, headers=HEADERS, stream=True, timeout=300, allow_redirects=True) as r:
            r.raise_for_status()
            with open(ipa_path, "wb") as f:
                for chunk in r.iter_content(chunk_size=1024 * 512):
                    if chunk:
                        f.write(chunk)

        bot.edit_message_text("تم التحميل ✅ جاري الدمج... انتظر شوي ⏳", chat_id, msg.message_id)
        process_injection(chat_id, ipa_path, clean_ipa, work_dir, msg.message_id)
        shutil.rmtree(work_dir, ignore_errors=True)
        user_files.pop(chat_id, None)

    except Exception as e:
        bot.reply_to(message, f"فشل التحميل أو الدمج ❌:\n{strip_ansi(str(e))}")
        shutil.rmtree(work_dir, ignore_errors=True)
        user_files.pop(chat_id, None)


print("Bot is running...")
bot.infinity_polling()
