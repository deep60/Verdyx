#!/usr/bin/env python3
"""Describe the benchmark's Android apps, without copying them anywhere.

Runs on the server, inside a container with no network (describe_on_server.sh
with DESCRIBE=apks), and prints a short text profile of each APK:

- zip anomalies Android tolerates but parsers trip on (unknown compression
  methods, the "encrypted" flag, duplicate names, sizes that disagree);
- the manifest: package, SDK levels, permissions, and components with their
  permissions and intent actions, or exactly why it couldn't be parsed;
- how the app is built (Java/Kotlin, Flutter, React Native, Xamarin/.NET,
  Unity, Cordova), since non-Java apps keep their logic outside the DEX;
- the most common code packages in the DEX, and which telling API strings
  occur;
- payloads hidden in assets/, native libraries, signing, and URL hosts.

That is enough to see why the Android analyzer missed an app and write a
detection for it. The files never leave the server and are only read.

    python3 describe_apks.py /bench/manifest.json /bench/samples/malicious [sha256-prefix ...]
"""

from __future__ import annotations

import collections
import json
import re
import struct
import sys
import zipfile
import zlib

MAX_READ = 64 * 1024 * 1024

# android:* attribute resource ids, so stripped attribute names resolve.
ANDROID_ATTRS = {
    0x01010003: "name",
    0x01010006: "permission",
    0x0101000F: "debuggable",
    0x01010010: "exported",
    0x0101020C: "minSdkVersion",
    0x0101021C: "versionName",
    0x01010270: "targetSdkVersion",
    0x01010280: "allowBackup",
    0x010104EC: "usesCleartextTraffic",
}
COMPONENTS = {"activity", "activity-alias", "service", "receiver", "provider"}

# Strings worth knowing about in the DEX string table. The first group is what
# the analyzer already looks for; the rest are candidates for new patterns.
API_STRINGS = [
    # already detected
    "sendTextMessage", "getMessagesFromIntent", "content://sms", "DexClassLoader",
    "InMemoryDexClassLoader", "/system/xbin/su", "setComponentEnabledSetting",
    "performGlobalAction", "dispatchGesture", "lockNow", "wipeData", "PackageInstaller",
    "application/vnd.android.package-archive", "getSubscriberId", "getLine1Number",
    "MediaProjection", "api.telegram.org/bot", "stratum+tcp://", "ProcessBuilder",
    # candidates
    "android/nfc/", "IsoDep", "HostApduService", "processCommandApdu", "nfcgate",
    "AccessibilityNodeInfo", "getRootInActiveWindow", "ACTION_SET_TEXT",
    "TYPE_APPLICATION_OVERLAY", "TYPE_SYSTEM_ALERT", "addJavascriptInterface",
    "getInstalledPackages", "getInstalledApplications", "getRunningAppProcesses",
    "KeyguardManager", "createScreenCaptureIntent", "VirtualDisplay", "ImageReader",
    "getAllCellInfo", "getDeviceId", "ANDROID_ID", "CallLog", "ContactsContract",
    "AudioRecord", "MediaRecorder", "camera2", "FusedLocationProvider",
    "requestLocationUpdates", "WebSocket", "socket.io", "okhttp3/WebSocket",
    "firebase/messaging", "ignoreBatteryOptimizations", "REQUEST_IGNORE_BATTERY_OPTIMIZATIONS",
    "setStreamVolume", "WakeLock", "ClipboardManager", "getPrimaryClip",
    "USSD", "sendUssdRequest", "TelecomManager", "ACTION_CALL", "endCall",
    "Cipher", "AES/", "DESede", "Base64", "javax/crypto", "loadLibrary",
    "Runtime;->exec", "Ljava/lang/Runtime;", "VNC", "rfb", "remote control",
    "bank", "wallet", "seed phrase", "mnemonic", "pin code", "card number",
    "Lcom/google/android/gms/", "Landroidx/", "Lkotlin/",
]

FRAMEWORKS = [
    ("libflutter.so", "Flutter (Dart code in libapp.so)"),
    ("index.android.bundle", "React Native (JavaScript bundle)"),
    ("libreactnativejni", "React Native"),
    ("libhermes", "React Native (Hermes bytecode)"),
    ("assemblies/", "Xamarin / .NET MAUI (code in .NET assemblies)"),
    ("libmonodroid", "Xamarin / .NET MAUI"),
    ("libxamarin", "Xamarin / .NET MAUI"),
    ("libil2cpp.so", "Unity (IL2CPP)"),
    ("libunity.so", "Unity"),
    ("assets/www/", "Cordova / Capacitor (web app)"),
    ("assets/public/", "Capacitor (web app)"),
    ("libb4a", "B4A (Basic4Android)"),
    ("libpython", "Python (Kivy / Chaquopy)"),
    ("libgojni", "Go (gomobile)"),
    ("libkivy", "Kivy"),
]

URL = re.compile(rb"https?://([A-Za-z0-9.\-]{4,100})")
IPPORT = re.compile(rb"\b(?:\d{1,3}\.){3}\d{1,3}:\d{2,5}\b")
PACKAGE = re.compile(rb"L([a-z][a-z0-9_]{0,30}/[a-zA-Z0-9_]{1,30})/")
COMMON_HOSTS = (
    "android.com", "google.com", "googleapis.com", "gstatic.com", "apache.org",
    "w3.org", "xml.org", "github.com", "example.com", "firebaseio.com",
    "facebook.com", "crashlytics.com", "app-measurement.com", "schemas.android.com",
)
METHODS = {0: "stored", 8: "deflate"}


# ── zip ─────────────────────────────────────────────────────────────────────


def read_entry(raw: bytes, info: zipfile.ZipInfo) -> tuple[bytes | None, str]:
    """Read an entry the way Android does: an unknown method is read as
    stored, and the "encrypted" flag is ignored. Returns (data, note)."""
    at = info.header_offset
    if raw[at:at + 4] != b"PK\x03\x04":
        return None, "local header missing"
    name_len, extra_len = struct.unpack_from("<HH", raw, at + 26)
    start = at + 30 + name_len + extra_len
    size = info.compress_size
    if size == 0 or start + size > len(raw):
        size = min(info.file_size or MAX_READ, len(raw) - start)
    body = raw[start:start + min(size, MAX_READ)]
    if info.compress_type == 8:
        try:
            return zlib.decompressobj(-15).decompress(body, MAX_READ), ""
        except zlib.error as err:
            return body, f"deflate failed ({err}); read as stored"
    if info.compress_type != 0:
        return body, f"method {info.compress_type} read as stored"
    return body, ""


def zip_anomalies(infos: list[zipfile.ZipInfo]) -> list[str]:
    out = []
    names = collections.Counter(i.filename for i in infos)
    dups = [n for n, c in names.items() if c > 1]
    if dups:
        out.append(f"duplicate names: {', '.join(dups[:5])}")
    odd = [i for i in infos if i.compress_type not in METHODS]
    if odd:
        methods = collections.Counter(i.compress_type for i in odd)
        out.append(
            f"{len(odd)} entries with unknown compression methods {dict(methods)}, "
            f"e.g. {odd[0].filename}"
        )
    enc = [i for i in infos if i.flag_bits & 1]
    if enc:
        out.append(f"{len(enc)} entries flagged encrypted, e.g. {enc[0].filename}")
    lies = [i for i in infos if i.compress_type == 0 and i.compress_size != i.file_size]
    if lies:
        out.append(f"{len(lies)} stored entries whose sizes disagree, e.g. {lies[0].filename}")
    weird = [i.filename for i in infos if "\\" in i.filename or ".." in i.filename or "\x00" in i.filename]
    if weird:
        out.append(f"odd names: {weird[:3]}")
    return out


# ── binary XML ──────────────────────────────────────────────────────────────


def u16(b: bytes, at: int) -> int:
    return struct.unpack_from("<H", b, at)[0]


def u32(b: bytes, at: int) -> int:
    return struct.unpack_from("<I", b, at)[0]


def pool_strings(b: bytes, at: int) -> list[str]:
    header = u16(b, at + 2)
    count, _styles, flags, start = u32(b, at + 8), u32(b, at + 12), u32(b, at + 16), u32(b, at + 20)
    utf8 = bool(flags & 0x100)
    out = []
    for i in range(min(count, 50_000)):
        try:
            off = at + start + u32(b, at + header + i * 4)
            if utf8:
                n = b[off]
                off += 2 if n & 0x80 else 1
                n = b[off]
                if n & 0x80:
                    n = ((n & 0x7F) << 8) | b[off + 1]
                    off += 2
                else:
                    off += 1
                out.append(b[off:off + n].decode("utf-8", "replace"))
            else:
                n = u16(b, off)
                off += 2
                if n & 0x8000:
                    n = ((n & 0x7FFF) << 16) | u16(b, off)
                    off += 2
                out.append(b[off:off + n * 2].decode("utf-16le", "replace"))
        except (struct.error, IndexError):
            out.append("")
    return out


def parse_manifest(b: bytes) -> tuple[dict | None, list[str]]:
    """Returns (manifest, notes). Tolerant like Android: a bad file header is
    noted, not fatal, and chunks are walked by their own sizes."""
    notes = []
    if len(b) < 8:
        return None, ["manifest shorter than 8 bytes"]
    if u16(b, 0) != 0x0003:
        notes.append(f"file header type 0x{u16(b, 0):04x}, not 0x0003")
    if u16(b, 2) != 8:
        notes.append(f"file header size {u16(b, 2)}, not 8")
    if u32(b, 4) != len(b):
        notes.append(f"declared size {u32(b, 4)}, actual {len(b)}")
    strings: list[str] = []
    resmap: list[int] = []
    m = {"package": None, "minSdk": None, "targetSdk": None, "flags": {}, "permissions": [], "components": []}
    stack = []
    at = 8
    elements = 0
    while at + 8 <= len(b) and elements < 20_000:
        ctype, hsize, csize = u16(b, at), u16(b, at + 2), u32(b, at + 4)
        if csize < 8 or at + csize > len(b):
            notes.append(f"chunk 0x{ctype:04x} at {at} has size {csize}; stopped")
            break
        try:
            if ctype == 0x0001 and not strings:
                strings = pool_strings(b, at)
            elif ctype == 0x0180:
                resmap = [u32(b, at + 8 + 4 * i) for i in range((csize - 8) // 4)]
            elif ctype == 0x0102:
                elements += 1
                ext = at + hsize
                tag = strings[u32(b, ext + 4)] if u32(b, ext + 4) < len(strings) else "?"
                astart, asize, acount = u16(b, ext + 8), u16(b, ext + 10), u16(b, ext + 12)
                attrs = {}
                for i in range(acount):
                    a = ext + astart + i * asize
                    ni, raw_i, dtype, data = u32(b, a + 4), u32(b, a + 8), b[a + 15], u32(b, a + 16)
                    name = ANDROID_ATTRS.get(resmap[ni]) if ni < len(resmap) else None
                    if name is None and ni < len(strings):
                        name = strings[ni]
                    if raw_i != 0xFFFFFFFF and raw_i < len(strings):
                        val = strings[raw_i]
                    elif dtype == 0x03 and data < len(strings):
                        val = strings[data]
                    elif dtype == 0x12:
                        val = data != 0
                    else:
                        val = data
                    if name:
                        attrs[name] = val
                parent = stack[-1] if stack else None
                stack.append(tag)
                if tag == "manifest":
                    m["package"] = attrs.get("package")
                elif tag == "uses-sdk":
                    m["minSdk"], m["targetSdk"] = attrs.get("minSdkVersion"), attrs.get("targetSdkVersion")
                elif tag in ("uses-permission", "uses-permission-sdk-23"):
                    m["permissions"].append(str(attrs.get("name", "?")))
                elif tag == "application":
                    m["flags"] = {k: attrs[k] for k in ("debuggable", "allowBackup", "usesCleartextTraffic") if k in attrs}
                elif tag in COMPONENTS:
                    m["components"].append({"kind": tag, "name": str(attrs.get("name", "?")),
                                            "permission": attrs.get("permission"),
                                            "exported": attrs.get("exported"), "actions": []})
                elif tag == "action" and m["components"] and parent == "intent-filter":
                    m["components"][-1]["actions"].append(str(attrs.get("name", "?")))
            elif ctype == 0x0103 and stack:
                stack.pop()
        except (struct.error, IndexError) as err:
            notes.append(f"chunk 0x{ctype:04x} at {at}: {err}")
        at += csize
    if not strings:
        notes.append("no string pool")
        return None, notes
    if m["package"] is None and not m["permissions"] and not m["components"]:
        notes.append("no manifest element found")
        return None, notes
    return m, notes


# ── report ──────────────────────────────────────────────────────────────────


def short(name: str) -> str:
    return name.rsplit(".", 1)[-1]


def describe(sha: str, entry: dict, raw: bytes) -> str:
    lines = [f"== {sha[:12]}  {entry.get('family') or entry.get('signature') or '?'}  {len(raw):,} bytes"]
    try:
        z = zipfile.ZipFile(__import__("io").BytesIO(raw))
        infos = z.infolist()
    except (zipfile.BadZipFile, ValueError) as err:
        lines.append(f"  not a readable zip: {err}")
        return "\n".join(lines)
    lines.append(f"  zip entries: {len(infos)}")
    for a in zip_anomalies(infos):
        lines.append(f"  ZIP ANOMALY: {a}")

    names = [i.filename for i in infos]
    lower = [n.lower() for n in names]
    found = [label for key, label in FRAMEWORKS if any(key in n for n in lower)]
    lines.append(f"  built with: {', '.join(dict.fromkeys(found)) or 'Java/Kotlin (DEX)'}")

    manifests = [i for i in infos if i.filename == "AndroidManifest.xml"]
    if not manifests:
        lines.append("  MANIFEST: missing")
    else:
        mi = manifests[0]
        data, note = read_entry(raw, mi)
        lines.append(
            f"  manifest entry: method {mi.compress_type} ({METHODS.get(mi.compress_type, 'unknown')}), "
            f"flags 0x{mi.flag_bits:04x}, {mi.compress_size} -> {mi.file_size} bytes"
            + (f", {note}" if note else "")
        )
        try:
            z.read(mi)
        except Exception as err:  # noqa: BLE001 - we want to know which
            lines.append(f"  standard zip reader fails on it: {type(err).__name__}: {err}")
        m, notes = parse_manifest(data or b"")
        for n in notes:
            lines.append(f"  MANIFEST NOTE: {n}")
        if m:
            lines.append(f"  package {m['package']}  sdk {m['minSdk']}..{m['targetSdk']}  {m['flags']}")
            lines.append(f"  permissions ({len(m['permissions'])}): {', '.join(sorted(short(p) for p in m['permissions']))}")
            kinds = collections.Counter(c["kind"] for c in m["components"])
            lines.append(f"  components: {dict(kinds)}")
            launcher = any("android.intent.action.MAIN" in c["actions"] for c in m["components"])
            lines.append(f"  launcher activity: {'yes' if launcher else 'NO'}")
            for c in m["components"]:
                if c["permission"] or (c["actions"] and c["kind"] != "activity"):
                    acts = ", ".join(short(a) for a in c["actions"][:6])
                    perm = f" [{short(str(c['permission']))}]" if c["permission"] else ""
                    lines.append(f"    {c['kind']} {c['name']}{perm} {acts}")

    dex_strings = collections.Counter()
    packages = collections.Counter()
    hosts = set()
    ipports = set()
    dex_count = 0
    payloads = []
    for i in infos:
        n = i.filename.lower()
        is_root_dex = re.fullmatch(r"classes\d*\.dex", i.filename) is not None
        if is_root_dex or n.startswith(("assets/", "res/raw/")):
            data, _ = read_entry(raw, i)
            if not data:
                continue
            if is_root_dex:
                dex_count += 1
                for s in API_STRINGS:
                    if s.encode() in data:
                        dex_strings[s] += 1
                packages.update(p.decode() for p in set(PACKAGE.findall(data)))
                for h in URL.findall(data):
                    host = h.decode().lower()
                    if not any(host == c or host.endswith("." + c) for c in COMMON_HOSTS):
                        hosts.add(host)
                ipports.update(x.decode() for x in IPPORT.findall(data))
            else:
                head = data[:4]
                kind = {b"dex\n": "DEX", b"\x7fELF": "ELF", b"PK\x03\x04": "zip"}.get(head)
                if kind or n.endswith((".apk", ".dex", ".jar", ".so")):
                    payloads.append(f"{i.filename} ({kind or 'not what its name says'}, {len(data):,} B)")
    lines.append(f"  root DEX files: {dex_count}")
    if dex_count:
        top = [f"{p}({c})" for p, c in packages.most_common(25)]
        lines.append(f"  top code packages: {' '.join(top)}")
        lines.append(f"  API strings: {', '.join(sorted(dex_strings)) or 'none'}")
    libs = sorted({n.rsplit('/', 1)[-1] for n in names if n.startswith("lib/") and n.endswith(".so")})
    if libs:
        lines.append(f"  native libs ({len(libs)}): {', '.join(libs[:30])}")
    if payloads:
        lines.append(f"  assets that are code: {'; '.join(payloads[:10])}")
    big_assets = sorted(
        ((i.file_size, i.filename) for i in infos if i.filename.startswith("assets/")), reverse=True
    )[:5]
    if big_assets:
        lines.append("  largest assets: " + ", ".join(f"{n} ({s:,} B)" for s, n in big_assets))
    signing = [n for n in names if n.upper().startswith("META-INF/") and n.upper().endswith((".RSA", ".DSA", ".EC"))]
    lines.append(f"  signing: v1 {signing or 'none'}, v2+ block {'yes' if b'APK Sig Block 42' in raw else 'no'}")
    if hosts:
        lines.append(f"  URL hosts: {', '.join(sorted(hosts)[:20])}")
    if ipports:
        lines.append(f"  ip:port: {', '.join(sorted(ipports)[:10])}")
    return "\n".join(lines)


def main() -> None:
    manifest, folder, *only = sys.argv[1:]
    entries = json.load(open(manifest))["malicious"]
    for e in entries:
        if e.get("category") != "apk":
            continue
        sha = e["sha256"]
        if only and not any(sha.startswith(p) for p in only):
            continue
        try:
            data = open(f"{folder}/{sha}", "rb").read()
        except OSError as err:
            print(f"== {sha[:12]}  missing: {err}\n")
            continue
        try:
            print(describe(sha, e, data))
        except Exception as err:  # noqa: BLE001 - one bad sample mustn't stop the rest
            print(f"== {sha[:12]}  describe failed: {type(err).__name__}: {err}")
        print()


if __name__ == "__main__":
    main()
