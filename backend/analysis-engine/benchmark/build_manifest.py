#!/usr/bin/env python3
"""Pick the malicious half of the benchmark set from MalwareBazaar metadata.

This only reads sample *metadata* (hash, type, family). It never downloads a
sample; fetch_samples.sh does that, on the server, when the benchmark runs.

The set is spread across file types, and each malware family is capped so one
prolific family can't dominate the detection rate. The output is written to
manifest.json and committed, so every benchmark run measures the same files.

Usage:
    ABUSE_CH_API_KEY=... python3 build_manifest.py > manifest.json
"""

import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import defaultdict
from datetime import datetime, timezone

API = "https://mb-api.abuse.ch/api/v1/"

# MalwareBazaar file type -> (benchmark category, how many to take).
QUOTAS = [
    ("exe", "pe", 80),
    ("dll", "pe", 30),
    ("elf", "elf", 30),
    ("ps1", "script", 12),
    ("js", "script", 12),
    ("vbs", "script", 10),
    ("bat", "script", 8),
    ("hta", "script", 5),
    ("doc", "office", 6),
    ("docm", "office", 6),
    ("xls", "office", 6),
    ("xlsm", "office", 6),
    ("pdf", "pdf", 10),
    ("lnk", "lnk", 10),
    ("apk", "apk", 10),
]

PER_FAMILY_CAP = 4
UNKNOWN_FAMILY_CAP = 10
# Most Linux malware is a handful of botnet families (Mirai, Gafgyt), so a
# cap of 4 would leave the ELF category nearly empty.
ELF_FAMILY_CAP = 10
MAX_SIZE = 20 * 1024 * 1024


def query(key, **params):
    data = urllib.parse.urlencode(params).encode()
    for attempt in range(5):
        req = urllib.request.Request(API, data=data, headers={"Auth-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except (urllib.error.URLError, TimeoutError) as err:
            print(f"retrying after {err}", file=sys.stderr)
            time.sleep(5 * (attempt + 1))
    return {"query_status": "request_failed"}


def main():
    key = os.environ.get("ABUSE_CH_API_KEY", "").strip()
    if not key:
        sys.exit("ABUSE_CH_API_KEY is not set")

    family_counts = defaultdict(int)
    samples = []
    seen = set()

    for file_type, category, quota in QUOTAS:
        reply = query(key, query="get_file_type", file_type=file_type, limit=1000)
        if reply.get("query_status") != "ok":
            print(f"{file_type}: {reply.get('query_status')}", file=sys.stderr)
            continue

        taken = 0
        for item in reply["data"]:
            if taken >= quota:
                break
            sha = item.get("sha256_hash")
            size = item.get("file_size") or 0
            if not sha or sha in seen or size > MAX_SIZE:
                continue
            family = item.get("signature") or "unknown"
            if family == "unknown":
                cap = UNKNOWN_FAMILY_CAP
            elif category == "elf":
                cap = ELF_FAMILY_CAP
            else:
                cap = PER_FAMILY_CAP
            if family_counts[family] >= cap:
                continue

            family_counts[family] += 1
            seen.add(sha)
            taken += 1
            samples.append(
                {
                    "sha256": sha,
                    "label": "malicious",
                    "category": category,
                    "file_type": file_type,
                    "family": family,
                    "size": size,
                    "first_seen": item.get("first_seen"),
                    "source": "MalwareBazaar",
                }
            )
        print(f"{file_type}: {taken}/{quota}", file=sys.stderr)

    manifest = {
        "version": 1,
        "created": datetime.now(timezone.utc).strftime("%Y-%m-%d"),
        "malicious": samples,
        # Known-clean software, fetched from each project's official release.
        # Every file inside each archive counts as clean. Entries with "into"
        # are single files (Android apps), kept as they are under
        # clean/<into>/<name>.apk and checked against "sha256" when given.
        # The apps are open-source and chosen because they legitimately use
        # what Android malware abuses: accessibility and overlays (password
        # managers, Key Mapper), SMS (Messages), calls and
        # contacts (Phone), installing apps (Obtainium), shells and debug
        # signing (Termux, Shizuku), and native programs (Orbot). Not dual-use
        # tools such as SMS forwarders, which Verdyx is right to flag.
        "clean_sources": [
            {
                "name": "python-3.12.7-embed-amd64",
                "url": "https://www.python.org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip",
            },
            {
                "name": "MinGit-2.47.0-64-bit",
                "url": "https://github.com/git-for-windows/git/releases/download/v2.47.0.windows.1/MinGit-2.47.0-64-bit.zip",
            },
            {
                "name": "putty-0.81-w64",
                "url": "https://the.earth.li/~sgtatham/putty/0.81/w64/putty.zip",
            },
            {
                "name": "notepad++-8.7-portable-x64",
                "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.portable.x64.zip",
            },
            {
                "name": "bitwarden-2026.11.1-fdroid",
                "url": "https://github.com/bitwarden/android/releases/download/v2026.11.1-bwpm/com.x8bit.bitwarden-fdroid.apk",
                "into": "android-apps",
                "sha256": "9f4e2dc177af3a6dd1ec45aea49eb2aa5929bca5ab7f0b3d33b3db8d5790c2b4",
            },
            {
                "name": "fossify-messages-1.10.3",
                "url": "https://github.com/FossifyOrg/Messages/releases/download/1.10.3/messages-27-foss-release.apk",
                "into": "android-apps",
                "sha256": "76cb0756d22fae9b8b24683d550d7391963b9b856d331dd536f74de8bf628674",
            },
            {
                "name": "fossify-phone-1.11.1",
                "url": "https://github.com/FossifyOrg/Phone/releases/download/1.11.1/phone-22-foss-release.apk",
                "into": "android-apps",
                "sha256": "d1ad08467034e5138a6e68f03b6e150f0bb010dfcbf490ff3d2bd4822b755728",
            },
            {
                "name": "keymapper-4.7.2",
                "url": "https://github.com/keymapperorg/KeyMapper/releases/download/v4.7.2/keymapper-4.7.2-foss.apk",
                "into": "android-apps",
                "sha256": "916575a9b2a196e539a1505eddeee772e946a9ea251fb8d5c5c29e0c9d7c3e2b",
            },
            {
                "name": "keepassdx-4.5.9-libre",
                "url": "https://github.com/Kunzisoft/KeePassDX/releases/download/4.5.9/KeePassDX-4.5.9-libre.apk",
                "into": "android-apps",
                "sha256": "7f99ce824be52c070b43e7e29075a0460847598fcffbe251a71a7a03e0bd173d",
            },
            {
                "name": "newpipe-0.29.3",
                "url": "https://github.com/TeamNewPipe/NewPipe/releases/download/v0.29.3/NewPipe_v0.29.3.apk",
                "into": "android-apps",
                "sha256": "0ab2b9b5103bd3173cb4540f9a2fe660d93a44ac17254e7d13b26d1d8f012192",
            },
            {
                "name": "obtainium-1.7.5-arm64",
                "url": "https://github.com/ImranR98/Obtainium/releases/download/v1.7.5/app-arm64-v8a-fdroid-release.apk",
                "into": "android-apps",
                "sha256": "908750298d14ad3a3c5b026f6a6c058ad96b28cf597b29adc983cf1e08d397f9",
            },
            {
                "name": "orbot-17.9.9-arm64",
                "url": "https://github.com/guardianproject/orbot/releases/download/17.9.9-RC-1-tor-0.4.9.17.1/Orbot-17.9.9-RC-1-tor-0.4.9.17.1-fullperm-play-arm64-v8a-release.apk",
                "into": "android-apps",
                "sha256": "0be6755b96658cac80dc2ce28c5d91d25ab60cd7b770c0ce13f112d422e724c1",
            },
            {
                "name": "thunderbird-26.0",
                "url": "https://github.com/thunderbird/thunderbird-android/releases/download/THUNDERBIRD_26_0/thunderbird-26.0.apk",
                "into": "android-apps",
                "sha256": "149a0c796d9c7eacb0d12d6536c1661be4f81d191fac51767aabb7f503b6ac44",
            },
            {
                "name": "termux-0.118.3-arm64",
                "url": "https://github.com/termux/termux-app/releases/download/v0.118.3/termux-app_v0.118.3%2Bgithub-debug_arm64-v8a.apk",
                "into": "android-apps",
            },
            {
                "name": "shizuku-13.6.0",
                "url": "https://github.com/RikkaApps/Shizuku/releases/download/v13.6.0/shizuku-v13.6.0.r1086.2650830c-release.apk",
                "into": "android-apps",
            },
        ],
    }
    json.dump(manifest, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
