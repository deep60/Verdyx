#!/usr/bin/env python3
"""Pick the malicious half of the benchmark set from MalwareBazaar metadata.

This only reads sample *metadata* (hash, type, family). It never downloads a
sample; fetch_samples.sh does that, on the server, when the benchmark runs.

The set is spread across file types, and each malware family is capped so one
prolific family can't dominate the detection rate. The output is written to
manifest.json and committed, so every benchmark run measures the same files.

Usage:
    ABUSE_CH_API_KEY=... python3 build_manifest.py > manifest.json
    ABUSE_CH_API_KEY=... python3 build_manifest.py --extend manifest.json > manifest.new.json

--extend keeps every sample already in the given manifest and only adds new
ones up to QUOTAS, so the new set still contains the old one and earlier runs
stay comparable. Clean sources it lacks are added.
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
    ("pdf", "pdf", 50),
    ("lnk", "lnk", 10),
    ("apk", "apk", 50),
    # Archives as delivered. The engines unpack zip, 7z and gzip; RAR is
    # measured too, to show what is missed when an archive can't be opened.
    ("zip", "archive", 20),
    ("7z", "archive", 10),
    ("rar", "archive", 10),
    ("gz", "archive", 5),
]

PER_FAMILY_CAP = 4
# Samples with no family name aren't one family, so they're capped per file
# type instead: half the type's quota, and at least 10. Most PDFs and archives
# on MalwareBazaar have no family name, and one cap shared by every type left
# those categories with a handful of samples.
UNKNOWN_MIN_CAP = 10
# Most Linux malware is a handful of botnet families (Mirai, Gafgyt), so a
# cap of 4 would leave the ELF category nearly empty.
ELF_FAMILY_CAP = 10
MAX_SIZE = 20 * 1024 * 1024


# Known-clean software, fetched from each project's official release.
# Entries without "into" are release archives: every file inside counts as
# clean. Entries with "into" are single files kept whole under
# clean/<into>/<name>.<ext> ("ext" defaults to apk) and checked against
# "sha256" when given.
#
# android-apps: open-source apps chosen because they legitimately use what
#   Android malware abuses: accessibility and overlays (password managers,
#   Key Mapper), keyboards (FlorisBoard, HeliBoard), SMS (Messages, SMS
#   Import/Export), calls and contacts (Phone, Contacts), VPN services
#   (NetGuard, Rethink, TrackerControl), installing apps (Obtainium, App
#   Manager), shells and debug signing (Termux, Shizuku), and native programs
#   (Orbot). Not dual-use tools such as SMS forwarders, which Verdyx is right
#   to flag.
# pdf-documents: fillable tax forms with embedded files (IRS prior-year
#   forms), standards and papers, some with JavaScript actions.
# office-documents: Word, Excel and PowerPoint files from Apache POI's test
#   data (pinned to the REL_5_2_5 tag), old and new formats, eight with
#   harmless macros, plus real-world forms and a budget template POI collected.
# archives: release archives kept whole (zip, 7z, tar.gz), so the unpacker
#   and the engines reading the members are measured on clean input.
CLEAN_SOURCES = [
    {
        "name": "python-3.12.7-embed-amd64",
        "url": "https://www.python.org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip"
    },
    {
        "name": "MinGit-2.47.0-64-bit",
        "url": "https://github.com/git-for-windows/git/releases/download/v2.47.0.windows.1/MinGit-2.47.0-64-bit.zip"
    },
    {
        "name": "putty-0.81-w64",
        "url": "https://the.earth.li/~sgtatham/putty/0.81/w64/putty.zip"
    },
    {
        "name": "notepad++-8.7-portable-x64",
        "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.portable.x64.zip"
    },
    {
        "name": "pester-5.6.1",
        "url": "https://github.com/pester/Pester/archive/refs/tags/5.6.1.zip"
    },
    {
        "name": "psscriptanalyzer-1.23.0",
        "url": "https://github.com/PowerShell/PSScriptAnalyzer/archive/refs/tags/1.23.0.zip"
    },
    {
        "name": "jquery-3.7.1",
        "url": "https://github.com/jquery/jquery/archive/refs/tags/3.7.1.zip"
    },
    {
        "name": "bootstrap-5.3.3-dist",
        "url": "https://github.com/twbs/bootstrap/releases/download/v5.3.3/bootstrap-5.3.3-dist.zip"
    },
    {
        "name": "bitwarden-2026.11.1-fdroid",
        "url": "https://github.com/bitwarden/android/releases/download/v2026.11.1-bwpm/com.x8bit.bitwarden-fdroid.apk",
        "into": "android-apps",
        "sha256": "9f4e2dc177af3a6dd1ec45aea49eb2aa5929bca5ab7f0b3d33b3db8d5790c2b4"
    },
    {
        "name": "fossify-messages-1.10.3",
        "url": "https://github.com/FossifyOrg/Messages/releases/download/1.10.3/messages-27-foss-release.apk",
        "into": "android-apps",
        "sha256": "76cb0756d22fae9b8b24683d550d7391963b9b856d331dd536f74de8bf628674"
    },
    {
        "name": "fossify-phone-1.11.1",
        "url": "https://github.com/FossifyOrg/Phone/releases/download/1.11.1/phone-22-foss-release.apk",
        "into": "android-apps",
        "sha256": "d1ad08467034e5138a6e68f03b6e150f0bb010dfcbf490ff3d2bd4822b755728"
    },
    {
        "name": "keymapper-4.7.2",
        "url": "https://github.com/keymapperorg/KeyMapper/releases/download/v4.7.2/keymapper-4.7.2-foss.apk",
        "into": "android-apps",
        "sha256": "916575a9b2a196e539a1505eddeee772e946a9ea251fb8d5c5c29e0c9d7c3e2b"
    },
    {
        "name": "keepassdx-4.5.9-libre",
        "url": "https://github.com/Kunzisoft/KeePassDX/releases/download/4.5.9/KeePassDX-4.5.9-libre.apk",
        "into": "android-apps",
        "sha256": "7f99ce824be52c070b43e7e29075a0460847598fcffbe251a71a7a03e0bd173d"
    },
    {
        "name": "newpipe-0.29.3",
        "url": "https://github.com/TeamNewPipe/NewPipe/releases/download/v0.29.3/NewPipe_v0.29.3.apk",
        "into": "android-apps",
        "sha256": "0ab2b9b5103bd3173cb4540f9a2fe660d93a44ac17254e7d13b26d1d8f012192"
    },
    {
        "name": "obtainium-1.7.5-arm64",
        "url": "https://github.com/ImranR98/Obtainium/releases/download/v1.7.5/app-arm64-v8a-fdroid-release.apk",
        "into": "android-apps",
        "sha256": "908750298d14ad3a3c5b026f6a6c058ad96b28cf597b29adc983cf1e08d397f9"
    },
    {
        "name": "orbot-17.9.9-arm64",
        "url": "https://github.com/guardianproject/orbot/releases/download/17.9.9-RC-1-tor-0.4.9.17.1/Orbot-17.9.9-RC-1-tor-0.4.9.17.1-fullperm-play-arm64-v8a-release.apk",
        "into": "android-apps",
        "sha256": "0be6755b96658cac80dc2ce28c5d91d25ab60cd7b770c0ce13f112d422e724c1"
    },
    {
        "name": "thunderbird-26.0",
        "url": "https://github.com/thunderbird/thunderbird-android/releases/download/THUNDERBIRD_26_0/thunderbird-26.0.apk",
        "into": "android-apps",
        "sha256": "149a0c796d9c7eacb0d12d6536c1661be4f81d191fac51767aabb7f503b6ac44"
    },
    {
        "name": "termux-0.118.3-arm64",
        "url": "https://github.com/termux/termux-app/releases/download/v0.118.3/termux-app_v0.118.3%2Bgithub-debug_arm64-v8a.apk",
        "into": "android-apps"
    },
    {
        "name": "shizuku-13.6.0",
        "url": "https://github.com/RikkaApps/Shizuku/releases/download/v13.6.0/shizuku-v13.6.0.r1086.2650830c-release.apk",
        "into": "android-apps"
    },
    {
        "name": "fossify-contacts-1.6.0",
        "url": "https://github.com/FossifyOrg/Contacts/releases/download/1.6.0/contacts-13-foss-release.apk",
        "into": "android-apps",
        "sha256": "6a89be96b5ec39f5e2b11bd61dc7031f4b88261b324ab13af5743fbc62f0cddb"
    },
    {
        "name": "fossify-calendar-1.12.2",
        "url": "https://github.com/FossifyOrg/Calendar/releases/download/1.12.2/calendar-25-foss-release.apk",
        "into": "android-apps",
        "sha256": "2825816d0a972bd85eb289e556221293fadecfd3179a4a2531bde6f89c6f0238"
    },
    {
        "name": "fossify-file-manager-1.6.5",
        "url": "https://github.com/FossifyOrg/File-Manager/releases/download/1.6.5/file-manager-17-foss-release.apk",
        "into": "android-apps",
        "sha256": "ba653eade09420992b7d0168febf2bf2b7c0b5392c0c1199a5c2a752d20dc9f4"
    },
    {
        "name": "fossify-gallery-1.14.3-arm64",
        "url": "https://github.com/FossifyOrg/Gallery/releases/download/1.14.3/gallery-52-foss-arm64-v8a-release.apk",
        "into": "android-apps",
        "sha256": "9fd3e3ba6843825728872cc9e7ca236450fb207c69fe7423b7aeb83dca42da67"
    },
    {
        "name": "florisboard-0.5.2",
        "url": "https://github.com/florisboard/florisboard/releases/download/v0.5.2/florisboard-0.5.2-stable.apk",
        "into": "android-apps",
        "sha256": "139624e579018e7fb28fc946cd7740096d964d4b97d88f65ffd37e1b23d20de0"
    },
    {
        "name": "heliboard-4.2",
        "url": "https://github.com/HeliBorg/HeliBoard/releases/download/v4.2/HeliBoard_4.2-release.apk",
        "into": "android-apps",
        "sha256": "69b2b2fb349934371b1ed2d3569541cc0bda987f8aaf5eb5f5b157961f76de86"
    },
    {
        "name": "netguard-2.337",
        "url": "https://github.com/M66B/NetGuard/releases/download/2.337/NetGuard-v2.337-release.apk",
        "into": "android-apps",
        "sha256": "150a0362f04408c2d3cc7fb38d7e126445019d523489c8d82df6fb456c4e6ad2"
    },
    {
        "name": "rethink-0.5.8-arm64",
        "url": "https://github.com/celzero/rethink-app/releases/download/v0.5.8/rethink-70-arm64-v8a.apk",
        "into": "android-apps",
        "sha256": "2eb2c79f3c3e87dcaf42f5c43d307fe3665c7e1c8a25c6f966212ee49fb53eeb"
    },
    {
        "name": "appmanager-4.1.1",
        "url": "https://github.com/MuntashirAkon/AppManager/releases/download/v4.1.1/AppManager_v4.1.1.apk",
        "into": "android-apps",
        "sha256": "2540d6d9352acd8b04d6210140630a380abb1bc46ad4745c89ad97603dee3c40"
    },
    {
        "name": "sms-import-export-2.13.0",
        "url": "https://github.com/tmo1/sms-ie/releases/download/v2.13.0/com.github.tmo1.sms_ie-v2.13.0-standard-release.apk",
        "into": "android-apps",
        "sha256": "b8c884db781b03c1dcdcf497ee5af7151a5ad27d041c519aa31db58058a5e6e6"
    },
    {
        "name": "aegis-3.4.3",
        "url": "https://github.com/beemdevelopment/Aegis/releases/download/v3.4.3/aegis-v3.4.3.apk",
        "into": "android-apps",
        "sha256": "fa091c91912c0d56ec3553394fac4158f9a9d178e93bcbb35419601d788cb528"
    },
    {
        "name": "libretube-32.1",
        "url": "https://github.com/libre-tube/LibreTube/releases/download/v32.1/app-release.apk",
        "into": "android-apps",
        "sha256": "437dbb55540ac573f864938fc3595f69fc13df5d568b237aded9935559fe1353"
    },
    {
        "name": "trackercontrol-2026110101",
        "url": "https://github.com/TrackerControl/tracker-control-android/releases/download/2026110101/TrackerControl-githubRelease-latest.apk",
        "into": "android-apps",
        "sha256": "e12262fb1a60c5658ea8c39ca71fa8969a94768e44e981a76b65312fe636a239"
    },
    {
        "name": "arxiv-1706.03762v7",
        "url": "https://arxiv.org/pdf/1706.03762v7",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "bdfaa68d8984f0dc02beaca527b76f207d99b666d31d1da728ee0728182df697"
    },
    {
        "name": "arxiv-1512.03385v1",
        "url": "https://arxiv.org/pdf/1512.03385v1",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "1e0651b6810ecba34a3dbc5b5b0209226f889004607c1f203540a48d64e5a93a"
    },
    {
        "name": "arxiv-2005.14165v4",
        "url": "https://arxiv.org/pdf/2005.14165v4",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "97fd272f1fdfc18677462d0292f5fbf26ca86b4d1b485c2dba03269b643a0e83"
    },
    {
        "name": "nist-sp-800-53r5",
        "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-53r5.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "fc63bcd61715d0181dd8e85998b1e6201ae3515fc6626102101cab1841e11ec6"
    },
    {
        "name": "nist-cswp-29-csf2",
        "url": "https://nvlpubs.nist.gov/nistpubs/CSWP/NIST.CSWP.29.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "3c31f46fee98cac0c4323453e5109291a213b4de7fef8c058af9bf67f717433c"
    },
    {
        "name": "nist-sp-800-63b",
        "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-63b.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "ccfce7510a1267933f912d023306c6e7d485f21be63d271108b61aad6139127e"
    },
    {
        "name": "nist-sp-800-61r2",
        "url": "https://nvlpubs.nist.gov/nistpubs/SpecialPublications/NIST.SP.800-61r2.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "b1c5ead0632dcfb979c59d8c462b094ad2465ddaf62d5c246289d6d9b4419df1"
    },
    {
        "name": "irs-f1040-2023",
        "url": "https://www.irs.gov/pub/irs-prior/f1040--2023.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "a410ce39e1f9b75ab3ddd8c314b9e7dce022ed6e3aebde5418a58b88f1e0213c"
    },
    {
        "name": "irs-f1040sc-2023",
        "url": "https://www.irs.gov/pub/irs-prior/f1040sc--2023.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "d475d0c135c0ebc599eadd1a228cbb124a60b0b6ca69a32ae0d355f5708755ff"
    },
    {
        "name": "irs-fw4-2024",
        "url": "https://www.irs.gov/pub/irs-prior/fw4--2024.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "e60e3af7512073bffbd7ef3c4f3a2fc9593d2aed2e420718d4ccf17659e2c3ed"
    },
    {
        "name": "irs-fw9-2018",
        "url": "https://www.irs.gov/pub/irs-prior/fw9--2018.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "78366390cd4e3db89e06009fce54df272bee0d3b34003f3a786c4835239bfdff"
    },
    {
        "name": "irs-fw8ben-2021",
        "url": "https://www.irs.gov/pub/irs-prior/fw8ben--2021.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "b821dc1172c91b348a65675529cc792782f11fc1ae8579df92d627113203f918"
    },
    {
        "name": "irs-f4868-2023",
        "url": "https://www.irs.gov/pub/irs-prior/f4868--2023.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "6cdb7bb2c840a679e4f5ff7b0f7869f633615b0b919f2a9b961d95c8a48e1d86"
    },
    {
        "name": "irs-p17-2023",
        "url": "https://www.irs.gov/pub/irs-prior/p17--2023.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "01b4e7a90a5c7031bb8ef66036a13af75117658f4c94b0157fc360fb33cf425e"
    },
    {
        "name": "pdf32000-2008",
        "url": "https://opensource.adobe.com/dc-acrobat-sdk-docs/pdfstandards/PDF32000_2008.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "9de0ca9e8570d6209e8bd48a355be8eb6ec376acfc3fc3ae97cd8730351417ff"
    },
    {
        "name": "bitcoin-whitepaper",
        "url": "https://bitcoin.org/bitcoin.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "b1674191a88ec5cdd733e4240a81803105dc412d6c6708d53ab94fc248f4f553"
    },
    {
        "name": "archive-python-3.12.7-embed-amd64",
        "url": "https://www.python.org/ftp/python/3.12.7/python-3.12.7-embed-amd64.zip",
        "into": "archives",
        "ext": "zip",
        "sha256": "0d57bb6cb078b74d23dbfe91f77d6780d45bed328911609f1f7ee2ba1606bf44"
    },
    {
        "name": "archive-MinGit-2.47.0-64-bit",
        "url": "https://github.com/git-for-windows/git/releases/download/v2.47.0.windows.1/MinGit-2.47.0-64-bit.zip",
        "into": "archives",
        "ext": "zip",
        "sha256": "6b175d4675bfa7014ba649e3c0976da2a281d89bd9a096f1f41437f9995497a8"
    },
    {
        "name": "archive-putty-0.81-w64",
        "url": "https://the.earth.li/~sgtatham/putty/0.81/w64/putty.zip",
        "into": "archives",
        "ext": "zip",
        "sha256": "7778a9457f089852d4f531554952739f126000cbd61a504f65f168904f5c50f2"
    },
    {
        "name": "archive-notepad++-8.7-portable-x64",
        "url": "https://github.com/notepad-plus-plus/notepad-plus-plus/releases/download/v8.7/npp.8.7.portable.x64.zip",
        "into": "archives",
        "ext": "zip",
        "sha256": "1955191d7fe07d2a1cb10ceb6f6c2c55b6c2fef07623dcef72efbd5417c334fa"
    },
    {
        "name": "archive-python-3.12.7-source",
        "url": "https://www.python.org/ftp/python/3.12.7/Python-3.12.7.tgz",
        "into": "archives",
        "ext": "tgz",
        "sha256": "73ac8fe780227bf371add8373c3079f42a0dc62deff8d612cd15a618082ab623"
    },
    {
        "name": "archive-gnu-hello-2.12.1",
        "url": "https://ftp.gnu.org/gnu/hello/hello-2.12.1.tar.gz",
        "into": "archives",
        "ext": "tar.gz",
        "sha256": "8d99142afd92576f30b0cd7cb42a8dc6809998bc5d607d88761f512e26c7db20"
    },
    {
        "name": "archive-node-v20.18.0-win-x64",
        "url": "https://nodejs.org/dist/v20.18.0/node-v20.18.0-win-x64.zip",
        "into": "archives",
        "ext": "zip",
        "sha256": "f5cea43414cc33024bbe5867f208d1c9c915d6a38e92abeee07ed9e563662297"
    },
    {
        "name": "rfc9110-http-semantics",
        "url": "https://www.rfc-editor.org/rfc/rfc9110.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "60b30efa1048900833d1758440247fe8ac85a3134f2327388dcb24e07d814c89"
    },
    {
        "name": "ecma-262-15th-2024",
        "url": "https://ecma-international.org/wp-content/uploads/ECMA-262_15th_edition_june_2024.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "c7558ec49d7b6ed7fdc2b375655cbfb1fb0e0f30f64a26c2f29811401fd19853"
    },
    {
        "name": "irs-fw2-2023",
        "url": "https://www.irs.gov/pub/irs-prior/fw2--2023.pdf",
        "into": "pdf-documents",
        "ext": "pdf",
        "sha256": "c8cc09949241ef1c3e6154bdbf82d0a4eff6a56588a7f1836ce967240d326a83"
    },
    {
        "name": "archive-7zip-26.06-extra",
        "url": "https://github.com/ip7z/7zip/releases/download/26.06/7z2606-extra.7z",
        "into": "archives",
        "ext": "7z",
        "sha256": "396c180f12d2247c24b0b1fcd482c6fc2a2700f61211ffede1061dd971f5e104"
    },
    {
        "name": "archive-lzma-26.06-sdk",
        "url": "https://github.com/ip7z/7zip/releases/download/26.06/lzma2606.7z",
        "into": "archives",
        "ext": "7z",
        "sha256": "1d9da340870b12712e9068be178a4436fbad785486b62aed6e2aa88ea1e3bb65"
    },
    {
        "name": "poi-headerwithmacros-doc",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/HeaderWithMacros.doc",
        "into": "office-documents",
        "ext": "doc",
        "sha256": "98b991a18dddaebeda8a3efd0951abeb2a4ce4b6065ed6a2f1c7aa13dbb526f8"
    },
    {
        "name": "poi-sampledoc-doc",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/SampleDoc.doc",
        "into": "office-documents",
        "ext": "doc",
        "sha256": "717585c0a88f20862c86220163dd03da87cd743970354c6b29add32725f2e833"
    },
    {
        "name": "poi-sampledoc-docx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/SampleDoc.docx",
        "into": "office-documents",
        "ext": "docx",
        "sha256": "ea2c517bd7be4628887eb97f630334b93b894f4522d2c0adae263e602d76df92"
    },
    {
        "name": "poi-simplemacro-doc",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/SimpleMacro.doc",
        "into": "office-documents",
        "ext": "doc",
        "sha256": "39e9608c711d38f298ed20a5bfae12fcdaed6f4be2be4d26db670475216ca393"
    },
    {
        "name": "poi-simplemacro-docm",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/SimpleMacro.docm",
        "into": "office-documents",
        "ext": "docm",
        "sha256": "fd591958fcf5322f72c0a740e9606309c949254bda4c3d9bd966481ddf220563"
    },
    {
        "name": "poi-international-travel-approval-request-form-doc",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/au.edu.utas.www___data_assets_word_doc_0003_154335_International-Travel-Approval-Request-Form.doc",
        "into": "office-documents",
        "ext": "doc",
        "sha256": "b75b0afb94d942d583f5c0bd71dc85774e5477425bda576ec19b26a66d291112"
    },
    {
        "name": "poi-school-concert-seat-booking-form-2011-12-doc",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/ca.kwsymphony.www_education_School_Concert_Seat_Booking_Form_2011-12.doc",
        "into": "office-documents",
        "ext": "doc",
        "sha256": "d8edfda1e7403795ea414d289d852ea324429e249aa65f9ec3b21ffbd1b4a802"
    },
    {
        "name": "poi-form-footnotes-docx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/form_footnotes.docx",
        "into": "office-documents",
        "ext": "docx",
        "sha256": "a890294bfbdc63f6d03eab61efc1e98cb51d59f0920541150dd7082f9bdf31f1"
    },
    {
        "name": "poi-sample-docx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/document/sample.docx",
        "into": "office-documents",
        "ext": "docx",
        "sha256": "be4fc1bf778ad8183f714e09b9df40669de34e9ecbc3adecfc8953f00749036f"
    },
    {
        "name": "poi-sampleshow-pptx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/slideshow/SampleShow.pptx",
        "into": "office-documents",
        "ext": "pptx",
        "sha256": "bfb4b2f07c9233afd2f32aa5781d849d0c7d225bf03721a10becf487b481d828"
    },
    {
        "name": "poi-simplemacro-pptm",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/slideshow/SimpleMacro.pptm",
        "into": "office-documents",
        "ext": "pptm",
        "sha256": "8a3573c82fd07a301d7f175b8bee646c0b58eb8a945bd0ff408225b6e2b89b15"
    },
    {
        "name": "poi-withmacros-ppt",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/slideshow/WithMacros.ppt",
        "into": "office-documents",
        "ext": "ppt",
        "sha256": "b11f51046ee699b72e29a53adffe71161a59a2bb5f9369839834c974d7690a61"
    },
    {
        "name": "poi-pie-chart-pptx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/slideshow/pie-chart.pptx",
        "into": "office-documents",
        "ext": "pptx",
        "sha256": "3b6404b59b24cb79fbb91fc2e92bd8b80cdc340aeed71a1ec1e267db0d8ad444"
    },
    {
        "name": "poi-50867-with-table-xlsx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/50867_with_table.xlsx",
        "into": "office-documents",
        "ext": "xlsx",
        "sha256": "142c5e3e48bde3adb5378f7c143b7374f24177d949b6117e4cbfd7ab1e7bae1a"
    },
    {
        "name": "poi-basic-expense-template-2011-xls",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/Basic_Expense_Template_2011.xls",
        "into": "office-documents",
        "ext": "xls",
        "sha256": "045d3dd646819787b84e6a078226fe6571b009210506958d31d2feb96404f387"
    },
    {
        "name": "poi-conditionalformattingsamples-xlsx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/ConditionalFormattingSamples.xlsx",
        "into": "office-documents",
        "ext": "xlsx",
        "sha256": "8dfa997a642c00a1da8c0750c371f204553a98c537ca046028b052f9b424a074"
    },
    {
        "name": "poi-datatablecities-xlsx",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/DataTableCities.xlsx",
        "into": "office-documents",
        "ext": "xlsx",
        "sha256": "3b17486d4015b124423d38966a0aa88757b2177087941a905704b634204aed4e"
    },
    {
        "name": "poi-simplemacro-xls",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/SimpleMacro.xls",
        "into": "office-documents",
        "ext": "xls",
        "sha256": "0e92c9bb018abd8a5f9121d65827c9e3bd280777219cb77a2efd70635143c00a"
    },
    {
        "name": "poi-simplemacro-xlsm",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/SimpleMacro.xlsm",
        "into": "office-documents",
        "ext": "xlsm",
        "sha256": "f76c986f4ebc25c2cc57c088b2511a1269f4bd61d6223a2ab58db351da348ba6"
    },
    {
        "name": "poi-squaremacro-xls",
        "url": "https://raw.githubusercontent.com/apache/poi/REL_5_2_5/test-data/spreadsheet/SquareMacro.xls",
        "into": "office-documents",
        "ext": "xls",
        "sha256": "3fe72d16a8ffb870e47a5a6724329516661f5d7c1f6d98ee8e3bda20e2edd4a9"
    }
]


def query(key, **params):
    data = urllib.parse.urlencode(params).encode()
    for attempt in range(5):
        req = urllib.request.Request(API, data=data, headers={"Auth-Key": key})
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as err:
            # A refused key won't start working on a retry.
            if err.code in (401, 403):
                sys.exit(
                    f"MalwareBazaar refused the API key (HTTP {err.code}). "
                    "Check that ABUSE_CH_API_KEY holds your abuse.ch Auth-Key and nothing else."
                )
            print(f"retrying after {err}", file=sys.stderr)
            time.sleep(5 * (attempt + 1))
        except (urllib.error.URLError, TimeoutError) as err:
            print(f"retrying after {err}", file=sys.stderr)
            time.sleep(5 * (attempt + 1))
    return {"query_status": "request_failed"}


def family_key(category, family):
    """What a family cap counts: unnamed samples are counted per category."""
    return f"unknown:{category}" if family == "unknown" else family


def main():
    key = os.environ.get("ABUSE_CH_API_KEY", "").strip()
    if not key:
        sys.exit("ABUSE_CH_API_KEY is not set")

    base = None
    if len(sys.argv) == 3 and sys.argv[1] == "--extend":
        with open(sys.argv[2]) as f:
            base = json.load(f)
    elif len(sys.argv) > 1:
        sys.exit(__doc__)

    family_counts = defaultdict(int)
    type_counts = defaultdict(int)
    samples = list(base["malicious"]) if base else []
    seen = {s["sha256"] for s in samples}
    for s in samples:
        family_counts[family_key(s["category"], s["family"])] += 1
        type_counts[s["file_type"]] += 1

    for file_type, category, quota in QUOTAS:
        reply = query(key, query="get_file_type", file_type=file_type, limit=1000)
        if reply.get("query_status") != "ok":
            print(f"{file_type}: {reply.get('query_status')}", file=sys.stderr)
            continue

        taken = type_counts[file_type]
        for item in reply["data"]:
            if taken >= quota:
                break
            sha = item.get("sha256_hash")
            size = item.get("file_size") or 0
            if not sha or sha in seen or size > MAX_SIZE:
                continue
            family = item.get("signature") or "unknown"
            if family == "unknown":
                cap = max(UNKNOWN_MIN_CAP, quota // 2)
            elif category == "elf":
                cap = ELF_FAMILY_CAP
            else:
                cap = PER_FAMILY_CAP
            if family_counts[family_key(category, family)] >= cap:
                continue

            family_counts[family_key(category, family)] += 1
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

    clean_sources = list(base["clean_sources"]) if base else []
    have = {c["name"] for c in clean_sources}
    clean_sources += [c for c in CLEAN_SOURCES if c["name"] not in have]

    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    manifest = {
        "version": 1,
        "created": base["created"] if base else today,
        **({"extended": today} if base else {}),
        "malicious": samples,
        "clean_sources": clean_sources,
    }
    json.dump(manifest, sys.stdout, indent=2)
    sys.stdout.write("\n")


if __name__ == "__main__":
    main()
