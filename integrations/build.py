"""Builds the files customers download into packages/.

python build.py           writes them
python build.py --check   fails if they don't match the sources
"""

import base64
import gzip
import io
import json
import sys
import tarfile
from pathlib import Path

import yaml

HERE = Path(__file__).resolve().parent
DIST = HERE / "packages"
SPLUNK_FILES = ["__init__.py", "verdyx.json", "verdyx.svg", "verdyx_connector.py", "verdyx_dark.svg"]


class Plain(yaml.SafeDumper):
    def ignore_aliases(self, data):  # write repeated parts out in full
        return True


Plain.add_representer(
    str, lambda d, s: d.represent_scalar("tag:yaml.org,2002:str", s, style="|" if "\n" in s else None))


def xsoar():
    """One YAML with the code and logo inside, which is what the UI takes."""
    unified = yaml.safe_load((HERE / "xsoar/verdyx.yml").read_text("utf-8"))
    unified["script"]["script"] = (HERE / "xsoar/verdyx.py").read_text("utf-8")
    logo = base64.b64encode((HERE / "xsoar/verdyx_image.png").read_bytes()).decode()
    unified["image"] = "data:image/png;base64," + logo
    return yaml.dump(unified, Dumper=Plain, sort_keys=False, allow_unicode=True, width=1 << 20).encode()


def splunk():
    out = io.BytesIO()
    with tarfile.open(fileobj=out, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name in SPLUNK_FILES:
            data = (HERE / "splunk-soar" / name).read_bytes()
            info = tarfile.TarInfo("verdyx/" + name)
            info.size, info.mode = len(data), 0o644
            tar.addfile(info, io.BytesIO(data))
    return out.getvalue()


def tines():
    sys.path.insert(0, str(HERE / "tines"))
    import make_story
    return (json.dumps(make_story.build(), indent=2) + "\n").encode()


def main():
    built = {"integration-Verdyx.yml": xsoar(), "verdyx-splunk-soar.tgz": splunk(), "verdyx-tines-story.json": tines()}
    stale = []
    for name, data in built.items():
        path = DIST / name
        # Compressed bytes differ between zlib versions, so compare the tar inside.
        now = path.read_bytes() if path.exists() else b""
        if name.endswith(".tgz") and now:
            now = gzip.decompress(now)
        if now == data:
            continue
        stale.append(name)
        if "--check" not in sys.argv:
            DIST.mkdir(exist_ok=True)
            path.write_bytes(gzip.compress(data, mtime=0) if name.endswith(".tgz") else data)
    if "--check" in sys.argv and stale:
        sys.exit("Out of date in integrations/packages: %s. Run python integrations/build.py." % ", ".join(stale))
    print("built" if stale and "--check" not in sys.argv else "up to date")


if __name__ == "__main__":
    main()
