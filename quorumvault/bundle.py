"""One .zip per guardian: their share, instructions and an offline recovery page.

A guardian who has given a public key gets that .zip inside an encrypted .qbox.
"""

import base64
import io
import json
import re
import tempfile
import zipfile
from pathlib import Path

from . import VaultError
from .identity import PublicKey, box
from .share import Share
from .vault import Header, read_header

EMBED_LIMIT = 10 * 1024 * 1024
TEMPLATE = Path(__file__).with_name("recover.html")
PLACEHOLDER = "/*QUORUMVAULT_DATA*/null"
CODE = re.compile(r"QVS1-[A-Z2-7\s-]+")
MAX_README = 1024 * 1024


def _readme(header: Header, share: Share, code: str) -> str:
    policy = header.policy
    group = policy.groups[share.group - 1]
    lines = [
        "QUORUMVAULT - GUARDIAN SHARE",
        "",
        f"Guardian : {group.members[share.member - 1]} ({group.name})",
        f"Vault    : {header.vault_id.hex()}   epoch {header.epoch}",
        "",
        "Keep this safe and private. Your share cannot open the vault"
        if policy.fewest_people > 1 else
        "KEEP THIS SECRET. In this vault one share can be enough to open it"
        + (" on its own." if group.threshold == 1 else "."),
    ]
    if policy.fewest_people > 1:
        lines.append("without the other people below.")
    lines += ["", f"WHO MUST AGREE: any {policy.need} of these {len(policy.groups)} group(s)"]
    for g in policy.groups:
        lines.append(f"  - {g.name}: any {g.threshold} of {', '.join(g.members)}")
    lines += [
        "", "HOW TO RECOVER",
        "  1. Open recover.html in a current browser. Internet is not needed.",
        "  2. If the page asks for it, choose vault.qvault.",
        "  3. Add the other guardians' share codes, or their README.txt files.",
        "  4. When enough people agree, download the files.",
        "", "YOUR SHARE CODE", "",
    ]
    parts = code.split("-")
    lines += ["  " + "-".join(parts[i:i + 5]) + ("-" if i + 5 < len(parts) else "")
              for i in range(0, len(parts), 5)]
    if share.protected:
        lines += ["", "This share also needs the passphrase that you were told separately."]
    return "\r\n".join(lines) + "\r\n"


def _safe(name: str) -> str:
    return re.sub(r"[^\w-]+", "_", name).strip("_") or "guardian"


def read_share(data: bytes) -> Share:
    """Find the share in a README.txt, a guardian .zip or plain text."""
    if data.startswith(b"QBOX1"):
        raise VaultError("This box is still locked. Its guardian must unbox it first.")
    if data.startswith(b"PK"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as z:
                if z.getinfo("README.txt").file_size > MAX_README:
                    raise KeyError
                data = z.read("README.txt")
        except Exception:  # zipfile and zlib report damage in many different ways
            raise VaultError("This .zip is not a guardian bundle.") from None
    text = data.decode("utf-8-sig", errors="replace").split("YOUR SHARE CODE")[-1]
    found = CODE.search(text)
    if not found:
        raise VaultError("No share code (QVS1-...) was found.")
    # A blank line ends the code; the text after it is not part of it.
    return Share.decode(re.split(r"\r?\n\s*\r?\n", found.group())[0])


def write_bundles(vault: Path, shares: list[Share], folder: Path,
                  keys: dict[tuple[str, str], PublicKey] | None = None) -> list[Path]:
    """`keys` maps (group name, member name) to that guardian's public key."""
    header = read_header(vault)
    folder.mkdir(parents=True)
    embed = None
    if vault.stat().st_size <= EMBED_LIMIT:
        embed = base64.b64encode(vault.read_bytes()).decode()
    template = TEMPLATE.read_text(encoding="utf-8")
    paths = []
    for share in shares:
        group = header.policy.groups[share.group - 1]
        code = share.encode()
        # "<" is escaped so that no name can close the <script> element.
        data = json.dumps({"share": code, "vault": embed}).replace("<", "\\u003c")
        member = group.members[share.member - 1]
        name = f"{share.group}-{share.member}_{_safe(group.name)}_{_safe(member)}"
        key = (keys or {}).get((group.name, member))
        path = folder / (name + (".qbox" if key else ".zip"))
        with open(path, "wb") as out:
            if key:
                # Up to 64 MB stays in memory. Larger ones use a temporary file.
                with tempfile.SpooledTemporaryFile(max_size=64 * 1024 * 1024) as plain:
                    _write_zip(plain, header, share, code, template.replace(PLACEHOLDER, data), vault)
                    plain.seek(0)
                    box(plain, out, key)
            else:
                _write_zip(out, header, share, code, template.replace(PLACEHOLDER, data), vault)
        paths.append(path)
    return paths


def _write_zip(target, header: Header, share: Share, code: str, page: str, vault: Path) -> None:
    with zipfile.ZipFile(target, "w", zipfile.ZIP_DEFLATED) as z:
        z.writestr("README.txt", "\ufeff" + _readme(header, share, code))
        z.writestr("recover.html", page)
        z.write(vault, "vault.qvault", zipfile.ZIP_STORED)
