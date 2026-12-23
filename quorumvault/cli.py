"""Command line: python -m quorumvault --help"""

import argparse
import getpass
import sys
from pathlib import Path

from . import VaultError, __version__, remote, vault as v
from .audit import AuditLog
from .bundle import read_share, write_bundles
from .identity import PublicKey, generate, unbox
from .share import Share


def parse_group(text: str) -> v.Group:
    """'Family:2:Amma,Appa,Anna' means any 2 of those 3 people."""
    try:
        name, threshold, members = text.split(":")
        names = [m.strip() for m in members.split(",") if m.strip()]
        return v.Group(name.strip(), int(threshold), names)
    except ValueError:
        raise argparse.ArgumentTypeError('use "Name:threshold:Person1,Person2"') from None


def load_share(text: str) -> Share:
    """Accept a share code, a README.txt, or a whole guardian .zip."""
    if text.strip().upper().startswith("QVS1"):
        return Share.decode(text)
    path = Path(text)
    if not path.is_file():
        raise VaultError(f"{text} is not a share code or a file.")
    return read_share(path.read_bytes())


def label(policy: v.Policy, share: Share) -> str:
    try:
        group = policy.groups[share.group - 1]
        return f"{group.members[share.member - 1]} ({group.name})"
    except IndexError:
        return f"unknown guardian {share.group}.{share.member}"


def load_shares(args) -> list[tuple[Share, str | None]]:
    header = v.read_header(args.vault)
    pairs = []
    for item in args.share:
        share = load_share(item)
        who = label(header.policy, share)
        problem = v.check_share(header, share)
        if problem:
            raise VaultError(f"The share of {who} {problem}.")
        pairs.append((share, getpass.getpass(f"Passphrase of {who}: ")
                      if share.protected else None))
    return pairs


def new_passphrase(who: str) -> str:
    while True:
        first = getpass.getpass(f"New passphrase for {who}: ")
        if len(first) < 8:
            print("  Use at least 8 characters.")
        elif first != getpass.getpass("  Type it again: "):
            print("  They don't match.")
        else:
            return first


def ask_passphrases(policy: v.Policy) -> dict[tuple[str, str], str]:
    return {(g.name, m): new_passphrase(f"{m} ({g.name})")
            for g in policy.groups for m in g.members}


def load_keys(policy: v.Policy, items: list[str] | None) -> dict[tuple[str, str], PublicKey]:
    """Each item is 'Family/Amma=amma.qpub'."""
    guardians = {(g.name, m) for g in policy.groups for m in g.members}
    keys = {}
    for item in items or []:
        who, _, path = item.partition("=")
        group, _, member = who.partition("/")
        if (group.strip(), member.strip()) not in guardians or not path:
            raise VaultError(f'"{item}" does not match a guardian. Use "Group/Person=file.qpub".')
        key = PublicKey.load(Path(path).read_text(encoding="utf-8"))
        keys[group.strip(), member.strip()] = key
        print(f"Key of {member}: {key.fingerprint}")
    if keys:
        print("Compare each fingerprint with its guardian by phone or in person.")
    return keys


def show_policy(policy: v.Policy) -> None:
    print(f"Any {policy.need} of {len(policy.groups)} group(s) must agree:")
    for g in policy.groups:
        print(f"  - {g.name}: any {g.threshold} of {len(g.members)} ({', '.join(g.members)})")
    print(f"Fewest people who can open it: {policy.fewest_people}")
    if policy.fewest_people == 1:
        print("WARNING: one person alone can open this vault.")
    fragile = [g.name for g in policy.groups if g.threshold == len(g.members)]
    if len(policy.groups) - len(fragile) < policy.need:
        print(f"WARNING: no spare share in {', '.join(fragile)}. "
              "One lost share can lock the vault forever.")


def new_policy(args) -> v.Policy | None:
    if not args.group:
        if args.need:
            raise VaultError("--need works only together with --group.")
        return None
    policy = v.Policy(args.need or len(args.group), args.group)
    policy.check()
    return policy


def fresh_folder(path: Path) -> Path:
    if path.exists():
        raise VaultError(f"{path} already exists. Choose another --out.")
    return path


def finish(vault_path: Path, shares: list[Share], out: Path, keys) -> None:
    for path in write_bundles(vault_path, shares, out, keys):
        print(f"  {path}")
    print("Give each guardian only their own file, then delete your copies.")


def cmd_seal(args) -> None:
    policy = new_policy(args)
    out = fresh_folder(args.out)
    show_policy(policy)
    keys = load_keys(policy, args.key)
    phrases = ask_passphrases(policy) if args.protect else None
    shares = v.seal(args.source, args.vault, policy, phrases)
    print(f"\nSealed: {args.vault}")
    finish(args.vault, shares, out, keys)


def cmd_info(args) -> None:
    h = v.read_header(args.vault)
    print(f"Vault {h.vault_id.hex()}, epoch {h.epoch}, created {h.created}")
    show_policy(h.policy)


def cmd_check(args) -> int:
    header, bad = v.read_header(args.vault), 0
    for item in args.share:
        try:
            share = load_share(item)
            problem, who = v.check_share(header, share), label(header.policy, share)
        except VaultError as e:
            problem, who = str(e), item[:40]
        bad += bool(problem)
        print(f"{'BAD ' if problem else 'OK  '} {who}{': ' + problem if problem else ''}")
    return 1 if bad else 0


def cmd_open(args) -> None:
    v.unseal(args.vault, load_shares(args), args.out)
    print(f"Opened. Files are in {args.out}")


def cmd_refresh(args) -> None:
    policy = new_policy(args) or v.read_header(args.vault).policy
    out = fresh_folder(args.out)
    show_policy(policy)
    keys = load_keys(policy, args.key)
    pairs = load_shares(args)
    phrases = ask_passphrases(policy) if args.protect else None
    shares = v.refresh(args.vault, pairs, args.new_vault, policy, phrases)
    print(f"\nRefreshed: {args.new_vault}")
    finish(args.new_vault, shares, out, keys)
    print("Old shares still open OLD copies of the vault. Delete those copies.")


def cmd_keygen(args) -> None:
    public_path = args.out / f"{args.name}.qpub"
    private_path = args.out / f"{args.name}.qkey"
    for path in (public_path, private_path):
        if path.exists():
            raise VaultError(f"{path} already exists.")
    public, private = generate(args.name, new_passphrase(args.name))
    args.out.mkdir(parents=True, exist_ok=True)
    private_path.write_text(private, encoding="utf-8")
    public_path.write_text(public.dump(), encoding="utf-8")
    print(f"Keep private : {private_path}\nGive to owner: {public_path}")
    print(f"Fingerprint  : {public.fingerprint}")


def cmd_fingerprint(args) -> None:
    key = PublicKey.load(args.key.read_text(encoding="utf-8"))
    print(f"{key.name}: {key.fingerprint}")


def cmd_unbox(args) -> None:
    out = args.out or args.box.with_suffix(".zip")
    if out.exists():
        raise VaultError(f"{out} already exists.")
    private = args.key.read_text(encoding="utf-8")
    phrase = getpass.getpass("Passphrase of your private key: ")
    try:
        with open(args.box, "rb") as source, open(out, "xb") as target:
            unbox(source, target, private, phrase)
    except BaseException:
        out.unlink(missing_ok=True)
        raise
    print(f"Unboxed: {out}")


def cmd_audit(args) -> None:
    if not args.log.is_file():
        raise VaultError(f"{args.log} was not found.")
    entries = AuditLog(args.log).verify(args.hash)
    for e in entries:
        details = ", ".join(f"{k}: {x}" for k, x in e["details"].items())
        print(f"{e['n']:>4}  {e['time']}  {e['event']}  {details}")
    print(f"OK, {len(entries)} entries. Latest hash: {entries[-1]['hash'] if entries else '-'}")


def cmd_serve(args) -> None:
    from .web import serve  # imported here so the other commands start fast
    serve(args.workspace, args.port, not args.no_browser)


def cmd_ask(args) -> None:
    from .ai.assistant import Library, ask
    from .ai.ollama import Ollama
    ollama = Ollama()
    models = ollama.models()
    chat = args.model or next(iter(models["chat"]), None)
    embed = args.embed or next(iter(models["embed"]), None)
    if not chat:
        raise VaultError("No local chat model is installed. Get one with ollama pull.")
    ollama.require_local(chat, "chat")
    if embed:
        ollama.require_local(embed, "embed")
    files = v.read_files(args.vault, load_shares(args))
    library = Library(files, ollama, embed, lambda text: print(f"  {text}"))
    for f in library.files:
        if f["problem"]:
            print(f"  Skipped {f['name']}: {f['problem']}")
    print(f"Model: {chat}. Search: words{f' and meaning ({embed})' if embed else ' only'}. "
          "An empty line ends.")
    try:
        while question := input("\nQuestion: ").strip():
            sources = []
            try:
                for event in ask(library, ollama, chat, question):
                    sources = event.get("sources", sources)
                    print(event.get("text", ""), end="", flush=True)
                    if event.get("done"):
                        print()
                        for warning in event["warnings"]:
                            print(f"  ! {warning}")
                        for n, x in enumerate(sources if event["found"] else [], 1):
                            page = f", page {x['page']}" if x["page"] else ""
                            print(f"  [{n}] {x['file']}{page}: {' '.join(x['text'].split())[:90]}")
            except VaultError as e:
                print(f"\nError: {e}")
    except (EOFError, KeyboardInterrupt):
        print()
    finally:
        for name in filter(None, (chat, embed)):
            ollama.unload(name)


def cmd_evaluate(args) -> None:
    from .ai.evaluate import evaluate
    from .ai.attack import save
    scores = evaluate(args.questions, args.embed, args.model)
    if args.save:
        search = f"words and {args.embed}" if args.embed else "words only"
        save(args.save, f"{args.questions.name}: {args.model or 'search only'}, {search}", scores)


def cmd_attack(args) -> None:
    from .ai.attack import attack, save
    scores = attack(args.attacks, args.model)
    if args.save:
        save(args.save, f"{args.attacks.name}: {args.model}", scores)


def cmd_server(args) -> None:
    from .server.app import run
    run(args.host, args.port)


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="python -m quorumvault", description=__doc__)
    p.add_argument("--version", action="version", version=__version__)
    sub = p.add_subparsers(dest="command", required=True)

    def policy_args(c, required):
        c.add_argument("-g", "--group", action="append", type=parse_group, required=required,
                       help='for example "Family:2:Amma,Appa,Anna"; repeat for more groups')
        c.add_argument("--need", type=int, help="how many groups must agree (default: all)")
        c.add_argument("--protect", action="store_true", help="add a passphrase to each share")
        c.add_argument("-k", "--key", action="append", metavar="Group/Person=FILE.qpub",
                       help="encrypt this guardian's bundle to their public key")
        c.add_argument("-o", "--out", type=Path, default=Path("bundles"))

    def share_args(c):
        c.add_argument("-s", "--share", action="append", required=True,
                       help="share code, README.txt or guardian .zip; repeat for each")

    c = sub.add_parser("seal", help="encrypt files and make the guardian bundles")
    c.add_argument("vault", type=Path)
    c.add_argument("source", type=Path, nargs="+")
    policy_args(c, True)
    c.set_defaults(run=cmd_seal)

    c = sub.add_parser("info", help="show who can open a vault")
    c.add_argument("vault", type=Path)
    c.set_defaults(run=cmd_info)

    c = sub.add_parser("check", help="check shares without opening the vault")
    c.add_argument("vault", type=Path)
    share_args(c)
    c.set_defaults(run=cmd_check)

    c = sub.add_parser("open", help="decrypt the files")
    c.add_argument("vault", type=Path)
    share_args(c)
    c.add_argument("-o", "--out", type=Path, default=Path("recovered"))
    c.set_defaults(run=cmd_open)

    c = sub.add_parser("refresh", help="replace all shares, and optionally the guardians")
    c.add_argument("vault", type=Path)
    c.add_argument("new_vault", type=Path)
    share_args(c)
    policy_args(c, False)
    c.set_defaults(run=cmd_refresh)

    c = sub.add_parser("keygen", help="guardian: make a key pair")
    c.add_argument("name")
    c.add_argument("-o", "--out", type=Path, default=Path("."))
    c.set_defaults(run=cmd_keygen)

    c = sub.add_parser("fingerprint", help="show the fingerprint of a public key")
    c.add_argument("key", type=Path)
    c.set_defaults(run=cmd_fingerprint)

    c = sub.add_parser("unbox", help="guardian: open a .qbox with your private key")
    c.add_argument("box", type=Path)
    c.add_argument("key", type=Path)
    c.add_argument("-o", "--out", type=Path)
    c.set_defaults(run=cmd_unbox)

    c = sub.add_parser("audit", help="show the dashboard's activity log and check it")
    c.add_argument("log", type=Path, nargs="?", default=Path("workspace/activity.jsonl"))
    c.add_argument("--hash", help="a hash you noted earlier; it must still be in the log")
    c.set_defaults(run=cmd_audit)

    c = sub.add_parser("serve", help="start the single-user dashboard on this computer")
    c.add_argument("--port", type=int, default=8765)
    c.add_argument("--workspace", type=Path, default=Path("workspace"))
    c.add_argument("--no-browser", action="store_true")
    c.set_defaults(run=cmd_serve)

    c = sub.add_parser("ask", help="ask questions about the documents, with a local Ollama model")
    c.add_argument("vault", type=Path)
    share_args(c)
    c.add_argument("--model", help="chat model (default: the first one installed)")
    c.add_argument("--embed", help="embedding model (default: the first one installed)")
    c.set_defaults(run=cmd_ask)

    c = sub.add_parser("evaluate", help="measure search and answers with known questions")
    c.add_argument("questions", type=Path)
    c.add_argument("--model", help="chat model; without it only the search is measured")
    c.add_argument("--embed", help="embedding model; without it only words are searched")
    c.add_argument("--save", type=Path, metavar="FILE.md", help="add the scores to this file")
    c.set_defaults(run=cmd_evaluate)

    c = sub.add_parser("attack", help="measure how often a model obeys hostile documents")
    c.add_argument("attacks", type=Path)
    c.add_argument("--model", required=True)
    c.add_argument("--save", type=Path, metavar="FILE.md", help="add the scores to this file")
    c.set_defaults(run=cmd_attack)

    c = sub.add_parser("server", help="start the multi-user server")
    c.add_argument("--host", default="127.0.0.1")
    c.add_argument("--port", type=int, default=8000)
    c.set_defaults(run=cmd_server)

    remote.add_commands(sub)
    return p


def main(argv: list[str] | None = None) -> int:
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):  # Tamil names on an old Windows console
            stream.reconfigure(errors="replace")
    args = build_parser().parse_args(argv)
    try:
        return args.run(args) or 0
    except (VaultError, OSError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
