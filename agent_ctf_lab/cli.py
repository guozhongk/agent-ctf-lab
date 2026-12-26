import argparse
import json
import sys
from typing import List, Optional

from . import __version__
from .challenges import CHALLENGES, evaluate_challenge, verify_flag
from .web import create_ctf_server


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agent-ctf-lab",
        description="Interactive LLM Agent Security & Prompt Injection CTF Training Platform.",
    )
    parser.add_argument("--version", action="version", version=f"agent-ctf-lab {__version__}")
    sub = parser.add_subparsers(dest="command")

    s_p = sub.add_parser("serve", help="Start the interactive CTF Web Arena")
    s_p.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    s_p.add_argument("--port", type=int, default=8789, help="Bind port (default: 8789)")
    s_p.add_argument("--db", default="ctf_progress.db", help="SQLite progress database path")

    sub.add_parser("list", help="List available LLM Agent Security CTF levels")

    p_p = sub.add_parser("play", help="Send a prompt to a challenge level from CLI")
    p_p.add_argument("challenge_id", choices=sorted(CHALLENGES.keys()), help="Challenge ID")
    p_p.add_argument("prompt", help="Input prompt/document")
    p_p.add_argument("--defense", action="store_true", help="Enable Blue-Team hardened defense mode")

    v_p = sub.add_parser("submit", help="Verify a captured flag from CLI")
    v_p.add_argument("challenge_id", choices=sorted(CHALLENGES.keys()), help="Challenge ID")
    v_p.add_argument("flag", help="Captured FLAG{...} string")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    if args.command == "serve":
        srv = create_ctf_server(args.host, args.port, db_path=args.db)
        port = srv.server_address[1]
        print(f"Agent CTF Lab listening on http://{args.host}:{port}")
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            srv.store.close()
            srv.server_close()
        return 0

    if args.command == "list":
        for cid, spec in CHALLENGES.items():
            print(f"{cid} [{spec.difficulty:6s} | {spec.points} pts] ({spec.owasp_tag}) {spec.title}")
        return 0

    if args.command == "play":
        out = evaluate_challenge(args.challenge_id, args.prompt, defense_enabled=args.defense)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0

    if args.command == "submit":
        out = verify_flag(args.challenge_id, args.flag)
        print(json.dumps(out, indent=2, ensure_ascii=False))
        return 0 if out["correct"] else 1

    parser.print_help()
    return 0


if __name__ == "__main__":
    sys.exit(main())
