"""Launch the analyst interface or run independent research steps."""

import argparse
import json
import sys
from pathlib import Path
from secrets import token_bytes

from .engine import (CONDITIONS, DEFAULT_RECIPIENT, DEFAULT_SCOPE, POLICY, RULE,
                     Rejected, Settings, Source, digest, generate, read_local)


from .storage import read_key, save_candidate


def main():
    parser = argparse.ArgumentParser(prog="cti_workbench")
    commands = parser.add_subparsers(dest="command", required=True)
    serve = commands.add_parser("serve")
    serve.add_argument("--port", type=int, default=8731)
    serve.add_argument("--key-file", type=Path)
    serve.add_argument("--evidence-file", type=Path)
    replay = commands.add_parser("replay")
    replay.add_argument("source", type=Path)
    replay.add_argument("destination", type=Path)
    replay.add_argument("--condition", choices=CONDITIONS, default="C1")
    replay.add_argument("--recipient", default=DEFAULT_RECIPIENT)
    replay.add_argument("--scope", default=DEFAULT_SCOPE)
    replay.add_argument("--key-file", type=Path)
    keygen = commands.add_parser("keygen")
    keygen.add_argument("destination", type=Path)
    evaluate = commands.add_parser("score")
    evaluate.add_argument("candidate", type=Path)
    evaluate.add_argument("answer", type=Path)
    pilot = commands.add_parser("pilot")
    pilot.add_argument("manifest", type=Path)
    pilot.add_argument("destination", type=Path)
    pilot.add_argument("--key-file", type=Path, required=True)
    pilot.add_argument("--seed", type=int, default=20261201)
    pilot.add_argument("--repetitions", type=int, default=10)
    pilot.add_argument("--object-timing", action="store_true")
    predict = commands.add_parser("predict-pilot")
    predict.add_argument("run", type=Path)
    predict.add_argument("configuration", type=Path)
    predict.add_argument("destination", type=Path)
    measure = commands.add_parser("score-pilot")
    measure.add_argument("run", type=Path)
    measure.add_argument("predictions", type=Path)
    measure.add_argument("answers", type=Path)
    measure.add_argument("destination", type=Path)
    review = commands.add_parser("review-heldout")
    review.add_argument("manifest", type=Path)
    review.add_argument("configuration", type=Path)
    holdout = commands.add_parser("heldout")
    holdout.add_argument("manifest", type=Path)
    holdout.add_argument("configuration", type=Path)
    holdout.add_argument("freeze", type=Path)
    holdout.add_argument("destination", type=Path)
    holdout.add_argument("--key-file", type=Path, required=True)
    publish = commands.add_parser("publish-evidence")
    publish.add_argument("scores", type=Path)
    publish.add_argument("review", type=Path)
    publish.add_argument("destination", type=Path)
    args = parser.parse_args()
    try:
        if args.command == "serve":
            import uvicorn
            from .app import DIST, create_app
            from .evidence import open_catalogue

            if not (DIST / "index.html").is_file():
                raise Rejected("UI_NOT_BUILT", "Build the local UI with npm run build in workbench/web.")
            key = read_key(args.key_file) if args.key_file else token_bytes(32)
            evidence = open_catalogue(args.evidence_file) if args.evidence_file else None
            uvicorn.run(create_app(args.port, key, evidence), host="127.0.0.1", port=args.port,
                        access_log=False, proxy_headers=False)
            return 0
        if args.command == "replay":
            source = Source.load(read_local(args.source))
            key = read_key(args.key_file) if args.key_file else b""
            candidate = generate(source, Settings(args.condition, args.recipient, args.scope, key))
            save_candidate(args.destination, candidate.raw)
            print(json.dumps({"condition": candidate.condition, "policy": POLICY, "rule": RULE,
                              "source_digest": digest(source.raw), "candidate_digest": digest(candidate.raw)}))
            return 0
        if args.command == "keygen":
            save_candidate(args.destination, token_bytes(32))
            return 0
        if args.command == "pilot":
            from .pilot import pilot

            print(json.dumps(pilot(args.manifest, args.destination, read_key(args.key_file), args.seed, args.repetitions,
                                   object_timing=args.object_timing)))
            return 0
        if args.command == "review-heldout":
            from .holdout import review_inputs

            print(json.dumps(review_inputs(args.manifest, args.configuration)[2], indent=2))
            return 0
        if args.command == "heldout":
            from .holdout import heldout

            print(json.dumps(heldout(args.manifest, args.configuration, args.freeze, args.destination, read_key(args.key_file))))
            return 0
        if args.command == "predict-pilot":
            from .recipient import predict

            print(json.dumps(predict(args.run, args.configuration, args.destination)))
            return 0
        if args.command == "score-pilot":
            from .measurement import measure

            print(json.dumps(measure(args.run, args.predictions, args.answers, args.destination)))
            return 0
        if args.command == "publish-evidence":
            from .evidence import publish

            print(json.dumps(publish(args.scores, args.review, args.destination)))
            return 0
        from .scorer import score

        result = score(args.candidate, args.answer)
        print(json.dumps(result))
        return 0 if result["passed"] else 1
    except Rejected as exc:
        print(json.dumps({"code": exc.code, "message": str(exc)}), file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        print(json.dumps({"code": "INTERRUPTED", "message": "The run stopped. Any unpublished run remains incomplete."}), file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
