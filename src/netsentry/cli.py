"""
`netsentry` command-line entry point.

    netsentry packets capture.pcap    # one JSON event per IPv4 packet
    netsentry flows capture.pcap      # one JSON record per network flow
    netsentry serve                   # run the telemetry ingestion API
"""

import argparse
import sys

from netsentry.sensor import flow_aggregator, pcap_reader


def serve(argv=None, prog=None) -> int:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Run the telemetry ingestion API (requires NETSENTRY_API_KEY).",
    )
    parser.add_argument("--host", default="127.0.0.1", help="interface to bind (default 127.0.0.1)")
    parser.add_argument("--port", type=int, default=8000, help="port to listen on (default 8000)")
    args = parser.parse_args(argv)

    try:
        import uvicorn

        from netsentry.ingestion.app import create_app
    except ImportError:
        print(
            'The ingestion API needs extra packages: pip install -e ".[api]"',
            file=sys.stderr,
        )
        return 1

    try:
        app = create_app()
    except RuntimeError as exc:
        print(exc, file=sys.stderr)
        return 1

    uvicorn.run(app, host=args.host, port=args.port)
    return 0


COMMANDS = {
    "packets": (pcap_reader.main, "print the IPv4 packet events in a PCAP file"),
    "flows": (flow_aggregator.main, "print the network flows in a PCAP file"),
    "serve": (serve, "run the telemetry ingestion API"),
}


def usage() -> str:
    lines = ["usage: netsentry <command> [options]", "", "commands:"]
    lines += [f"  {name:<10} {help_text}" for name, (_, help_text) in COMMANDS.items()]
    lines += ["", "Run `netsentry <command> -h` for command options."]
    return "\n".join(lines)


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else list(argv)

    if not argv or argv[0] in ("-h", "--help"):
        print(usage())
        return 0 if argv else 2

    command, rest = argv[0], argv[1:]
    if command not in COMMANDS:
        print(f"netsentry: unknown command '{command}'\n\n{usage()}", file=sys.stderr)
        return 2

    run, _ = COMMANDS[command]
    return run(rest, prog=f"netsentry {command}")


if __name__ == "__main__":
    sys.exit(main())
