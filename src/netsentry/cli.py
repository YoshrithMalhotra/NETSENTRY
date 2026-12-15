"""
`netsentry` command-line entry point.

    netsentry packets capture.pcap    # one JSON event per IPv4 packet
    netsentry flows capture.pcap      # one JSON record per network flow
"""

import sys

from netsentry.sensor import flow_aggregator, pcap_reader

COMMANDS = {
    "packets": (pcap_reader.main, "print the IPv4 packet events in a PCAP file"),
    "flows": (flow_aggregator.main, "print the network flows in a PCAP file"),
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
