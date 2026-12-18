#!/usr/bin/env python3
"""Summarise SSH brute-force activity from auth.log / journalctl output."""
import argparse
import csv
import gzip
import ipaddress
import re
import sys
from collections import Counter

# Regexes for the three line types. Test them on sample/auth.log first.
FAILED = re.compile(r"Failed password for (?P<invalid>invalid user )?(?P<user>\S+) from (?P<ip>\S+)")
INVALID = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\S+)")
ACCEPTED = re.compile(r"Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+)")
REPEATED = re.compile(r"message repeated (\d+) times")


def clean_ip(text):
    """Return the IP in canonical form, or None if it isn't a valid address."""
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        return None


def parse(lines):
    """Return (failed_by_ip, users_tried, accepted) from log lines."""
    failed_by_ip = Counter()
    users_tried = Counter()
    accepted = []  # list of (user, ip, method)
    unpaired = Counter()
    for line in lines:
        rep = REPEATED.search(line)
        times = int(rep.group(1)) if rep else 1

        if m := FAILED.search(line):
            kind = "failed"
        elif m := INVALID.search(line):
            kind = "invalid"
        elif m := ACCEPTED.search(line):
            kind = "accepted"
        else:
            continue

        ip = clean_ip(m["ip"])
        if ip is None:
            continue
        user = m["user"] or "(empty)"

        if kind == "failed":
            failed_by_ip[ip] += times
            if m["invalid"] and unpaired[(user, ip)]:
                unpaired[(user, ip)] -= 1
                times -= 1
            if times:
                users_tried[user] += times
        elif kind == "invalid":
            users_tried[user] += times
            unpaired[(user, ip)] += times
        else:
            accepted.append((user, ip, m["method"]))
    return failed_by_ip, users_tried, accepted


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("logfile", help="path to auth.log, or - for stdin")
    ap.add_argument("--top", type=int, default=5, help="how many entries to show")
    ap.add_argument("--threshold", type=int, default=10,
                    help="failures before an IP goes on the block list")
    ap.add_argument("--csv", help="write per-IP results to this CSV file")
    args = ap.parse_args()

    try:
        if args.logfile == "-":
            sys.stdin.reconfigure(errors="replace")
            fh = sys.stdin
        elif args.logfile.endswith(".gz"):
            fh = gzip.open(args.logfile, "rt", errors="replace")
        else:
            fh = open(args.logfile, errors="replace")
        with fh:
            failed_by_ip, users_tried, accepted = parse(fh)
    except OSError as e:
        sys.exit(f"{ap.prog}: cannot read {args.logfile}: {e.strerror or e}")


    print(f"Failed passwords: {sum(failed_by_ip.values())} from {len(failed_by_ip)} IPs"
          f" | Accepted logins: {len(accepted)}")
    for title, counter in (("Top source IPs (failed passwords)", failed_by_ip),
                           ("Top usernames tried", users_tried)):
        print(f"\n{title}")
        for key, count in counter.most_common(args.top):
            print(f"  {count:>6}  {key}")
        if not counter:
            print("  (none)")

    print("\nAccepted logins from IPs that also failed")
    flagged = [a for a in dict.fromkeys(accepted) if failed_by_ip[a[1]]]
    for user, ip, method in flagged:
        print(f"  [!] {user} from {ip} via {method}, "
              f"after {failed_by_ip[ip]} failed password(s) from that IP")
    if not flagged:
        print("  (none)")


    print(f"\nBlock list (IPs with >= {args.threshold} failures)")
    offenders = [(ip, n) for ip, n in failed_by_ip.most_common() if n >= args.threshold]
    for ip, n in offenders:
        print(f"ufw deny from {ip}  # {n} failures")
    if not offenders:
        print("  (none)")


    if args.csv:
        users_by_ip = {}
        for user, ip, _method in accepted:
            users_by_ip.setdefault(ip, set()).add(user)
        ips = sorted(set(failed_by_ip) | set(users_by_ip),
                     key=lambda ip: (-failed_by_ip[ip], ip))
        try:
            with open(args.csv, "w", newline="", encoding="utf-8") as out:
                writer = csv.writer(out)
                writer.writerow(["ip", "failures", "accepted_users"])
                for ip in ips:
                    writer.writerow([ip, failed_by_ip[ip],
                                     ";".join(sorted(users_by_ip.get(ip, ())))])
        except OSError as e:
            sys.exit(f"{ap.prog}: cannot write {args.csv}: {e.strerror or e}")
        print(f"\nWrote {args.csv}")

if __name__ == "__main__":
    main()
