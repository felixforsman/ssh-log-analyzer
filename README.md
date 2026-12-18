# ssh-log-analyzer

![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-blue) ![No dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![License: MIT](https://img.shields.io/badge/license-MIT-lightgrey)

Python script that reads Linux SSH logs (`/var/log/auth.log` or `journalctl -u ssh`) and reports brute-force activity: top source IPs, most-tried usernames, successful logins after failures, and a suggested ufw block list. Standard library only.

Built as a follow-up to my [honeynet project](https://github.com/felixforsman/honeynet-threat-hunting): the same questions, but on a normal server's logs.

## Usage

```bash
python3 analyzer.py /var/log/auth.log
journalctl -u ssh --no-pager | python3 analyzer.py -
python3 analyzer.py sample/auth.log --top 10 --csv report.csv
```

| Option | Default | Meaning |
|---|---|---|
| `--top N` | 5 | How many IPs and usernames to list |
| `--threshold N` | 10 | Failures before an IP goes on the block list |
| `--csv FILE` | off | Write per-IP results (ip, failures, accepted_users) to a CSV file |

## Example output

Real run on an Ubuntu Server VM attacked with Hydra (see [Testing](#testing)):

```text
Failed passwords: 58 from 1 IPs | Accepted logins: 3

Top source IPs (failed passwords)
      58  10.0.2.15

Top usernames tried
      39  ubuntu-target
      19  root

Accepted logins from IPs that also failed
  [!] ubuntu-target from 10.0.2.15 via password, after 58 failed password(s) from that IP

Block list (IPs with >= 10 failures)
ufw deny from 10.0.2.15  # 58 failures
```

On the included `sample/auth.log`:

```text
Failed passwords: 6 from 3 IPs | Accepted logins: 2

Top source IPs (failed passwords)
       3  203.0.113.5
       2  198.51.100.7
       1  192.0.2.44

Top usernames tried
       3  root
       1  admin
       1  oracle
       1  bob

Accepted logins from IPs that also failed
  [!] bob from 192.0.2.44 via password, after 1 failed password(s) from that IP

Block list (IPs with >= 10 failures)
  (none)
```

## What it detects

| Pattern | Log line example | Why it matters |
|---|---|---|
| Failed password | `Failed password for root from 1.2.3.4 port 5555 ssh2` | Brute force |
| Invalid user | `Invalid user admin from 1.2.3.4` | Username guessing |
| Accepted login | `Accepted password for bob from 1.2.3.4` | Possible success after brute force |

It also expands `message repeated N times` lines, and counts an "Invalid user" line and its matching "Failed password for invalid user" line as one username attempt.

## Testing

1. Sample log: `python3 analyzer.py sample/auth.log` gives 6 failed passwords from 3 IPs, `root` as the most tried username, and one flagged login (bob, who failed once and then got in). I checked these numbers by hand against the log.
2. Real log: I installed Ubuntu Server in a VirtualBox VM with OpenSSH and ran Hydra from a Kali VM against it on an isolated NAT network. I exported the log with `journalctl -u ssh.service` and ran the analyzer on it. It found 58 failed passwords (39 for `ubuntu-target`, 19 for `root`) and flagged a successful login after those failures. The 58 matched a manual `grep -c "Failed password"` count. The raw VM log is not in this repo.

## Limitations

- Only OpenSSH password-login lines are parsed. Key-based failures and other services are not covered.
- Everything is counted per IP. On my NAT lab network the attacker and my own admin session share one IP (10.0.2.15), so the flagged logins include legitimate ones.
- Timestamps are not used, so it cannot tell whether a login came before or after the failures.
- IPv6 addresses and single `.gz` files are read, but I have only checked them with a made-up line. Rotated logs (`auth.log.1`, `auth.log.2.gz`) are not merged: pass each file separately.
- The block list is only a suggestion. Review it before running any `ufw deny` command, so you don't lock yourself out.
- Tested on a hand-made sample and one VM log, not on a large production log.

## License

[MIT](LICENSE)
