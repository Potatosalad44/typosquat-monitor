#!/usr/bin/env python3
"""Daily typosquat check for familytreenursery.com.

Runs dnstwist to find registered lookalike domains, compares them with the
domains already seen (known.txt) and writes a report of anything new to
new_domains.md. The GitHub workflow turns that report into an issue, which
GitHub emails to you.
"""
import json
import os
import subprocess
import sys
import tempfile
from datetime import date

DOMAIN = os.environ.get("WATCH_DOMAIN", "familytreenursery.com")
KNOWN_FILE = "known.txt"
REPORT_FILE = "new_domains.md"

# Extra domain endings to try (dnstwist swaps these in for .com).
TLDS = """com net org co us biz info shop store online site website app
garden farm plants green nursery io xyz top click""".split()

# Words scammers often bolt onto a real name, e.g. familytreenursery-shop.com.
WORDS = """shop store online order orders login account pay payment support
help sale sales deals plants garden trees nursery delivery official""".split()


def run_dnstwist(input_json=None):
    if input_json:  # for testing without network
        with open(input_json) as f:
            return json.load(f)
    with tempfile.TemporaryDirectory() as tmp:
        tld_file = os.path.join(tmp, "tlds.txt")
        dict_file = os.path.join(tmp, "words.txt")
        with open(tld_file, "w") as f:
            f.write("\n".join(TLDS))
        with open(dict_file, "w") as f:
            f.write("\n".join(WORDS))
        cmd = [
            "dnstwist", "--registered", "--format", "json",
            "--threads", "60",
            "--tld", tld_file, "--dictionary", dict_file,
            DOMAIN,
        ]
        out = subprocess.run(cmd, capture_output=True, text=True, check=True)
        return json.loads(out.stdout or "[]")


def main():
    results = run_dnstwist(sys.argv[1] if len(sys.argv) > 1 else None)
    found = {}
    for r in results:
        d = r.get("domain", "").lower()
        if not d or d == DOMAIN.lower() or r.get("fuzzer") == "*original":
            continue
        found[d] = r

    known = set()
    first_run = not os.path.exists(KNOWN_FILE)
    if not first_run:
        with open(KNOWN_FILE) as f:
            known = {line.strip().lower() for line in f if line.strip()}

    new = sorted(set(found) - known)

    with open(KNOWN_FILE, "w") as f:
        f.write("\n".join(sorted(known | set(found))) + "\n")

    if new:
        lines = []
        if first_run:
            lines.append(
                f"First scan: these {len(new)} lookalikes of **{DOMAIN}** are "
                "already registered. From now on you'll only be told about new ones.\n"
            )
        else:
            lines.append(f"{len(new)} new lookalike domain(s) of **{DOMAIN}** found on {date.today()}.\n")
        lines.append("| Domain | Type | Website IP | Can send email (MX) |")
        lines.append("|---|---|---|---|")
        for d in new:
            r = found[d]
            ip = ", ".join(r.get("dns_a", []) or []) or "-"
            mx = "**yes**" if r.get("dns_mx") else "no"
            lines.append(f"| `{d}` | {r.get('fuzzer', '')} | {ip} | {mx} |")
        lines.append(
            "\nCheck each one at https://lookup.icann.org. Domains that can send "
            "email are the biggest phishing risk."
        )
        with open(REPORT_FILE, "w") as f:
            f.write("\n".join(lines) + "\n")

    title = (
        f"Baseline: {len(new)} existing lookalike domains of {DOMAIN}" if first_run
        else f"⚠️ {len(new)} new lookalike domain(s) of {DOMAIN}"
    )
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if gh_out:
        with open(gh_out, "a") as f:
            f.write(f"new_count={len(new)}\ntitle={title}\n")
    print(f"Registered lookalikes: {len(found)}, new: {len(new)}")


if __name__ == "__main__":
    main()
