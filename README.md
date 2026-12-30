# dns-searcher

Finds working DNS servers in an IP range, over UDP or TCP.

It goes through every address in the range once, in random order. For each one it:

1. asks port 53 for the IP address of `google.com`, or another name you choose
2. asks once more if there is no answer, because UDP packets can get lost
3. prints and saves the server if it gives a real answer

Needs Python 3.8 or newer. There is nothing else to install.

> **Scan only networks you own or have permission to test.** Providers may treat scanning as abuse and block you.

## Usage

```
python dns_searcher.py RANGE [-n 300] [-d google.com] [-t 1] [-o working_dns.txt] [--tcp]
```

| Option | Meaning | Default |
|---|---|---|
| `RANGE` | IP range such as `192.168.0.0/20`. Short forms: `192.168` is a whole `/16`, `192.168.5` is a `/24`. The largest allowed is `/16`. | required |
| `-n`, `--workers` | how many servers to ask at once; more is faster | 300 |
| `-d`, `--domain` | name to look up | `google.com` |
| `-t`, `--timeout` | seconds to wait for an answer | 1 |
| `-o`, `--output` | results are added to the end of this file | `working_dns.txt` |
| `--tcp` | ask over TCP instead of UDP; finds fewer servers | off |

Look up another name, asking 500 servers at once:

```
python dns_searcher.py 192.168.0.0/20 -n 500 -d example.com
```

Press Ctrl+C to stop.

## Example ranges

**95.85.96.0/19**: 95.85.96.0 to 95.85.127.255, 8,192 addresses

```
python dns_searcher.py 95.85.96.0/19
```

**119.235.112.0/20**: 119.235.112.0 to 119.235.127.255, 4,096 addresses

```
python dns_searcher.py 119.235.112.0/20
```

**217.174.224.0/20**: 217.174.224.0 to 217.174.239.255, 4,096 addresses

```
python dns_searcher.py 217.174.224.0/20
```

**94.102.176.0/20**: 94.102.176.0 to 94.102.191.255, 4,096 addresses

```
python dns_searcher.py 94.102.176.0/20
```

**216.250.8.0/21**: 216.250.8.0 to 216.250.15.255, 2,048 addresses

```
python dns_searcher.py 216.250.8.0/21
```

With the default settings, a mostly silent range takes about 30 seconds for 8,192 addresses, 15 seconds for 4,096 and 7 seconds for 2,048.

## Output

Example (made-up addresses):

```
Scanning 4,096 addresses for google.com over UDP
192.0.2.10	142.250.1.100, 142.250.1.101
Done: 1 working DNS servers, saved to working_dns.txt
```

Each line is a working server and the IPs it returned. The IPs are not checked to be the real ones.

Servers that fail are not shown. An answer of `127.0.0.1` (or anything starting with `127.`) or `0.0.0.0` counts as failed, because it means the server blocks the name.

If you find nothing at all, your own network may block port 53. Check with `nslookup google.com 8.8.8.8`.

## Test

```
python test_dns_searcher.py
```

This runs on your own computer and does not need the internet.
