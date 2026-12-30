# dns-searcher

Finds working DNS servers in an IP range, over TCP.

It goes through every address in the range once, in random order. For each one it:

1. connects to TCP port 53
2. asks for the IP address of `google.com`, or another name you choose
3. prints the server if it gives a real answer

Needs Python 3.8 or newer. There is nothing else to install.

> **Scan only networks you own or have permission to test.** Providers may treat scanning as abuse and block you.

## Usage

```
python dns_searcher.py RANGE [-n 200] [-d google.com] [--timeout 3]
```

| Option | Meaning | Default |
|---|---|---|
| `RANGE` | IP range such as `192.168.0.0/20`, or `192.168` for `192.168.0.0/16`. The largest allowed is `/16`. | required |
| `-n`, `--workers` | how many connections to run at once; more is faster | 200 |
| `-d`, `--domain` | name to look up | `google.com` |
| `--timeout` | seconds to wait for each step | 3 |

Look up another name with 500 connections at once:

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

With the default settings, a mostly silent range takes about 2 minutes for 8,192 addresses, 1 minute for 4,096 and 30 seconds for 2,048.

## Output

Example (made-up addresses):

```
192.0.2.10	142.250.1.100, 142.250.1.101
Done: 1 working DNS servers for google.com
```

Each line is a working server and the IPs it returned. The IPs are not checked to be the real ones.

Servers that fail are not shown. An answer of `127.0.0.1` counts as failed, because it means the server blocks the name.

Servers that answer DNS only over UDP are not found.

## Test

```
python test_dns_searcher.py
```

This runs on your own computer and does not need the internet.
