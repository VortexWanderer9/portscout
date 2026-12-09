# portscout

A fast, dependency-free TCP port scanner written in Go. It uses a worker pool for concurrent connects, can grab service banners, and exports results for terminals, scripts, and spreadsheets.

[![CI](https://github.com/VortexWanderer9/portscout/actions/workflows/ci.yml/badge.svg)](https://github.com/VortexWanderer9/portscout/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

> **Only scan hosts you own or have explicit permission to test.**

## Features

- Concurrent scanning with a configurable worker pool
- Flexible port specs: `22`, `22,80,443`, `1-1024`, or a mix; presets can be combined with explicit ports
- Named presets: `all`, `admin`, `common`, `database`, `dns`, `internal`, `kubernetes`, `mail`, `remote`, `web`
- `--top N` scans the N most common ports; `--exclude` skips ports or presets
- Optional banner grabbing (SSH, SMTP, FTP, etc.)
- Well-known service name detection, including LDAP, Docker, Kubernetes, and Memcached
- Table, JSON, CSV, or port-only output
- Graceful Ctrl+C handling with partial results
- Standard library only, no external dependencies

## Install

```sh
go install github.com/VortexWanderer9/portscout/cmd/portscout@latest
```

Or build from source:

```sh
git clone https://github.com/VortexWanderer9/portscout.git
cd portscout
make build
./bin/portscout version
```

## Usage

```
portscout scan [flags] <host>
portscout presets            # list preset names
portscout list-presets       # list presets with port counts and descriptions
portscout version

  --ports string       ports, ranges, or presets; -p also works (default "1-1024")
  --top int            scan the N most common ports (cannot be combined with --ports)
  --exclude string     ports, ranges, or presets to skip
  --timeout duration   timeout per connection; -t also works (default 800ms)
  --workers int        concurrent workers; -w also works (default 200)
  --banners            grab service banners; -b also works
  --randomize          shuffle the port order before scanning
  --format string      table, json, csv, or ports (default "table")
  --network string     tcp, tcp4, or tcp6 (default "tcp")
  --output path        write results to a file
  --help               print help; -h also works
```

The timeout passed to `--timeout` must be greater than zero. Use Go duration syntax,
such as `500ms` or `2s`.

The legacy form, `portscout [flags] <host>`, is still supported. The old
`-json`, `-csv`, and `-quiet` flags remain available as compatibility aliases
for `--format json`, `--format csv`, and `--format ports`.

### Examples

```sh
# Scan the default port range on localhost
portscout scan 127.0.0.1

# Scan specific ports with banner grabbing
portscout scan --banners --ports 22,80,443,8080 scanme.nmap.org

# Scan common web-service ports (80, 443, 8080, and 8443)
portscout scan --ports web example.com

# Scan a range while skipping sensitive ports
portscout scan --ports 1-1024 --exclude 22,3389 example.com

# Print open port numbers only, one per line
portscout scan --format ports --ports 1-1024 127.0.0.1

# Send a CSV report to a file
portscout scan --format csv --ports web example.com > report.csv

# Write a JSON report directly to a file
portscout scan --format json --output report.json --ports database db.example.com

# Scan every port, faster, JSON output piped to jq
portscout scan --format json --ports all --workers 500 192.168.1.10 | jq '.open[].port'
```

Example output:

```
Scan report for 127.0.0.1
PORT      STATE  SERVICE     LATENCY  BANNER
22/tcp    open   ssh         112µs    SSH-2.0-OpenSSH_9.6
5432/tcp  open   postgresql  98µs

2 open, 1024 scanned in 143ms
```

## Project layout

```
cmd/portscout/        CLI entry point
internal/ports/       port spec parsing
internal/scanner/     concurrent scanning engine
internal/report/      table and JSON output
```

## Development

```sh
make test    # run tests with the race detector
make vet     # go vet
make check   # run tests and static checks
make security # check Go code for known vulnerabilities
make coverage # print test coverage by function
make fmt     # gofmt
make build   # build to ./bin/portscout
```

Security checks also run in GitHub Actions on pushes and pull requests, with a
weekly vulnerability scan. To run the vulnerability check locally on any
supported operating system with Go installed, run:

```sh
go run golang.org/x/vuln/cmd/govulncheck@v1.1.4 ./...
```

CI tests and builds on Linux, macOS, and Windows. Cloning the repository does
not execute code or install hooks automatically.

## License

[MIT](LICENSE)
