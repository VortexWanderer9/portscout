// Command portscout is a fast, concurrent TCP port scanner.
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/VortexWanderer9/portscout/internal/ports"
	"github.com/VortexWanderer9/portscout/internal/report"
	"github.com/VortexWanderer9/portscout/internal/scanner"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	os.Exit(runArgs(os.Args[1:], os.Stdout, os.Stderr))
}

func runArgs(args []string, stdout, stderr io.Writer) int {
	if len(args) > 0 {
		switch args[0] {
		case "version":
			fmt.Fprintln(stdout, "portscout", version)
			return 0
		case "scan":
			args = args[1:]
		case "help":
			args = []string{"--help"}
		case "presets":
			printPresets(stdout, false)
			return 0
		case "list-presets":
			printPresets(stdout, true)
			return 0
		}
	}

	fs := flag.NewFlagSet("portscout scan", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() {
		fmt.Fprintf(stderr, "portscout %s - concurrent TCP port scanner\n\n", version)
		fmt.Fprintln(stderr, "Usage:")
		fmt.Fprintln(stderr, "  portscout scan [flags] <host>")
		fmt.Fprintln(stderr, "  portscout presets")
		fmt.Fprintln(stderr, "  portscout list-presets")
		fmt.Fprintln(stderr, "  portscout version")
		fmt.Fprintln(stderr, "\nThe legacy form 'portscout [flags] <host>' remains supported.\n\nFlags:")
		fs.PrintDefaults()
		fmt.Fprintln(stderr, "\nOnly scan hosts you own or have permission to test.")
	}

	var (
		portSpec      string
		excludeSpec   string
		excludedCount int
		top           int
		timeout       time.Duration
		workers       int
		banners       bool
		format        string
		network       string
		outputPath    string
		asJSON        bool
		asCSV         bool
		quiet         bool
		randomize     bool
		showVersion   bool
		help          bool
	)
	fs.StringVar(&portSpec, "p", "1-1024", "ports to scan, e.g. \"22,80,443\" or \"1-1024\"")
	fs.StringVar(&portSpec, "ports", "1-1024", "ports to scan")
	fs.IntVar(&top, "top", 0, "scan the top N common ports")
	fs.StringVar(&excludeSpec, "exclude", "", "ports to skip")
	fs.DurationVar(&timeout, "t", 800*time.Millisecond, "timeout per connection")
	fs.DurationVar(&timeout, "timeout", 800*time.Millisecond, "timeout per connection")
	fs.IntVar(&workers, "w", 200, "number of concurrent workers")
	fs.IntVar(&workers, "workers", 200, "number of concurrent workers")
	fs.BoolVar(&banners, "b", false, "grab service banners from open ports")
	fs.BoolVar(&banners, "banners", false, "grab service banners from open ports")
	fs.StringVar(&format, "format", "table", "output format: table, json, csv, or ports")
	fs.StringVar(&network, "network", "tcp", "network: tcp, tcp4, or tcp6")
	fs.StringVar(&outputPath, "output", "", "write results to a file instead of standard output")
	fs.BoolVar(&asJSON, "json", false, "output results as JSON (legacy alias)")
	fs.BoolVar(&asCSV, "csv", false, "output results as CSV (legacy alias)")
	fs.BoolVar(&quiet, "quiet", false, "output only open port numbers (legacy alias)")
	fs.BoolVar(&randomize, "randomize", false, "shuffle the port order before scanning")
	fs.BoolVar(&showVersion, "version", false, "print version and exit")
	fs.BoolVar(&showVersion, "v", false, "print version and exit")
	fs.BoolVar(&help, "help", false, "print help and exit")
	fs.BoolVar(&help, "h", false, "print help and exit")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	if help {
		fs.Usage()
		return 0
	}
	if showVersion {
		fmt.Fprintln(stdout, "portscout", version)
		return 0
	}
	if fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	if top < 0 {
		fmt.Fprintln(stderr, "error: --top must not be negative")
		return 2
	}
	if workers < 1 {
		fmt.Fprintln(stderr, "error: --workers must be at least 1")
		return 2
	}
	if timeout <= 0 {
		fmt.Fprintln(stderr, "error: --timeout must be greater than 0")
		return 2
	}

	formatSet := false
	portSpecSet := false
	fs.Visit(func(f *flag.Flag) {
		formatSet = formatSet || f.Name == "format"
		portSpecSet = portSpecSet || f.Name == "p" || f.Name == "ports"
	})
	if top > 0 && portSpecSet {
		fmt.Fprintln(stderr, "error: --top cannot be combined with an explicit port list")
		return 2
	}
	if formatSet && boolCount(asJSON, asCSV, quiet) > 0 {
		fmt.Fprintln(stderr, "error: --format cannot be combined with --json, --csv, or --quiet")
		return 2
	}
	if !formatSet {
		switch {
		case asJSON:
			format = "json"
		case asCSV:
			format = "csv"
		case quiet:
			format = "ports"
		}
	}
	if !validFormat(format) {
		fmt.Fprintf(stderr, "error: unsupported format %q (use table, json, csv, or ports)\n", format)
		return 2
	}
	if !validNetwork(network) {
		fmt.Fprintf(stderr, "error: unsupported network %q (use tcp, tcp4, or tcp6)\n", network)
		return 2
	}
	if boolCount(asJSON, asCSV, quiet) > 1 {
		fmt.Fprintln(stderr, "error: only one of --json, --csv, or --quiet may be used")
		return 2
	}

	var portList []int
	var err error
	if top > 0 {
		common, _ := ports.Lookup("common")
		if top > len(common) {
			fmt.Fprintf(stderr, "error: --top cannot exceed %d common ports\n", len(common))
			return 2
		}
		portList = common[:top]
	} else {
		portList, err = ports.Parse(portSpec)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}
	if excludeSpec != "" {
		excluded, err := ports.Parse(excludeSpec)
		if err != nil {
			fmt.Fprintf(stderr, "error: invalid --exclude value: %v\n", err)
			return 2
		}
		before := len(portList)
		portList = ports.Exclude(portList, excluded)
		excludedCount = before - len(portList)
		if len(portList) == 0 {
			fmt.Fprintln(stderr, "error: --exclude removed every selected port")
			return 2
		}
	}

	if randomize && len(portList) > 1 {
		portList = ports.Shuffle(portList, time.Now().UnixNano())
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()

	host := fs.Arg(0)
	start := time.Now()
	open := scanner.Scan(ctx, scanner.Options{
		Host:        host,
		Network:     network,
		Ports:       portList,
		Timeout:     timeout,
		Workers:     workers,
		GrabBanners: banners,
	})

	hostname := resolveHostname(ctx, host)
	summary := report.Summary{
		Host:        host,
		Hostname:    hostname,
		Scanned:     len(portList),
		Excluded:    excludedCount,
		OpenCount:   len(open),
		ClosedCount: len(portList) - len(open),
		Duration:    time.Since(start),
		Workers:     workers,
		Timeout:     timeout,
		Network:     network,
		GrabBanners: banners,
		Open:        open,
	}
	output := stdout
	var outputFile *os.File
	if outputPath != "" {
		outputFile, err = os.Create(outputPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: create output file: %v\n", err)
			return 1
		}
		defer outputFile.Close()
		output = outputFile
	}

	switch format {
	case "ports":
		err = report.Ports(output, open)
	case "json":
		err = report.JSON(output, summary)
	case "csv":
		err = report.CSV(output, open)
	default:
		err = report.Table(output, summary)
	}
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if ctx.Err() != nil {
		fmt.Fprintln(stderr, "scan interrupted; results are partial")
		return 130
	}
	return 0
}

func validNetwork(network string) bool {
	return network == "tcp" || network == "tcp4" || network == "tcp6"
}

func validFormat(format string) bool {
	switch format {
	case "table", "json", "csv", "ports":
		return true
	default:
		return false
	}
}

func boolCount(values ...bool) int {
	count := 0
	for _, value := range values {
		if value {
			count++
		}
	}
	return count
}

func printPresets(w io.Writer, detailed bool) {
	presets := ports.Presets()
	if !detailed {
		fmt.Fprintln(w, "Available presets:")
		for _, p := range presets {
			fmt.Fprintf(w, "  - %s\n", p.Name)
		}
		return
	}
	tw := tabwriter.NewWriter(w, 0, 0, 2, ' ', 0)
	fmt.Fprintln(tw, "PRESET\tCOUNT\tDESCRIPTION\tPORTS")
	for _, p := range presets {
		desc := p.Desc
		var count int
		var sample string
		if p.Name == "all" {
			count = 65535
			sample = "1-65535"
		} else {
			count = len(p.Ports)
			sample = intsJoin(p.Ports, ",")
		}
		fmt.Fprintf(tw, "%s\t%d\t%s\t%s\n", p.Name, count, desc, sample)
	}
	tw.Flush()
}

func intsJoin(values []int, sep string) string {
	if len(values) == 0 {
		return ""
	}
	var b strings.Builder
	for i, v := range values {
		if i > 0 {
			b.WriteString(sep)
		}
		b.WriteString(strconv.Itoa(v))
	}
	return b.String()
}

func resolveHostname(ctx context.Context, host string) string {
	if host == "" {
		return ""
	}
	if net.ParseIP(host) == nil {
		return host
	}
	names, err := net.DefaultResolver.LookupAddr(ctx, host)
	if err != nil || len(names) == 0 {
		return ""
	}
	return strings.TrimSuffix(names[0], ".")
}
