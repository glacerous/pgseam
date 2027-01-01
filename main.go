package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/glacerous/pgseam/internal/proxy"
	"github.com/glacerous/pgseam/internal/report"
	"github.com/glacerous/pgseam/internal/rules"
)

var version = "v0.2.0-dev"

type stringListFlag []string

func (s *stringListFlag) String() string { return strings.Join(*s, ",") }
func (s *stringListFlag) Set(v string) error {
	for _, part := range strings.Split(v, ",") {
		part = strings.TrimSpace(part)
		if part != "" {
			*s = append(*s, part)
		}
	}
	return nil
}

func makeIgnoreSet(rules []string) map[string]struct{} {
	if len(rules) == 0 {
		return nil
	}
	out := make(map[string]struct{}, len(rules))
	for _, r := range rules {
		out[r] = struct{}{}
	}
	return out
}

func appendStepSummary(s report.Summary, redact bool) {
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam: warning: open GITHUB_STEP_SUMMARY: %v\n", err)
		return
	}
	defer f.Close()
	if err := report.WriteStepSummary(f, s, redact); err != nil {
		fmt.Fprintf(os.Stderr, "pgseam: warning: write GITHUB_STEP_SUMMARY: %v\n", err)
	}
}

func main() {
	os.Exit(dispatch(os.Args[1:]))
}

func dispatch(args []string) int {
	if len(args) == 0 {
		printUsage(os.Stderr)
		return 2
	}
	switch args[0] {
	case "run":
		return cmdRun(args[1:])
	case "proxy":
		return cmdProxy(args[1:])
	case "profiles":
		return cmdProfiles()
	case "version", "-v", "--version":
		fmt.Println("pgseam " + version)
		return 0
	case "help", "-h", "--help":
		printUsage(os.Stdout)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "pgseam: unknown command %q\n", args[0])
		printUsage(os.Stderr)
		return 2
	}
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `usage:
  pgseam run [flags] -- <cmd> [args...]   run command with env DSN routed through pgseam
  pgseam proxy [flags]                    run standalone proxy until SIGINT/SIGTERM
  pgseam profiles                         list built-in pooler profiles
  pgseam version                          print version`)
}

func cmdProfiles() int {
	fmt.Printf("%-12s %-14s %-12s %-13s %s\n", "PROFILE", "MAX_PREPARED", "DISCARD_ALL", "MAX_STMT_LEN", "DESCRIPTION")
	for _, p := range rules.ListProfiles() {
		maxPrep := fmt.Sprintf("%d", p.MaxPrepared)
		if p.MaxPrepared < 0 {
			maxPrep = "unlimited"
		}
		maxLen := "unlimited"
		if p.MaxStmtBytes > 0 {
			maxLen = fmt.Sprintf("%dB", p.MaxStmtBytes)
		}
		fmt.Printf("%-12s %-14s %-12t %-13s %s\n", p.Name, maxPrep, p.AllowDiscardAll, maxLen, p.Description)
	}
	return 0
}

func loadProfile(name string, maxPreparedOverride int) (rules.Profile, error) {
	p, err := rules.GetProfile(name)
	if err != nil {
		return rules.Profile{}, err
	}
	if maxPreparedOverride >= -1 {
		p.MaxPrepared = maxPreparedOverride
	}
	return p, nil
}

func writeReport(path, format string, s report.Summary, redact bool) error {
	var w io.Writer = os.Stderr
	var f *os.File
	if path != "" && path != "-" {
		var err error
		f, err = os.Create(path)
		if err != nil {
			return err
		}
		defer f.Close()
		w = f
	}
	switch strings.ToLower(format) {
	case "json":
		return report.WriteJSON(w, s, redact)
	case "sarif":
		return report.WriteSARIF(w, s, redact)
	case "text", "":
		return report.WriteText(w, s, redact)
	default:
		return fmt.Errorf("unknown format %q (valid: text, json, sarif)", format)
	}
}

func cmdRun(args []string) int {
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	profileName := fs.String("profile", "supavisor", "pooler profile (supavisor, pgbouncer, neon, hyperdrive, rds-proxy, strict)")
	upstreamDSN := fs.String("upstream", "", "upstream Postgres DSN (defaults to $DATABASE_URL or --env var)")
	envKey := fs.String("env", "DATABASE_URL", "environment variable injected into child process")
	maxPrepared := fs.Int("max-prepared", -2, "override profile max prepared statements (-1 unlimited, 0 disallow, >0 cap)")
	poolSize := fs.Int("pool-size", 0, "bounded upstream backend pool size (0 = 1:1 pass-through)")
	shuffleBackends := fs.Bool("shuffle-backends", false, "swap upstream backend on every ReadyForQuery('I') (implies --pool-size 2)")
	tlsMode := fs.String("tls", "reject", "client SSLRequest handling (reject, mitm)")
	tlsCert := fs.String("tls-cert", "", "PEM certificate path for --tls=mitm")
	tlsKey := fs.String("tls-key", "", "PEM private key path for --tls=mitm")
	format := fs.String("format", "text", "report format (text, json, sarif)")
	reportOut := fs.String("report-out", "", "write report to file path (default stderr)")
	baselinePath := fs.String("baseline", "", "suppress findings listed in baseline JSON file")
	writeBaselinePath := fs.String("write-baseline", "", "write deduplicated baseline JSON file from detected findings")
	var ignoreRules stringListFlag
	fs.Var(&ignoreRules, "ignore-rule", "rule ID to ignore (repeatable or comma-separated)")
	noStepSummary := fs.Bool("no-step-summary", false, "do not append Markdown summary to $GITHUB_STEP_SUMMARY")
	redact := fs.Bool("redact", false, "redact string literals in reported SQL")
	noFail := fs.Bool("no-fail", false, "exit 0 even when violations are found")

	flagArgs, childArgs := splitDoubleDash(args)
	if err := fs.Parse(flagArgs); err != nil {
		return 2
	}
	if len(childArgs) == 0 {
		// Allow positional args after flags without explicit '--' too.
		childArgs = fs.Args()
	}
	if len(childArgs) == 0 {
		fmt.Fprintln(os.Stderr, "pgseam run: missing command after --")
		return 2
	}

	dsn := *upstreamDSN
	if dsn == "" {
		dsn = os.Getenv(*envKey)
	}
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "pgseam run: --upstream is empty and $%s is not set\n", *envKey)
		return 2
	}

	prof, err := loadProfile(*profileName, *maxPrepared)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam run: %v\n", err)
		return 2
	}
	var baseSet map[string]struct{}
	if *baselinePath != "" {
		baseSet, err = report.LoadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pgseam run: %v\n", err)
			return 2
		}
	}
	ignoreSet := makeIgnoreSet(ignoreRules)

	upCfg, err := proxy.ParseUpstreamDSN(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam run: %v\n", err)
		return 2
	}

	px, err := proxy.Start(proxy.Options{
		ListenAddr:      "127.0.0.1:0",
		Upstream:        upCfg,
		Profile:         prof,
		PoolSize:        *poolSize,
		ShuffleBackends: *shuffleBackends,
		TLSMode:         *tlsMode,
		TLSCert:         *tlsCert,
		TLSKey:          *tlsKey,
		OnDiagnostic: func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam run: %v\n", err)
		return 2
	}

	proxiedDSN, err := proxy.RewriteDSN(dsn, px.Addr())
	if err != nil {
		_ = px.Close(context.Background())
		fmt.Fprintf(os.Stderr, "pgseam run: %v\n", err)
		return 2
	}

	cmd := exec.Command(childArgs[0], childArgs[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = replaceEnv(os.Environ(), *envKey, proxiedDSN)

	childErr := cmd.Run()
	childCode := 0
	if childErr != nil {
		var exitErr *exec.ExitError
		if errors.As(childErr, &exitErr) {
			childCode = exitErr.ExitCode()
		} else {
			fmt.Fprintf(os.Stderr, "pgseam run: start command: %v\n", childErr)
			childCode = 2
		}
	}

	closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = px.Close(closeCtx)
	cancel()

	st := px.Stats()
	if *writeBaselinePath != "" {
		if err := report.WriteBaseline(*writeBaselinePath, st.Findings); err != nil {
			fmt.Fprintf(os.Stderr, "pgseam run: write baseline: %v\n", err)
			return 2
		}
	}
	active, suppressed := report.FilterFindings(st.Findings, ignoreSet, baseSet)
	summary := report.Summary{
		Profile:     prof.Name,
		Upstream:    proxy.RedactDSN(dsn),
		Connections: st.Connections,
		Queries:     st.Queries,
		Suppressed:  suppressed,
		Pins:        st.Pins,
		Findings:    active,
	}
	if err := writeReport(*reportOut, *format, summary, *redact); err != nil {
		fmt.Fprintf(os.Stderr, "pgseam run: write report: %v\n", err)
		return 2
	}
	if !*noStepSummary {
		appendStepSummary(summary, *redact)
	}

	if childCode != 0 {
		return childCode
	}
	if len(active) > 0 && !*noFail {
		return 1
	}
	return 0
}

func cmdProxy(args []string) int {
	fs := flag.NewFlagSet("proxy", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:6432", "local listen address")
	profileName := fs.String("profile", "supavisor", "pooler profile (supavisor, pgbouncer, neon, hyperdrive, rds-proxy, strict)")
	upstreamDSN := fs.String("upstream", "", "upstream Postgres DSN (defaults to $DATABASE_URL)")
	maxPrepared := fs.Int("max-prepared", -2, "override profile max prepared statements (-1 unlimited, 0 disallow, >0 cap)")
	poolSize := fs.Int("pool-size", 0, "bounded upstream backend pool size (0 = 1:1 pass-through)")
	shuffleBackends := fs.Bool("shuffle-backends", false, "swap upstream backend on every ReadyForQuery('I') (implies --pool-size 2)")
	tlsMode := fs.String("tls", "reject", "client SSLRequest handling (reject, mitm)")
	tlsCert := fs.String("tls-cert", "", "PEM certificate path for --tls=mitm")
	tlsKey := fs.String("tls-key", "", "PEM private key path for --tls=mitm")
	format := fs.String("format", "text", "summary report format (text, json, sarif)")
	baselinePath := fs.String("baseline", "", "suppress findings listed in baseline JSON file")
	writeBaselinePath := fs.String("write-baseline", "", "write deduplicated baseline JSON file from detected findings")
	var ignoreRules stringListFlag
	fs.Var(&ignoreRules, "ignore-rule", "rule ID to ignore (repeatable or comma-separated)")
	redact := fs.Bool("redact", false, "redact string literals in reported SQL")
	failOnViolation := fs.Bool("fail-on-violation", false, "exit 1 on shutdown if violations were detected")

	if err := fs.Parse(args); err != nil {
		return 2
	}
	dsn := *upstreamDSN
	if dsn == "" {
		dsn = os.Getenv("DATABASE_URL")
	}
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "pgseam proxy: --upstream is empty and $DATABASE_URL is not set")
		return 2
	}

	prof, err := loadProfile(*profileName, *maxPrepared)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam proxy: %v\n", err)
		return 2
	}
	var baseSet map[string]struct{}
	if *baselinePath != "" {
		baseSet, err = report.LoadBaseline(*baselinePath)
		if err != nil {
			fmt.Fprintf(os.Stderr, "pgseam proxy: %v\n", err)
			return 2
		}
	}
	ignoreSet := makeIgnoreSet(ignoreRules)

	upCfg, err := proxy.ParseUpstreamDSN(dsn)
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam proxy: %v\n", err)
		return 2
	}

	px, err := proxy.Start(proxy.Options{
		ListenAddr:      *listen,
		Upstream:        upCfg,
		Profile:         prof,
		PoolSize:        *poolSize,
		ShuffleBackends: *shuffleBackends,
		TLSMode:         *tlsMode,
		TLSCert:         *tlsCert,
		TLSKey:          *tlsKey,
		OnFinding: func(f rules.Finding) {
			if strings.ToLower(*format) == "text" {
				active, _ := report.FilterFindings([]rules.Finding{f}, ignoreSet, baseSet)
				if len(active) > 0 {
					_ = report.WriteFindingLine(os.Stderr, active[0], *redact)
				}
			}
		},
		OnDiagnostic: func(msg string) {
			fmt.Fprintln(os.Stderr, msg)
		},
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "pgseam proxy: %v\n", err)
		return 2
	}

	fmt.Fprintf(os.Stderr, "pgseam listening on %s -> %s (profile=%s)\n", px.Addr(), proxy.RedactDSN(dsn), prof.Name)

	sigCh := make(chan os.Signal, 1)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGTERM)
	<-sigCh
	signal.Stop(sigCh)

	closeCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = px.Close(closeCtx)
	cancel()

	st := px.Stats()
	if *writeBaselinePath != "" {
		if err := report.WriteBaseline(*writeBaselinePath, st.Findings); err != nil {
			fmt.Fprintf(os.Stderr, "pgseam proxy: write baseline: %v\n", err)
			return 2
		}
	}
	active, suppressed := report.FilterFindings(st.Findings, ignoreSet, baseSet)
	summary := report.Summary{
		Profile:     prof.Name,
		Upstream:    proxy.RedactDSN(dsn),
		Connections: st.Connections,
		Queries:     st.Queries,
		Suppressed:  suppressed,
		Pins:        st.Pins,
		Findings:    active,
	}
	if err := writeReport("", *format, summary, *redact); err != nil {
		fmt.Fprintf(os.Stderr, "pgseam proxy: write report: %v\n", err)
		return 2
	}
	if *failOnViolation && len(active) > 0 {
		return 1
	}
	return 0
}

func splitDoubleDash(args []string) (flags []string, rest []string) {
	for i, a := range args {
		if a == "--" {
			return args[:i], args[i+1:]
		}
	}
	return args, nil
}

func replaceEnv(env []string, key, val string) []string {
	prefix := key + "="
	out := make([]string, 0, len(env)+1)
	replaced := false
	for _, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			out = append(out, prefix+val)
			replaced = true
		} else {
			out = append(out, entry)
		}
	}
	if !replaced {
		out = append(out, prefix+val)
	}
	return out
}
