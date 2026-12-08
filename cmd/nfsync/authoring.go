package main

// CI-side authoring commands: build, diff, publish (spec section 10).

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/shadowdao/nfsync/internal/build"
	"github.com/shadowdao/nfsync/internal/config"
	"github.com/shadowdao/nfsync/internal/sign"
)

// parseInterspersed parses flags that may appear before, between or after
// positional arguments ("nfsync build <dir> --out X"), and returns the
// positional arguments. "--" ends flag parsing.
func parseInterspersed(fs *flag.FlagSet, args []string) []string {
	var pos []string
	for {
		fs.Parse(args) // ExitOnError
		args = fs.Args()
		if len(args) == 0 {
			return pos
		}
		if args[0] == "--" {
			return append(pos, args[1:]...)
		}
		pos = append(pos, args[0])
		args = args[1:]
	}
}

// locationFlags registers the settings used to read or write s3 / http /
// consul locations, named like the agent's source settings.
func locationFlags(fs *flag.FlagSet) func() build.SourceOptions {
	region := fs.String("region", "", "s3: bucket region")
	endpoint := fs.String("endpoint", "", "s3: endpoint override (R2, MinIO), e.g. https://minio.internal:9000")
	pathStyle := fs.Bool("path-style", false, "s3: path-style addressing (MinIO, most self-hosted)")
	profile := fs.String("profile", "", "s3: AWS shared-config profile")
	consulToken := fs.String("consul-token-file", "", "consul: ACL token file (default: CONSUL_HTTP_TOKEN_FILE, CONSUL_HTTP_TOKEN)")
	consulCA := fs.String("consul-ca-file", "", "consul+https: CA bundle (default: CONSUL_CACERT, system roots)")
	consulDC := fs.String("consul-datacenter", "", "consul: datacenter")
	timeout := fs.Duration("timeout", 30*time.Second, "per-request timeout")
	return func() build.SourceOptions {
		return build.SourceOptions{Region: *region, Endpoint: *endpoint, PathStyle: *pathStyle, Profile: *profile,
			Timeout: *timeout, UserAgent: "nfsync/" + version,
			ConsulTokenFile: *consulToken, ConsulCAFile: *consulCA, ConsulDatacenter: *consulDC}
	}
}

func signalContext() (context.Context, context.CancelFunc) {
	return signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
}

// readAgentConfigFile parses one agent config file (strict JSON, a single
// layer: no environment variables or defaults). Authoring commands only use
// its environment, safe list and public keys.
func readAgentConfigFile(path string) (*config.AgentConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c, err := config.ParseAgentConfig(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func agentKeys(c *config.AgentConfig) ([]sign.Key, error) {
	var keys []sign.Key
	for _, k := range c.Signing.PublicKeys {
		key, err := sign.ParseKey(k.KeyID, k.PublicKey)
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func printWarnings(ws []string) {
	for _, w := range ws {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
}

// ---------------------------------------------------------------------------

const buildUsage = `usage: nfsync build <project-dir> --out <release-dir> [flags]`

func cmdBuild(args []string) error {
	fs := flag.NewFlagSet("build", flag.ExitOnError)
	out := fs.String("out", "", "release directory to write (required)")
	ver := fs.Uint64("version", 0, "manifest version (default: build time as Unix seconds)")
	nowFlag := fs.String("now", "", "build time, RFC 3339 (default: now); with --version makes builds reproducible")
	signKey := fs.String("sign-key", "", "ed25519 private key file; writes config.json.sig")
	agentCfg := fs.String("agent-config", "", "agent config (agent.json): safe-list overlap and environment checks")
	previous := fs.String("previous", "", "previous release (directory or source URL) for version and size-change checks")
	maxChange := fs.Int("max-change-percent", build.DefaultMaxChangePercent, "warn when a list's size changes by more than this percent vs --previous (0 disables)")
	strict := fs.Bool("strict", true, "reject list entries with host bits set (false: mask them, with a warning)")
	failOnWarning := fs.Bool("fail-on-warning", false, "treat warnings as errors (nothing is written)")
	loc := locationFlags(fs)
	pos := parseInterspersed(fs, args)
	if len(pos) != 1 || *out == "" {
		return errors.New(buildUsage)
	}
	dir := pos[0]
	opts := build.Options{Version: *ver, Lenient: !*strict, MaxChangePercent: *maxChange}
	if *nowFlag != "" {
		t, err := time.Parse(time.RFC3339, *nowFlag)
		if err != nil {
			return fmt.Errorf("--now: %v", err)
		}
		opts.Now = t
	}
	p, err := build.LoadProject(dir)
	if err != nil {
		return err
	}
	var keys []sign.Key
	if *agentCfg != "" {
		ac, err := readAgentConfigFile(*agentCfg)
		if err != nil {
			return err
		}
		opts.SafeList, opts.AgentEnvironment = ac.SafeList, ac.Environment
		if keys, err = agentKeys(ac); err != nil {
			return fmt.Errorf("%s: %w", *agentCfg, err)
		}
	}
	ctx, cancel := signalContext()
	defer cancel()
	if *previous != "" {
		prev, err := build.LoadRelease(ctx, *previous, loc())
		switch {
		case errors.Is(err, build.ErrNoRelease):
			fmt.Fprintf(os.Stderr, "note: %v; skipping version and size-change checks\n", err)
		case err != nil:
			return fmt.Errorf("--previous: %w", err)
		default:
			opts.Previous = prev
		}
	}

	res, err := build.Build(dir, p, opts)
	if err != nil {
		return err
	}
	if *signKey != "" {
		priv, keyID, err := sign.LoadPrivateKeyFile(*signKey)
		if err != nil {
			return err
		}
		if err := res.Sign(priv, keyID); err != nil {
			return err
		}
		if len(keys) > 0 {
			v, err := sign.NewVerifier(keys)
			if err != nil {
				return fmt.Errorf("%s: %w", *agentCfg, err)
			}
			if _, err := v.Verify(res.ManifestJSON, res.Signature); err != nil {
				res.Warnings = append(res.Warnings, fmt.Sprintf("signing key %q is not trusted by %s: %v", keyID, *agentCfg, err))
			}
		}
	}
	printWarnings(res.Warnings)
	if *failOnWarning && len(res.Warnings) > 0 {
		return fmt.Errorf("%d warning(s) and --fail-on-warning is set; nothing written", len(res.Warnings))
	}
	if err := res.Write(*out); err != nil {
		return err
	}
	signed := "unsigned"
	if res.KeyID != "" {
		signed = "signed with key " + res.KeyID
	}
	fmt.Printf("built %s: version %d, environment %s, expires %s, %d list(s), %s\n", *out, res.Manifest.Version,
		res.Manifest.Environment, res.Manifest.Expires.Format(time.RFC3339), len(res.Lists), signed)
	return nil
}

// ---------------------------------------------------------------------------

const diffUsage = `usage: nfsync diff <old> <new> [--format text|markdown|json] [--exit-code]`

func cmdDiff(args []string) error {
	fs := flag.NewFlagSet("diff", flag.ExitOnError)
	format := fs.String("format", "text", "output format: text, markdown or json")
	maxPrefixes := fs.Int("max-prefixes", build.DefaultMaxPrefixes, "added/removed prefixes shown per list (text, markdown)")
	exitCode := fs.Bool("exit-code", false, "exit 1 when policies, lists or the environment differ")
	loc := locationFlags(fs)
	pos := parseInterspersed(fs, args)
	if len(pos) != 2 {
		return errors.New(diffUsage)
	}
	switch *format {
	case "text", "markdown", "md", "json":
	default:
		return fmt.Errorf("--format %q: must be text, markdown or json", *format)
	}
	ctx, cancel := signalContext()
	defer cancel()
	old, err := build.LoadRelease(ctx, pos[0], loc())
	if errors.Is(err, build.ErrNoRelease) {
		fmt.Fprintf(os.Stderr, "note: %v; comparing against an empty release\n", err)
		old = nil
	} else if err != nil {
		return err
	}
	cur, err := build.LoadRelease(ctx, pos[1], loc())
	if err != nil {
		return err
	}
	d := build.Diff(old, cur)
	d.Old.Location = pos[0]
	switch *format {
	case "json":
		err = d.WriteJSON(os.Stdout)
	case "markdown", "md":
		err = d.WriteMarkdown(os.Stdout, *maxPrefixes)
	default:
		err = d.WriteText(os.Stdout, *maxPrefixes)
	}
	if err != nil {
		return err
	}
	if *exitCode && d.HasChanges() {
		os.Exit(1)
	}
	return nil
}

// ---------------------------------------------------------------------------

const publishUsage = `usage: nfsync publish <release-dir> --dest <file:///path | s3://bucket/prefix/ | https://... | consul://host:8500/prefix/> [flags]`

func cmdPublish(args []string) error {
	fs := flag.NewFlagSet("publish", flag.ExitOnError)
	dest := fs.String("dest", "", "destination base location (required)")
	agentCfg := fs.String("agent-config", "", "agent config: verify the signature with its signing.public_keys (and its environment)")
	env := fs.String("environment", "", "expected manifest environment")
	dryRun := fs.Bool("dry-run", false, "print the plan without uploading")
	skipOverride := fs.Bool("skip-override-lists", false, "do not upload lists that have a per-list source; publish those separately")
	var pubKeys multiFlag
	fs.Var(&pubKeys, "public-key", "trusted key as key_id:base64 (repeatable); verifies the signature")
	loc := locationFlags(fs)
	pos := parseInterspersed(fs, args)
	if len(pos) != 1 || *dest == "" {
		return errors.New(publishUsage)
	}
	vo := build.VerifyOptions{Environment: *env}
	for _, spec := range pubKeys {
		id, b64, ok := strings.Cut(spec, ":")
		if !ok {
			return fmt.Errorf("--public-key %q: want key_id:base64", spec)
		}
		k, err := sign.ParseKey(id, b64)
		if err != nil {
			return fmt.Errorf("--public-key: %w", err)
		}
		vo.Keys = append(vo.Keys, k)
	}
	if *agentCfg != "" {
		ac, err := readAgentConfigFile(*agentCfg)
		if err != nil {
			return err
		}
		keys, err := agentKeys(ac)
		if err != nil {
			return fmt.Errorf("%s: %w", *agentCfg, err)
		}
		vo.Keys = append(vo.Keys, keys...)
		if vo.Environment == "" {
			vo.Environment = ac.Environment
		}
	}
	rel, err := build.VerifyLocalRelease(pos[0], vo)
	if err != nil {
		return fmt.Errorf("release verification failed: %w", err)
	}
	check := "signature present, not verified (pass --public-key or --agent-config to verify)"
	if rel.Verified {
		check = "signature verified"
	}
	fmt.Printf("release %s: version %d, environment %s, key %s, %d list(s); %s\n", pos[0], rel.Manifest.Version,
		rel.Manifest.Environment, rel.KeyID, len(rel.Lists), check)

	ctx, cancel := signalContext()
	defer cancel()
	lo := loc()
	up, err := build.OpenUploader(ctx, *dest, lo)
	if err != nil {
		return err
	}
	po := build.PublishOptions{DryRun: *dryRun, Log: os.Stdout}
	if !*skipOverride {
		destIsS3 := strings.HasPrefix(strings.ToLower(*dest), "s3://")
		po.ListUploader = func(ctx context.Context, src string) (build.Uploader, error) {
			o := lo
			if !destIsS3 {
				// Like the agent: an s3 override inherits the s3 settings
				// only from an s3 main location.
				o = build.SourceOptions{Timeout: lo.Timeout, UserAgent: lo.UserAgent}
			}
			return build.OpenUploader(ctx, src, o)
		}
	}
	if _, err := build.Publish(ctx, rel, up, po); err != nil {
		return err
	}
	if *dryRun {
		fmt.Println("dry run: nothing uploaded")
	} else {
		fmt.Printf("published version %d to %s\n", rel.Manifest.Version, up.Location())
	}
	return nil
}
