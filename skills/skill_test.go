package skills

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/shadowdao/nfsync/internal/build"
	"github.com/shadowdao/nfsync/internal/config"
)

// skillDir is the skill folder; it is packaged as-is, so everything the
// skill links to must live inside it.
const skillDir = "nfsync"

// Placeholders allowed in marked JSON examples. They stand for values the
// user (or nfsync build) fills in, and are substituted with valid values
// before validation:
//
//   - "<sha256>": a list hash in a manifest example (nfsync build computes
//     it). Replaced by 64 zeros, so manifests are validated for schema and
//     semantics but not against list contents (there are no list files).
//   - "<printed by nfsync keygen>": a trusted public key in an agent config.
//     Replaced by a freshly generated ed25519 public key.
const (
	shaPlaceholder = "<sha256>"
	keyPlaceholder = "<printed by nfsync keygen>"
)

var markerRE = regexp.MustCompile(`^<!--\s*nfsync-check:\s*([a-z]+)\s*-->\s*$`)

func readFile(t *testing.T, path string) string {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// markdownFiles returns every .md file of the skill.
func markdownFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(skillDir, func(p string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.HasSuffix(p, ".md") {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(files) < 2 {
		t.Fatalf("expected SKILL.md and reference files, found %v", files)
	}
	return files
}

func frontmatter(t *testing.T) (fields map[string]string, body string) {
	t.Helper()
	text := readFile(t, filepath.Join(skillDir, "SKILL.md"))
	if !strings.HasPrefix(text, "---\n") {
		t.Fatal("SKILL.md must start with a YAML frontmatter block (---)")
	}
	end := strings.Index(text[4:], "\n---\n")
	if end < 0 {
		t.Fatal("SKILL.md frontmatter is not closed with ---")
	}
	fields = map[string]string{}
	for _, line := range strings.Split(text[4:4+end], "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok || strings.HasPrefix(line, " ") {
			t.Fatalf("frontmatter line %q: want a single-line `key: value`", line)
		}
		if _, dup := fields[k]; dup {
			t.Fatalf("frontmatter key %q repeated", k)
		}
		fields[k] = strings.TrimSpace(v)
	}
	return fields, text[4+end+5:]
}

func TestFrontmatter(t *testing.T) {
	f, body := frontmatter(t)
	for k := range f {
		if k != "name" && k != "description" {
			t.Errorf("unexpected frontmatter key %q", k)
		}
	}

	name := f["name"]
	if !regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`).MatchString(name) || len(name) > 64 {
		t.Errorf("name %q: want lowercase letters, digits and hyphens, at most 64 characters", name)
	}
	if name != filepath.Base(skillDir) {
		t.Errorf("name %q must equal the skill's directory name %q", name, filepath.Base(skillDir))
	}
	for _, reserved := range []string{"anthropic", "claude"} {
		if strings.Contains(name, reserved) {
			t.Errorf("name %q contains the reserved word %q", name, reserved)
		}
	}

	d := f["description"]
	switch {
	case d == "":
		t.Error("description is empty")
	case len(d) > 1024:
		t.Errorf("description is %d characters, at most 1024", len(d))
	case strings.ContainsAny(d, "<>"):
		t.Error("description must not contain XML tags")
	case strings.Contains(d, ": ") || strings.Contains(d, " #") || strings.HasPrefix(d, "'") || strings.HasPrefix(d, `"`):
		t.Error("description must be a plain YAML scalar (no ': ', ' #' or leading quote)")
	}
	// Says what it does and when to use it, and names the topics.
	for _, want := range []string{"nfsync", "nftables", "Use when", "sign", "publish", "agent.json", "proxy mode", "NLB"} {
		if !strings.Contains(d, want) {
			t.Errorf("description should mention %q", want)
		}
	}
	for _, first := range []string{"I ", "You ", "Use this"} {
		if strings.HasPrefix(d, first) {
			t.Errorf("description should be written in the third person, starts with %q", first)
		}
	}

	if n := strings.Count(body, "\n"); n > 500 {
		t.Errorf("SKILL.md body has %d lines; keep it under 500 and move detail to references/", n)
	}
}

// TestReferencesLayout: references are one level deep and long ones start
// with a table of contents.
func TestReferencesLayout(t *testing.T) {
	entries, err := os.ReadDir(filepath.Join(skillDir, "references"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		p := filepath.Join(skillDir, "references", e.Name())
		if e.IsDir() {
			t.Errorf("%s: references must be one level deep", p)
			continue
		}
		text := readFile(t, p)
		if strings.Count(text, "\n") > 100 && !strings.Contains(text, "\n## Contents\n") {
			t.Errorf("%s: over 100 lines without a '## Contents' section", p)
		}
	}
}

var linkRE = regexp.MustCompile(`\]\(([^)\s]+)\)`)

// slug is GitHub's heading anchor: lowercase, punctuation dropped, spaces
// to hyphens.
func slug(heading string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(heading) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_':
			b.WriteRune(r)
		case r == ' ':
			b.WriteByte('-')
		}
	}
	return b.String()
}

func anchors(text string) map[string]bool {
	out := map[string]bool{}
	inFence := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "```") {
			inFence = !inFence
			continue
		}
		if !inFence && strings.HasPrefix(line, "#") {
			out[slug(strings.TrimSpace(strings.TrimLeft(line, "#")))] = true
		}
	}
	return out
}

// proseLines returns the lines outside fenced code blocks.
func proseLines(text string) []string {
	var out []string
	inFence := false
	for _, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "```") {
			inFence = !inFence
			continue
		}
		if !inFence {
			out = append(out, line)
		}
	}
	return out
}

// TestLinks: every relative link resolves to a file inside the skill, and
// every #fragment names a heading of its target.
func TestLinks(t *testing.T) {
	root, _ := filepath.Abs(skillDir)
	for _, md := range markdownFiles(t) {
		text := readFile(t, md)
		for _, line := range proseLines(text) {
			for _, m := range linkRE.FindAllStringSubmatch(line, -1) {
				target := m[1]
				if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
					continue
				}
				file, frag, _ := strings.Cut(target, "#")
				path := md
				if file != "" {
					path = filepath.Join(filepath.Dir(md), filepath.FromSlash(file))
				}
				abs, _ := filepath.Abs(path)
				if abs != root && !strings.HasPrefix(abs, root+string(filepath.Separator)) {
					t.Errorf("%s: link %q leaves the skill directory (it is packaged alone)", md, target)
					continue
				}
				if _, err := os.Stat(path); err != nil {
					t.Errorf("%s: broken link %q: %v", md, target, err)
					continue
				}
				if frag != "" && strings.HasSuffix(path, ".md") && !anchors(readFile(t, path))[frag] {
					t.Errorf("%s: link %q: no heading with anchor #%s in %s", md, target, frag, path)
				}
			}
		}
	}
}

// TestTemplatePathsExist: template paths mentioned in backticks exist.
func TestTemplatePathsExist(t *testing.T) {
	re := regexp.MustCompile("`(templates/[^`*<> ]+)`")
	for _, md := range markdownFiles(t) {
		for _, m := range re.FindAllStringSubmatch(readFile(t, md), -1) {
			p := filepath.Join(skillDir, filepath.FromSlash(strings.TrimSuffix(m[1], "/")))
			if _, err := os.Stat(p); err != nil {
				t.Errorf("%s: mentions %s, which does not exist", md, m[1])
			}
		}
	}
}

type jsonBlock struct {
	where string // file:line
	kind  string
	data  []byte
}

// markedBlocks extracts every JSON code block preceded by an nfsync-check
// marker.
func markedBlocks(t *testing.T, md string) []jsonBlock {
	t.Helper()
	var out []jsonBlock
	sc := bufio.NewScanner(strings.NewReader(readFile(t, md)))
	n := 0
	next := func() (string, bool) {
		if !sc.Scan() {
			return "", false
		}
		n++
		return sc.Text(), true
	}
	for {
		line, ok := next()
		if !ok {
			break
		}
		if !strings.Contains(line, "nfsync-check") {
			continue
		}
		m := markerRE.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			t.Errorf("%s:%d: malformed marker %q", md, n, line)
			continue
		}
		at := n
		switch m[1] {
		case "manifest", "agent", "project":
		default:
			t.Errorf("%s:%d: unknown marker kind %q (manifest, agent or project)", md, at, m[1])
			continue
		}
		fence, _ := next()
		if strings.TrimSpace(fence) != "```json" {
			t.Errorf("%s:%d: marker must be directly followed by a ```json fence, got %q", md, at, fence)
			continue
		}
		var buf bytes.Buffer
		closed := false
		for {
			l, ok := next()
			if !ok {
				break
			}
			if strings.TrimSpace(l) == "```" {
				closed = true
				break
			}
			buf.WriteString(l + "\n")
		}
		if !closed {
			t.Errorf("%s:%d: unterminated code block", md, at)
			continue
		}
		out = append(out, jsonBlock{where: md + ":" + strconv.Itoa(at), kind: m[1], data: buf.Bytes()})
	}
	return out
}

func testPublicKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(pub)
}

func substitute(t *testing.T, data []byte) []byte {
	s := strings.ReplaceAll(string(data), shaPlaceholder, strings.Repeat("0", 64))
	s = strings.ReplaceAll(s, keyPlaceholder, testPublicKey(t))
	return []byte(s)
}

func checkManifest(t *testing.T, where string, data []byte) {
	m, err := config.ParseManifest(substitute(t, data))
	if err != nil {
		t.Errorf("%s: manifest does not parse:\n%v", where, err)
		return
	}
	warns, err := config.ValidateManifest(m, config.ValidateOptions{Environment: m.Environment})
	if err != nil {
		t.Errorf("%s: manifest is invalid:\n%v", where, err)
	}
	for _, w := range warns {
		t.Errorf("%s: manifest warning: %s", where, w)
	}
}

func checkAgent(t *testing.T, where string, data []byte) *config.AgentConfig {
	c, err := config.ParseAgentConfig(substitute(t, data))
	if err != nil {
		t.Errorf("%s: agent config does not parse:\n%v", where, err)
		return nil
	}
	config.ApplyAgentDefaults(c)
	if err := config.ValidateAgentConfig(c); err != nil {
		t.Errorf("%s: agent config is invalid:\n%v", where, err)
		return nil
	}
	return c
}

// checkProject parses a project file and validates the manifest nfsync
// build would make from it, with placeholder list hashes (the list files
// are not part of an example).
func checkProject(t *testing.T, where string, data []byte) {
	p, err := build.ParseProject(data)
	if err != nil {
		t.Errorf("%s: project does not parse:\n%v", where, err)
		return
	}
	zero := strings.Repeat("0", 64)
	m := &config.Manifest{
		SchemaVersion: config.SchemaVersion,
		Version:       1,
		Environment:   p.Environment,
		Expires:       time.Now().Add(p.Expiry()),
		Filter:        &config.Filter{Policies: p.Policies, Lists: map[string]config.ListRef{}},
		Proxy:         p.Proxy,
	}
	for name, l := range p.Lists {
		m.Filter.Lists[name] = config.ListRef{Ref: "lists/" + name + "." + zero + ".txt", SHA256: zero, Source: l.Source}
	}
	warns, err := config.ValidateManifest(m, config.ValidateOptions{Environment: p.Environment, Now: time.Now()})
	if err != nil {
		t.Errorf("%s: project makes an invalid manifest:\n%v", where, err)
	}
	for _, w := range warns {
		t.Errorf("%s: project warning: %s", where, w)
	}
}

func TestMarkedJSONBlocks(t *testing.T) {
	count := map[string]int{}
	for _, md := range markdownFiles(t) {
		for _, b := range markedBlocks(t, md) {
			count[b.kind]++
			switch b.kind {
			case "manifest":
				checkManifest(t, b.where, b.data)
			case "agent":
				checkAgent(t, b.where, b.data)
			case "project":
				checkProject(t, b.where, b.data)
			}
		}
	}
	for _, kind := range []string{"manifest", "agent", "project"} {
		if count[kind] == 0 {
			t.Errorf("no marked %s examples found", kind)
		}
	}
	t.Logf("validated marked blocks: %v", count)
}

// TestTemplates validates every template: agent configs as agent configs,
// and each project directory with a full nfsync build (list files
// included), together with its matching agent config, with no warnings.
func TestTemplates(t *testing.T) {
	agents, err := filepath.Glob(filepath.Join(skillDir, "templates", "agent", "*.json"))
	if err != nil || len(agents) == 0 {
		t.Fatalf("no agent templates: %v", err)
	}
	byName := map[string]*config.AgentConfig{}
	for _, a := range agents {
		byName[filepath.Base(a)] = checkAgent(t, a, []byte(readFile(t, a)))
	}

	projects := map[string]string{ // project dir -> agent template it pairs with
		"filter-project": "agent-file.json",
		"proxy-project":  "agent-proxy.json",
	}
	dirs, _ := filepath.Glob(filepath.Join(skillDir, "templates", "*", build.ProjectFile))
	if len(dirs) != len(projects) {
		t.Errorf("found %d project templates, the test knows %d: update the pairing", len(dirs), len(projects))
	}
	for dir, agentName := range projects {
		path := filepath.Join(skillDir, "templates", dir)
		checkProject(t, filepath.Join(path, build.ProjectFile), []byte(readFile(t, filepath.Join(path, build.ProjectFile))))
		p, err := build.LoadProject(path)
		if err != nil {
			t.Errorf("%s: %v", path, err)
			continue
		}
		opts := build.Options{MaxChangePercent: build.DefaultMaxChangePercent}
		if a := byName[agentName]; a != nil {
			opts.SafeList, opts.AgentEnvironment = a.SafeList, a.Environment
		}
		res, err := build.Build(path, p, opts)
		if err != nil {
			t.Errorf("%s: nfsync build fails:\n%v", path, err)
			continue
		}
		for _, w := range res.Warnings {
			t.Errorf("%s: build warning: %s", path, w)
		}
		if a := byName[agentName]; a != nil && a.Mode == config.ModeProxy && res.Manifest.Proxy == nil {
			t.Errorf("%s: paired with a proxy-mode agent but has no proxy stanza", path)
		}
	}
}
