package proof

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The documentation is checked like code: a link that leads nowhere, a
// figure that no longer matches its source, or a Go version stated three
// ways is a failed build, not something a reader finds.

const repoRoot = "../.."

var (
	mdLink   = regexp.MustCompile(`\]\(([^)\s]+)\)`)
	htmlLink = regexp.MustCompile(`(?:src|href)="([^"]+)"`)
	fence    = regexp.MustCompile("(?s)```.*?```")
	inline   = regexp.MustCompile("`[^`\n]*`")
	heading  = regexp.MustCompile(`(?m)^#{1,6}\s+(.+?)\s*$`)
	notSlug  = regexp.MustCompile(`[^\p{L}\p{N} _-]`)
	mdTarget = regexp.MustCompile(`\[([^\]]*)\]\([^)]*\)`)
)

func markdownFiles(t *testing.T) []string {
	t.Helper()
	var files []string
	err := filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == ".git" || d.Name() == "node_modules" || d.Name() == ".terraform") {
			return filepath.SkipDir
		}
		if !d.IsDir() && strings.HasSuffix(path, ".md") {
			files = append(files, path)
		}
		return nil
	})
	if err != nil || len(files) < 10 {
		t.Fatalf("found %d Markdown files: %v", len(files), err)
	}
	return files
}

// anchors lists the fragment each heading in a Markdown file is given by
// the site that renders it.
func anchors(text string) map[string]bool {
	seen := map[string]int{}
	out := map[string]bool{}
	for _, m := range heading.FindAllStringSubmatch(fence.ReplaceAllString(text, ""), -1) {
		h := mdTarget.ReplaceAllString(m[1], "$1")
		h = strings.NewReplacer("`", "", "*", "").Replace(h)
		slug := strings.ReplaceAll(notSlug.ReplaceAllString(strings.ToLower(h), ""), " ", "-")
		if n := seen[slug]; n > 0 {
			out[slug+"-"+string(rune('0'+n))] = true
		}
		seen[slug]++
		out[slug] = true
	}
	return out
}

func TestEveryLinkInTheDocsLeadsSomewhere(t *testing.T) {
	checked := 0
	for _, file := range markdownFiles(t) {
		raw, err := os.ReadFile(file)
		if err != nil {
			t.Fatal(err)
		}
		// Links shown as examples inside code are not links.
		text := inline.ReplaceAllString(fence.ReplaceAllString(string(raw), ""), "")
		var targets []string
		for _, m := range mdLink.FindAllStringSubmatch(text, -1) {
			targets = append(targets, m[1])
		}
		for _, m := range htmlLink.FindAllStringSubmatch(text, -1) {
			targets = append(targets, m[1])
		}
		for _, target := range targets {
			if strings.Contains(target, "://") || strings.HasPrefix(target, "mailto:") {
				continue
			}
			path, frag, _ := strings.Cut(target, "#")
			dest := file
			if path != "" {
				dest = filepath.Join(filepath.Dir(file), path)
			}
			info, err := os.Stat(dest)
			if err != nil {
				t.Errorf("%s links to %s, which does not exist", file, target)
				continue
			}
			checked++
			if frag == "" || info.IsDir() || !strings.HasSuffix(dest, ".md") {
				continue
			}
			body, err := os.ReadFile(dest)
			if err != nil {
				t.Fatal(err)
			}
			if !anchors(string(body))[frag] {
				t.Errorf("%s links to %s, and %s has no heading that makes #%s", file, target, dest, frag)
			}
		}
	}
	if checked < 50 {
		t.Fatalf("only %d links were checked; the test is not reading the docs", checked)
	}
}

// Each demo recording is made from a tape, and every tape sources one setup
// script. The hash of each is recorded when the tapes are recorded, so a tape
// edited without recording again is caught here.
func TestEveryDemoWasRecordedFromItsTape(t *testing.T) {
	recorded := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs/assets/demo-sources.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			recorded[f[1]] = f[0]
		}
	}
	tapes, _ := filepath.Glob(filepath.Join(repoRoot, "docs/demo/*.tape"))
	sources := append([]string{filepath.Join(repoRoot, "docs/demo/setup.sh")}, tapes...)
	if len(tapes) == 0 || len(sources) != len(recorded) {
		t.Fatalf("%d demo sources, %d recorded hashes", len(sources), len(recorded))
	}
	page, err := os.ReadFile(filepath.Join(repoRoot, "docs/demo.md"))
	if err != nil {
		t.Fatal(err)
	}
	for _, src := range sources {
		name := filepath.Base(src)
		body, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if recorded[name] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s changed since the demos were recorded: run docs/demo/record.sh and commit the recordings and docs/assets/demo-sources.sha256", name)
		}
		if !strings.HasSuffix(name, ".tape") {
			continue
		}
		gif := "demo-" + strings.TrimSuffix(name, ".tape") + ".gif"
		if _, err := os.Stat(filepath.Join(repoRoot, "docs/assets", gif)); err != nil {
			t.Errorf("%s has no recording at docs/assets/%s", name, gif)
		}
		if !strings.Contains(string(body), "Output docs/assets/"+gif) {
			t.Errorf("%s does not write docs/assets/%s", name, gif)
		}
		if !strings.Contains(string(page), "(assets/"+gif+")") {
			t.Errorf("docs/demo.md does not show %s", gif)
		}
	}
}

// Each figure is an image rendered from a source file. The hash of the
// source it was rendered from is recorded beside it, so a source edited
// without rendering again is caught here.
func TestEveryFigureWasRenderedFromItsSource(t *testing.T) {
	recorded := map[string]string{}
	raw, err := os.ReadFile(filepath.Join(repoRoot, "docs/assets/diagram-sources.sha256"))
	if err != nil {
		t.Fatal(err)
	}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if f := strings.Fields(line); len(f) == 2 {
			recorded[f[1]] = f[0]
		}
	}
	sources, _ := filepath.Glob(filepath.Join(repoRoot, "docs/diagrams/*.mmd"))
	if len(sources) == 0 || len(sources) != len(recorded) {
		t.Fatalf("%d diagram sources, %d recorded hashes", len(sources), len(recorded))
	}
	for _, src := range sources {
		name := filepath.Base(src)
		body, err := os.ReadFile(src)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(body)
		if recorded[name] != hex.EncodeToString(sum[:]) {
			t.Errorf("%s changed since its image was rendered: run scripts/render-diagrams.py and commit the image and docs/assets/diagram-sources.sha256", name)
		}
		png := filepath.Join(repoRoot, "docs/assets", strings.TrimSuffix(name, ".mmd")+".png")
		if _, err := os.Stat(png); err != nil {
			t.Errorf("%s has no rendered image at %s", name, png)
		}
	}
}

// The Go version is stated in go.mod, in the builder image of every
// Dockerfile and in the README. They say the same thing.
func TestTheGoVersionIsStatedOnce(t *testing.T) {
	mod, err := os.ReadFile(filepath.Join(repoRoot, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	m := regexp.MustCompile(`(?m)^go (\d+\.\d+)`).FindSubmatch(mod)
	if m == nil {
		t.Fatal("go.mod names no Go version")
	}
	want := string(m[1])
	readme, _ := os.ReadFile(filepath.Join(repoRoot, "README.md"))
	if r := regexp.MustCompile(`Go (\d+\.\d+) or later`).FindSubmatch(readme); r == nil || string(r[1]) != want {
		t.Errorf("README does not say Go %s or later", want)
	}
	images := 0
	_ = filepath.WalkDir(repoRoot, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasPrefix(d.Name(), "Dockerfile") {
			if d != nil && d.IsDir() && d.Name() == ".git" {
				return filepath.SkipDir
			}
			return nil
		}
		body, _ := os.ReadFile(path)
		for _, g := range regexp.MustCompile(`golang:(\d+\.\d+)`).FindAllSubmatch(body, -1) {
			images++
			if string(g[1]) != want {
				t.Errorf("%s builds with Go %s; go.mod says %s", path, g[1], want)
			}
		}
		return nil
	})
	if images == 0 {
		t.Fatal("no Dockerfile names a Go builder image")
	}
}
