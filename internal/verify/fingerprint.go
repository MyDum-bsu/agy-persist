package verify

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"agy-persistent/internal/safety"
)

const (
	maxGitBytes             = 4 << 20
	maxFingerprintFileBytes = 10 << 20
	maxFingerprintEntries   = 20_000
)

var (
	errNestedRepo = errors.New("nested .git repository")
	errGitLimit   = errors.New("git output limit exceeded")
)

// FingerprintReport is auxiliary evidence only. Incomplete observations never
// expose a partial digest that a caller might accidentally reuse.
type FingerprintReport struct {
	WorkspaceFP   string `json:"workspace_fp"`
	Complete      bool   `json:"complete"`
	HasNestedRepo bool   `json:"has_nested_repo"`
	Err           error  `json:"-"`
}

func WorkspaceFingerprint(cwd string) (string, error) {
	return WorkspaceFingerprintWithDeliverables(cwd, nil)
}

func WorkspaceFingerprintWithDeliverables(cwd string, deliverables []string) (string, error) {
	return WorkspaceFingerprintWithDeliverablesContext(context.Background(), cwd, deliverables)
}

func WorkspaceFingerprintWithDeliverablesContext(ctx context.Context, cwd string, deliverables []string) (string, error) {
	report := ComputeFingerprint(ctx, cwd, deliverables)
	return report.WorkspaceFP, report.Err
}

func ComputeFingerprint(ctx context.Context, cwd string, deliverables []string) FingerprintReport {
	if ctx == nil {
		ctx = context.Background()
	}
	fp, err := fingerprint(ctx, cwd, deliverables)
	if err != nil {
		return FingerprintReport{Err: err, HasNestedRepo: errors.Is(err, errNestedRepo)}
	}
	return FingerprintReport{WorkspaceFP: fp, Complete: true}
}

func fingerprint(ctx context.Context, cwd string, deliverables []string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if len(deliverables) > maxFingerprintEntries {
		return "", errEntryLimit
	}
	if err := ValidateDeliverables(deliverables); err != nil {
		return "", err
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", err
	}
	root, err := os.OpenRoot(absCwd)
	if err != nil {
		return "", err
	}
	defer root.Close()
	w := newTreeReader(ctx, root, maxFingerprintEntries)
	w.auxiliary = true
	h := sha256.New()
	git := gitProbe{cwd: absCwd, remaining: maxGitBytes}
	dirty, err := git.hash(ctx, h)
	if err != nil {
		return "", err
	}
	wanted := make(map[string]bool, len(deliverables))
	for _, rel := range deliverables {
		wanted[filepath.Clean(rel)] = true
	}
	if err := w.scanWorkspace(h, ".", dirty, wanted); err != nil {
		return "", err
	}
	// Paths under a directory alias, or missing on disk, may not have
	// appeared in the non-following workspace enumeration.
	var remaining []string
	for rel := range wanted {
		remaining = append(remaining, rel)
	}
	sort.Strings(remaining)
	for _, rel := range remaining {
		if err := w.claim(1); err != nil {
			return "", err
		}
		sum, _, err := w.digest(rel)
		if errors.Is(err, os.ErrNotExist) {
			fmt.Fprintf(h, "missing\x00%s\x00", rel)
			continue
		}
		if err != nil {
			return "", err
		}
		fmt.Fprintf(h, "artifact\x00%s\x00%x\n", rel, sum)
	}
	for rel, allowMissing := range dirty {
		if !allowMissing {
			// A named artifact directory may already have covered this
			// dirty path. Do not silently accept vanished, non-deleted files.
			if err := ctx.Err(); err != nil {
				return "", err
			}
			if _, err := root.Lstat(rel); err != nil {
				return "", err
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Walk even clean/ignored directories to detect nested repositories. In Git
// workspaces only dirty files and declared artifacts need their content read.
func (w *treeReader) scanWorkspace(h hash.Hash, dir string, dirty, wanted map[string]bool) error {
	f, err := w.root.OpenFile(dir, rootedReadFlags, 0)
	if err != nil {
		return err
	}
	names, err := w.names(f)
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	for _, name := range names {
		if err := w.ctx.Err(); err != nil {
			return err
		}
		if name == ".git" {
			if dir != "." {
				return errNestedRepo
			}
			if dirty == nil {
				return errors.New("git metadata present but worktree unavailable")
			}
			continue
		}
		rel := filepath.Join(dir, name)
		info, err := w.root.Lstat(rel)
		if err != nil {
			return err
		}
		_, changed := dirty[rel]
		delete(dirty, rel)
		if wanted[rel] {
			delete(wanted, rel)
			sum, _, err := w.digest(rel)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "artifact\x00%s\x00%x\n", rel, sum)
			continue
		}
		if info.IsDir() {
			if dirty == nil {
				fmt.Fprintf(h, "dir\x00%s\x00%d\n", rel, info.Mode())
			}
			if err := w.scanWorkspace(h, rel, dirty, wanted); err != nil {
				return err
			}
			continue
		}
		if dirty != nil && !changed {
			continue
		}
		fmt.Fprintf(h, "path\x00%s\x00%d\n", rel, info.Mode())
		if info.Mode()&os.ModeSymlink != 0 {
			target, err := w.root.Readlink(rel)
			if err != nil {
				return err
			}
			fmt.Fprintf(h, "link\x00%s\x00", target)
		} else if info.Mode().IsRegular() {
			sum, _, err := w.digest(rel)
			if err != nil {
				return err
			}
			h.Write(sum)
		} else {
			return errSpecial
		}
	}
	return nil
}

// A single stdout budget covers all probes. Cancel the entire probe at the
// first excess write rather than waiting for Git to finish producing a diff.
type gitProbe struct {
	cwd       string
	remaining int
}

type gitWriter struct {
	probe   *gitProbe
	dst     io.Writer
	cancel  context.CancelFunc
	limited bool
}

func (w *gitWriter) Write(p []byte) (int, error) {
	if len(p) > w.probe.remaining {
		w.limited = true
		w.cancel()
		return 0, errGitLimit
	}
	w.probe.remaining -= len(p)
	return w.dst.Write(p)
}

func (g *gitProbe) run(ctx context.Context, dst io.Writer, args ...string) error {
	probeCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(probeCtx, "git", append([]string{"-C", g.cwd}, args...)...)
	cmd.Env = safety.SanitizeVerifierEnv(cmd.Environ(), nil)
	configureDetachedGroup(cmd)
	cmd.WaitDelay = 500 * time.Millisecond
	out := &gitWriter{probe: g, dst: dst, cancel: cancel}
	cmd.Stdout = out
	err := cmd.Run()
	if out.limited {
		return errGitLimit
	}
	if probeCtx.Err() != nil {
		return probeCtx.Err()
	}
	return err
}

func exitStatus(err error, code int) bool {
	var ee *exec.ExitError
	return errors.As(err, &ee) && ee.ExitCode() == code
}

// A nil dirty map means a non-Git directory. Status is the only potentially
// large probe that needs parsing; binary diffs stream directly into SHA-256.
func (g *gitProbe) hash(ctx context.Context, h hash.Hash) (map[string]bool, error) {
	var repo, head, status bytes.Buffer
	err := g.run(ctx, &repo, "rev-parse", "--is-inside-work-tree", "--show-prefix")
	if errors.Is(err, exec.ErrNotFound) || exitStatus(err, 128) || err == nil && !strings.HasPrefix(repo.String(), "true\n") {
		h.Write([]byte("non-git\x00"))
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	prefix := strings.TrimSuffix(strings.TrimPrefix(repo.String(), "true\n"), "\n")
	if err := g.run(ctx, &head, "rev-parse", "--verify", "-q", "HEAD"); err != nil {
		if !exitStatus(err, 1) {
			return nil, err
		}
		head.WriteString("UNBORN")
	}
	if err := g.run(ctx, &status, "status", "--porcelain=v1", "-z", "-uall", "--", "."); err != nil {
		return nil, err
	}
	paths, err := parsePorcelainZ(ctx, status.Bytes(), prefix)
	if err != nil {
		return nil, err
	}
	fmt.Fprintf(h, "HEAD\x00%s\x00STATUS\x00%x\n", head.Bytes(), sha256.Sum256(status.Bytes()))
	for _, cached := range []bool{false, true} {
		args := []string{"diff", "--binary", "--no-ext-diff", "--no-textconv"}
		if cached {
			args = append(args, "--cached")
		}
		diff := sha256.New()
		if err := g.run(ctx, diff, append(args, "--", ".")...); err != nil {
			return nil, err
		}
		h.Write(diff.Sum(nil))
	}
	return paths, nil
}

// Parse porcelain v1 -z without unquoting or splitting embedded newlines.
func parsePorcelainZ(ctx context.Context, data []byte, prefix string) (map[string]bool, error) {
	out := make(map[string]bool)
	for len(data) > 0 {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		entry, rest, ok := bytes.Cut(data, []byte{0})
		if !ok || len(entry) < 4 || entry[2] != ' ' {
			return nil, errors.New("malformed git status")
		}
		path, ok := strings.CutPrefix(string(entry[3:]), prefix)
		if !ok || !filepath.IsLocal(path) {
			return nil, errors.New("git status outside workspace")
		}
		rel := filepath.Clean(filepath.FromSlash(path))
		out[rel] = entry[0] == 'D' || entry[1] == 'D'
		if len(out) > maxFingerprintEntries {
			return nil, errEntryLimit
		}
		data = rest
		if bytes.ContainsAny(entry[:2], "RC") {
			// The old name is included in the raw status hash and may no
			// longer exist. Only the destination requires a content read.
			_, data, ok = bytes.Cut(data, []byte{0})
			if !ok {
				return nil, errors.New("malformed git rename")
			}
		}
	}
	return out, nil
}
