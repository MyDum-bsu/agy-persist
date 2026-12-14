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
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"
)

const (
	defaultTimeout   = 120 * time.Second
	maxCapturedBytes = 1 << 20 // 1 MiB bounded capture
	maxTailLines     = 40
	maxTailBytes     = 3072
)

// Options configures a mechanical verification check.
type Options struct {
	Cwd            string
	VerifyCmd      string
	Deliverables   []string
	Timeout        time.Duration
	WorkspaceFP    string // Optional precomputed fingerprint.
	OnProcessStart func(pid, pgid int) error
}

// Result captures the deterministic outcome of mechanical verification.
type Result struct {
	Passed              bool          `json:"passed"`
	ExitCode            int           `json:"exit_code"`
	TimedOut            bool          `json:"timed_out"`
	MissingDeliverables []string      `json:"missing_deliverables,omitempty"`
	EmptyDeliverables   []string      `json:"empty_deliverables,omitempty"`
	Output              string        `json:"-"`
	Tail                string        `json:"tail"`
	NormalizedTail      string        `json:"normalized_tail"`
	ErrorHash           string        `json:"error_hash"`
	WorkspaceFP         string        `json:"workspace_fp"`
	Summary             string        `json:"summary"`
	Duration            time.Duration `json:"duration"`
	Cached              bool          `json:"cached,omitempty"`
	RegisterErr         error         `json:"-"`
}

// ValidateDeliverables rejects empty/whitespace, absolute, NUL-containing, or lexically escaping paths.
func ValidateDeliverables(deliverables []string) error {
	for _, raw := range deliverables {
		if strings.TrimSpace(raw) == "" {
			return errors.New("deliverable path cannot be empty or whitespace")
		}
		if raw != strings.TrimSpace(raw) {
			return fmt.Errorf("deliverable path %q has leading or trailing whitespace", raw)
		}
		if strings.ContainsRune(raw, '\x00') {
			return fmt.Errorf("deliverable path %q contains NUL byte", raw)
		}
		if filepath.IsAbs(raw) || strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, `\`) {
			return fmt.Errorf("deliverable path %q must be relative to workspace", raw)
		}
		clean := filepath.Clean(raw)
		if clean == "." || clean == ".." || strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
			return fmt.Errorf("deliverable path %q escapes workspace", raw)
		}
		// Reject any embedded ".." segments even if normalized inside cwd.
		for _, seg := range strings.Split(filepath.ToSlash(raw), "/") {
			if seg == ".." {
				return fmt.Errorf("deliverable path %q must not contain '..' segments", raw)
			}
		}
	}
	return nil
}

// WorkspaceFingerprint computes a deterministic SHA-256 fingerprint of cwd.
// In git repositories it hashes HEAD, NUL-separated git status, binary staged/unstaged diffs,
// and full content SHA-256 of modified/untracked files.
// Outside git repositories it walks all files deterministically and streams SHA-256 hashes.
func WorkspaceFingerprint(cwd string) (string, error) {
	return WorkspaceFingerprintWithDeliverablesContext(context.Background(), cwd, nil)
}

// WorkspaceFingerprintWithDeliverables computes WorkspaceFingerprint plus rooted metadata and
// recursive content hashes of configured deliverables (catching changes to gitignored deliverable artifacts).
func WorkspaceFingerprintWithDeliverables(cwd string, deliverables []string) (string, error) {
	return WorkspaceFingerprintWithDeliverablesContext(context.Background(), cwd, deliverables)
}

// WorkspaceFingerprintWithDeliverablesContext computes WorkspaceFingerprintWithDeliverables
// while honoring ctx cancellation and deadlines across git probes and directory walks.
func WorkspaceFingerprintWithDeliverablesContext(ctx context.Context, cwd string, deliverables []string) (string, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("abs cwd: %w", err)
	}
	var baseFP string
	gitRepo, err := isGitRepo(ctx, absCwd)
	if err != nil {
		return "", err
	}
	if gitRepo {
		baseFP, err = gitFingerprint(ctx, absCwd)
	} else {
		baseFP, err = nonGitFingerprint(ctx, absCwd)
	}
	if err != nil {
		return "", err
	}

	if len(deliverables) == 0 {
		return baseFP, nil
	}

	h := sha256.New()
	_, _ = fmt.Fprintf(h, "==BASE==\n%s\n==DELIVERABLES==\n", baseFP)

	sorted := make([]string, len(deliverables))
	copy(sorted, deliverables)
	sort.Strings(sorted)

	root, err := os.OpenRoot(absCwd)
	if err != nil {
		return "", fmt.Errorf("open root for deliverable fingerprint: %w", err)
	}
	defer root.Close()

	for _, rel := range sorted {
		if err := hashRootedDeliverable(ctx, h, root, rel); err != nil {
			return "", err
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func isGitRepo(parentCtx context.Context, cwd string) (bool, error) {
	ctx, cancel := context.WithTimeout(parentCtx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", cwd, "rev-parse", "--is-inside-work-tree")
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) && exitErr.ExitCode() == 128 {
			// Standard git exit code when not inside a git work tree.
			return false, nil
		}
		if errors.Is(err, exec.ErrNotFound) {
			return false, nil
		}
		return false, fmt.Errorf("git rev-parse --is-inside-work-tree: %w", err)
	}
	return strings.TrimSpace(string(out)) == "true", nil
}

func runGitQuiet(parentCtx context.Context, cwd string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parentCtx, 15*time.Second)
	defer cancel()
	full := append([]string{"-C", cwd}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process != nil {
			return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
		}
		return nil
	}
	cmd.WaitDelay = 500 * time.Millisecond
	out, err := cmd.Output()
	if err != nil && ctx.Err() != nil {
		return nil, ctx.Err()
	}
	return out, err
}

type statusPath struct {
	rel          string
	allowMissing bool
}

// parsePorcelainZ parses `git status --porcelain=v1 -uall -z` NUL-separated output
// without C-quoting corruption.
func parsePorcelainZ(data []byte) []statusPath {
	seen := make(map[string]statusPath)
	i := 0
	for i < len(data) {
		end := bytes.IndexByte(data[i:], 0)
		if end < 0 {
			break
		}
		entry := data[i : i+end]
		i += end + 1
		if len(entry) < 4 {
			continue
		}
		x := entry[0]
		y := entry[1]
		path1 := string(entry[3:])
		allowDel := x == 'D' || y == 'D'
		if path1 != "" {
			prev, ok := seen[path1]
			seen[path1] = statusPath{rel: path1, allowMissing: allowDel || (ok && prev.allowMissing)}
		}
		// Rename/Copy records emit an additional NUL-terminated original path.
		if x == 'R' || x == 'C' || y == 'R' || y == 'C' {
			end2 := bytes.IndexByte(data[i:], 0)
			if end2 < 0 {
				break
			}
			path2 := string(data[i : i+end2])
			i += end2 + 1
			if path2 != "" {
				seen[path2] = statusPath{rel: path2, allowMissing: true}
			}
		}
	}
	out := make([]statusPath, 0, len(seen))
	for _, sp := range seen {
		out = append(out, sp)
	}
	sort.Slice(out, func(a, b int) bool { return out[a].rel < out[b].rel })
	return out
}

func gitFingerprint(ctx context.Context, cwd string) (string, error) {
	h := sha256.New()
	writeSection := func(name string, data []byte) {
		_, _ = fmt.Fprintf(h, "==%s==\n", name)
		_, _ = h.Write(data)
		_, _ = h.Write([]byte("\n"))
	}

	head, headErr := runGitQuiet(ctx, cwd, "rev-parse", "--verify", "-q", "HEAD")
	if headErr != nil {
		var exitErr *exec.ExitError
		if ctx.Err() == nil && errors.As(headErr, &exitErr) && exitErr.ExitCode() == 1 {
			head = []byte("UNBORN")
		} else {
			return "", fmt.Errorf("git rev-parse HEAD: %w", headErr)
		}
	}
	writeSection("HEAD", bytes.TrimSpace(head))

	statusRaw, err := runGitQuiet(ctx, cwd, "status", "--porcelain=v1", "-uall", "-z")
	if err != nil {
		return "", fmt.Errorf("git status: %w", err)
	}
	writeSection("STATUS_Z", statusRaw)

	diffUnstaged, err := runGitQuiet(ctx, cwd, "diff", "--binary")
	if err != nil {
		return "", fmt.Errorf("git diff --binary: %w", err)
	}
	writeSection("DIFF_BIN", diffUnstaged)

	diffCached, err := runGitQuiet(ctx, cwd, "diff", "--cached", "--binary")
	if err != nil {
		return "", fmt.Errorf("git diff --cached --binary: %w", err)
	}
	writeSection("DIFF_CACHED_BIN", diffCached)

	dirtyPaths := parsePorcelainZ(statusRaw)
	_, _ = fmt.Fprintln(h, "==DIRTY_CONTENT==")
	for _, sp := range dirtyPaths {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := hashFileEntry(h, cwd, sp.rel, sp.allowMissing); err != nil {
			return "", fmt.Errorf("hash dirty path %q: %w", sp.rel, err)
		}
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func nonGitFingerprint(ctx context.Context, cwd string) (string, error) {
	var paths []string
	err := filepath.WalkDir(cwd, func(path string, d fs.DirEntry, walkErr error) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if walkErr != nil {
			return walkErr
		}
		rel, err := filepath.Rel(cwd, path)
		if err != nil {
			return err
		}
		if rel == "." {
			return nil
		}
		if d.IsDir() && d.Name() == ".git" {
			return filepath.SkipDir
		}
		paths = append(paths, filepath.ToSlash(rel))
		return nil
	})
	if err != nil {
		return "", fmt.Errorf("walk non-git dir: %w", err)
	}
	sort.Strings(paths)

	h := sha256.New()
	_, _ = fmt.Fprintln(h, "==NONGIT==")
	for _, rel := range paths {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		if err := hashFileEntry(h, cwd, rel, false); err != nil {
			return "", fmt.Errorf("hash non-git path %q: %w", rel, err)
		}
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileEntry(h hash.Hash, cwd, rel string, allowMissing bool) error {
	full := filepath.Join(cwd, filepath.FromSlash(rel))
	info, err := os.Lstat(full)
	if err != nil {
		if os.IsNotExist(err) && allowMissing {
			_, _ = fmt.Fprintf(h, "%s|MISSING\n", rel)
			return nil
		}
		return err
	}
	_, _ = fmt.Fprintf(h, "%s|%s|%d\n", rel, info.Mode().String(), info.Size())
	if info.Mode()&os.ModeSymlink != 0 {
		target, err := os.Readlink(full)
		if err != nil {
			return err
		}
		_, _ = fmt.Fprintf(h, "  symlink=%s\n", target)
		return nil
	}
	if info.Mode().IsRegular() {
		f, err := os.Open(full)
		if err != nil {
			return err
		}
		fh := sha256.New()
		_, copyErr := io.Copy(fh, f)
		closeErr := f.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		_, _ = fmt.Fprintf(h, "  sha256=%x\n", fh.Sum(nil))
	}
	return nil
}

func hashRootedRegularFile(h hash.Hash, root *os.Root, rel string) error {
	f, err := root.Open(rel)
	if err != nil {
		return err
	}
	fh := sha256.New()
	_, copyErr := io.Copy(fh, f)
	closeErr := f.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	_, _ = fmt.Fprintf(h, "  sha256=%x\n", fh.Sum(nil))
	return nil
}

func hashRootedDirRecursive(ctx context.Context, h hash.Hash, root *os.Root, dirRel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	info, err := root.Lstat(dirRel)
	if err != nil {
		return err
	}
	_, _ = fmt.Fprintf(h, "D|%s|%s\n", filepath.ToSlash(dirRel), info.Mode().String())

	f, err := root.Open(dirRel)
	if err != nil {
		return err
	}
	entries, readErr := f.ReadDir(-1)
	_ = f.Close()
	if readErr != nil {
		return readErr
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })

	for _, e := range entries {
		if err := ctx.Err(); err != nil {
			return err
		}
		childRel := filepath.Join(dirRel, e.Name())
		cinfo, lerr := root.Lstat(childRel)
		if lerr != nil {
			return lerr
		}
		if cinfo.Mode()&os.ModeSymlink != 0 {
			target, rerr := root.Readlink(childRel)
			if rerr != nil {
				return rerr
			}
			_, _ = fmt.Fprintf(h, "L|%s|%s\n", filepath.ToSlash(childRel), target)
			// Hash target content if it resolves to a regular file inside root (avoiding dir symlink cycles).
			if sinfo, serr := root.Stat(childRel); serr == nil && sinfo.Mode().IsRegular() {
				_, _ = fmt.Fprintf(h, "  target|%s|%d\n", sinfo.Mode().String(), sinfo.Size())
				if err := hashRootedRegularFile(h, root, childRel); err != nil {
					return err
				}
			}
			continue
		}
		if cinfo.IsDir() {
			if err := hashRootedDirRecursive(ctx, h, root, childRel); err != nil {
				return err
			}
			continue
		}
		_, _ = fmt.Fprintf(h, "F|%s|%s|%d\n", filepath.ToSlash(childRel), cinfo.Mode().String(), cinfo.Size())
		if cinfo.Mode().IsRegular() {
			if err := hashRootedRegularFile(h, root, childRel); err != nil {
				return err
			}
		}
	}
	return nil
}

func hashRootedDeliverable(ctx context.Context, h hash.Hash, root *os.Root, rel string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := ValidateDeliverables([]string{rel}); err != nil {
		_, _ = fmt.Fprintf(h, "%s|INVALID|%s\n", rel, err.Error())
		return nil
	}
	cleanRel := filepath.Clean(rel)
	info, err := root.Stat(cleanRel)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			_, _ = fmt.Fprintf(h, "%s|MISSING\n", filepath.ToSlash(cleanRel))
			return nil
		}
		_, _ = fmt.Fprintf(h, "%s|ERR|%s\n", filepath.ToSlash(cleanRel), err.Error())
		return nil
	}
	if info.IsDir() {
		return hashRootedDirRecursive(ctx, h, root, cleanRel)
	}
	_, _ = fmt.Fprintf(h, "%s|%s|%d\n", filepath.ToSlash(cleanRel), info.Mode().String(), info.Size())
	if info.Mode().IsRegular() {
		return hashRootedRegularFile(h, root, cleanRel)
	}
	return nil
}

// CheckDeliverables checks via os.OpenRoot(cwd) that every required deliverable path stays strictly
// inside cwd, exists, and is non-empty. Empty/whitespace, absolute, ../, and escaping symlink paths
// are rejected with an error.
func CheckDeliverables(cwd string, deliverables []string) (missing []string, empty []string, err error) {
	if err := ValidateDeliverables(deliverables); err != nil {
		return nil, nil, err
	}
	if len(deliverables) == 0 {
		return nil, nil, nil
	}
	root, err := os.OpenRoot(cwd)
	if err != nil {
		return nil, nil, fmt.Errorf("open workspace root %q: %w", cwd, err)
	}
	defer root.Close()

	for _, d := range deliverables {
		info, statErr := root.Stat(d)
		if statErr != nil {
			if errors.Is(statErr, os.ErrNotExist) {
				missing = append(missing, d)
				continue
			}
			return nil, nil, fmt.Errorf("deliverable %q rejected: %w", d, statErr)
		}
		if info.IsDir() {
			f, openErr := root.Open(d)
			if openErr != nil {
				return nil, nil, fmt.Errorf("open deliverable dir %q: %w", d, openErr)
			}
			entries, readErr := f.ReadDir(1)
			_ = f.Close()
			if readErr != nil && !errors.Is(readErr, io.EOF) {
				return nil, nil, fmt.Errorf("readdir deliverable %q: %w", d, readErr)
			}
			if len(entries) == 0 {
				empty = append(empty, d)
			}
		} else if info.Size() == 0 {
			empty = append(empty, d)
		}
	}
	sort.Strings(missing)
	sort.Strings(empty)
	return missing, empty, nil
}

// Run executes opts.VerifyCmd and then checks post-command deliverables via os.OpenRoot,
// enforcing ONE single deadline covering workspace fingerprinting, verify_cmd, and deliverable checks.
// Fails closed if neither a verification command nor deliverables are configured.
func Run(ctx context.Context, opts Options) Result {
	if ctx == nil {
		ctx = context.Background()
	}
	start := time.Now()
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	hasVerifyCmd := strings.TrimSpace(opts.VerifyCmd) != ""
	hasDeliverables := len(opts.Deliverables) > 0
	if !hasVerifyCmd && !hasDeliverables {
		res := Result{
			Passed:   false,
			ExitCode: 1,
			Output:   "no verification command or deliverables configured",
			Summary:  "FAIL: no verification command or deliverables configured",
			Duration: time.Since(start),
		}
		res.Tail = extractTail(res.Output)
		res.NormalizedTail = NormalizeErrorTail(res.Tail)
		res.ErrorHash = ErrorHash("", res.ExitCode, res.NormalizedTail)
		return res
	}

	// Single unified deadline covering git/workspace fingerprinting, verify_cmd, and deliverable checks.
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	// Reject syntactically invalid deliverable entries before running fingerprinting or verify_cmd.
	if err := ValidateDeliverables(opts.Deliverables); err != nil {
		res := Result{
			ExitCode: 1,
			Output:   err.Error(),
			Summary:  fmt.Sprintf("FAIL: deliverable check error: %v", err),
			Duration: time.Since(start),
		}
		res.Tail = extractTail(res.Output)
		res.NormalizedTail = NormalizeErrorTail(res.Tail)
		res.ErrorHash = ErrorHash("", res.ExitCode, res.NormalizedTail)
		return res
	}

	fp := opts.WorkspaceFP
	if fp == "" {
		if computed, err := WorkspaceFingerprintWithDeliverablesContext(runCtx, opts.Cwd, opts.Deliverables); err == nil {
			fp = computed
		}
	}

	res := Result{
		WorkspaceFP: fp,
	}

	if runCtx.Err() != nil {
		res.Duration = time.Since(start)
		if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil {
			res.TimedOut = true
			res.ExitCode = 124
			res.Summary = fmt.Sprintf("FAIL: verification timed out after %s during workspace fingerprinting", timeout)
		} else {
			res.ExitCode = 130
			res.Summary = "FAIL: verification canceled"
		}
		res.Output = res.Summary
		res.Tail = extractTail(res.Output)
		res.NormalizedTail = NormalizeErrorTail(res.Tail)
		res.ErrorHash = ErrorHash(fp, res.ExitCode, res.NormalizedTail)
		return res
	}

	// Run verification command FIRST so deliverables are validated against the FINAL post-verify workspace state.
	cmdOutput := ""
	if hasVerifyCmd {
		exitCode, timedOut, out, regErr := runShellWithContext(runCtx, ctx, opts.Cwd, opts.VerifyCmd, opts.OnProcessStart)
		res.ExitCode = exitCode
		res.TimedOut = timedOut
		res.RegisterErr = regErr
		cmdOutput = out
		if regErr != nil {
			res.Duration = time.Since(start)
			res.Output = cmdOutput
			res.Summary = fmt.Sprintf("FAIL: verify process registration error: %v", regErr)
			res.Tail = extractTail(res.Output)
			res.NormalizedTail = NormalizeErrorTail(res.Tail)
			res.ErrorHash = ErrorHash(fp, res.ExitCode, res.NormalizedTail)
			return res
		}
	}

	// Check deliverables AFTER verify_cmd completes using os.OpenRoot.
	missing, empty, delivErr := CheckDeliverables(opts.Cwd, opts.Deliverables)
	res.Duration = time.Since(start)

	if errors.Is(runCtx.Err(), context.DeadlineExceeded) && ctx.Err() == nil && !res.TimedOut {
		res.TimedOut = true
		res.ExitCode = 124
	}

	if delivErr != nil {
		if res.ExitCode == 0 {
			res.ExitCode = 1
		}
		var combined strings.Builder
		if cmdOutput != "" {
			combined.WriteString(strings.TrimRight(cmdOutput, "\n"))
			combined.WriteString("\n")
		}
		combined.WriteString("[verify] deliverable check error: ")
		combined.WriteString(delivErr.Error())
		res.Output = combined.String()
		res.Summary = fmt.Sprintf("FAIL: deliverable check error: %v", delivErr)
		res.Tail = extractTail(res.Output)
		res.NormalizedTail = NormalizeErrorTail(res.Tail)
		res.ErrorHash = ErrorHash(fp, res.ExitCode, res.NormalizedTail)
		return res
	}
	res.MissingDeliverables = missing
	res.EmptyDeliverables = empty

	var failureParts []string
	if res.TimedOut {
		failureParts = append(failureParts, fmt.Sprintf("verify_cmd timed out after %s", timeout))
	} else if res.ExitCode != 0 {
		failureParts = append(failureParts, fmt.Sprintf("verify_cmd exited with code %d", res.ExitCode))
	}
	if len(missing) > 0 {
		failureParts = append(failureParts, "Missing deliverables: "+strings.Join(missing, ", "))
	}
	if len(empty) > 0 {
		failureParts = append(failureParts, "Empty deliverables: "+strings.Join(empty, ", "))
	}

	if len(failureParts) == 0 {
		res.Passed = true
		res.Output = cmdOutput
		res.Summary = "PASS"
		return res
	}

	res.Passed = false
	res.Summary = "FAIL: " + strings.Join(failureParts, "; ")

	var combined strings.Builder
	if cmdOutput != "" {
		combined.WriteString(strings.TrimRight(cmdOutput, "\n"))
	}
	if len(missing) > 0 || len(empty) > 0 || res.TimedOut {
		if combined.Len() > 0 {
			combined.WriteString("\n")
		}
		for _, p := range failureParts {
			combined.WriteString("[verify] ")
			combined.WriteString(p)
			combined.WriteString("\n")
		}
	}
	res.Output = combined.String()
	res.Tail = extractTail(res.Output)
	res.NormalizedTail = NormalizeErrorTail(res.Tail)
	res.ErrorHash = ErrorHash(fp, res.ExitCode, res.NormalizedTail)
	return res
}

type boundedBuffer struct {
	mu  sync.Mutex
	max int
	buf []byte
}

func newBoundedBuffer(max int) *boundedBuffer {
	return &boundedBuffer{max: max}
}

func (b *boundedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	n := len(p)
	if n >= b.max {
		b.buf = append(b.buf[:0], p[n-b.max:]...)
		return n, nil
	}
	b.buf = append(b.buf, p...)
	if len(b.buf) > b.max {
		excess := len(b.buf) - b.max
		copy(b.buf, b.buf[excess:])
		b.buf = b.buf[:b.max]
	}
	return n, nil
}

func (b *boundedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return string(b.buf)
}

func runShellWithContext(runCtx, parentCtx context.Context, cwd, command string, onStart func(pid, pgid int) error) (exitCode int, timedOut bool, output string, registerErr error) {
	if err := runCtx.Err(); err != nil {
		if errors.Is(err, context.DeadlineExceeded) && parentCtx.Err() == nil {
			return 124, true, "", nil
		}
		return 130, false, "", nil
	}

	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second

	buf := newBoundedBuffer(maxCapturedBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		return 127, false, fmt.Sprintf("failed to start verify command: %v", err), nil
	}

	pid := cmd.Process.Pid
	pgid := pid
	if onStart != nil {
		if err := onStart(pid, pgid); err != nil {
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
			_ = cmd.Wait()
			for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
				if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
					break
				}
				_ = syscall.Kill(-pgid, syscall.SIGKILL)
			}
			return 1, false, fmt.Sprintf("failed to register verify process: %v", err), err
		}
	}

	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-runCtx.Done():
		timedOut = errors.Is(runCtx.Err(), context.DeadlineExceeded) && parentCtx.Err() == nil
		// Kill entire process group so background children cannot outlive timeout or cancellation.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		waitErr = <-done
		for dl := time.Now().Add(2 * time.Second); time.Now().Before(dl); time.Sleep(20 * time.Millisecond) {
			if errors.Is(syscall.Kill(-pgid, 0), syscall.ESRCH) {
				break
			}
			_ = syscall.Kill(-pgid, syscall.SIGKILL)
		}
	}

	if timedOut {
		return 124, true, buf.String(), nil
	}
	if parentCtx.Err() != nil {
		return 130, false, buf.String(), nil
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), false, buf.String(), nil
		}
		return 1, false, buf.String() + "\n" + waitErr.Error(), nil
	}
	return 0, false, buf.String(), nil
}

var (
	ansiRE      = regexp.MustCompile(`\x1b\[[0-9;]*[a-zA-Z]`)
	isoTimeRE   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?`)
	durationRE  = regexp.MustCompile(`\b\d+(?:\.\d+)?(?:ns|us|µs|ms|s)\b`)
	hexAddrRE   = regexp.MustCompile(`\b0x[0-9a-fA-F]{6,}\b`)
	clockTimeRE = regexp.MustCompile(`\b\d{2}:\d{2}:\d{2}(?:\.\d+)?\b`)
)

func extractTail(output string) string {
	trimmed := strings.TrimSpace(output)
	if trimmed == "" {
		return ""
	}
	lines := strings.Split(trimmed, "\n")
	if len(lines) > maxTailLines {
		lines = lines[len(lines)-maxTailLines:]
	}
	joined := strings.Join(lines, "\n")
	if len(joined) > maxTailBytes {
		joined = joined[len(joined)-maxTailBytes:]
	}
	return joined
}

// NormalizeErrorTail strips volatile noise (ANSI codes, timestamps, durations, addresses)
// so identical failures hash identically across turns.
func NormalizeErrorTail(tail string) string {
	s := ansiRE.ReplaceAllString(tail, "")
	s = isoTimeRE.ReplaceAllString(s, "<TIME>")
	s = clockTimeRE.ReplaceAllString(s, "<TIME>")
	s = durationRE.ReplaceAllString(s, "<DUR>")
	s = hexAddrRE.ReplaceAllString(s, "<HEX>")

	rawLines := strings.Split(s, "\n")
	out := make([]string, 0, len(rawLines))
	for _, line := range rawLines {
		trimmed := strings.TrimRight(line, " \t\r")
		if trimmed == "" && len(out) == 0 {
			continue
		}
		out = append(out, trimmed)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}

// ErrorHash computes SHA-256(workspaceFP + "\nexit=<exitCode>\n" + normalizedTail)
// so silent failures with distinct exit codes never collide.
func ErrorHash(workspaceFP string, exitCode int, normalizedTail string) string {
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s\nexit=%d\n%s", workspaceFP, exitCode, normalizedTail)))
	return hex.EncodeToString(sum[:])
}
