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
	defaultTimeout      = 120 * time.Second
	maxCapturedBytes    = 1 << 20 // 1 MiB bounded capture
	maxUntrackedHashLen = 512 << 10
	maxTailLines        = 40
	maxTailBytes        = 3072
)

// Options configures a mechanical verification check.
type Options struct {
	Cwd          string
	VerifyCmd    string
	Deliverables []string
	Timeout      time.Duration
	WorkspaceFP  string // Optional precomputed fingerprint.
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
}

// WorkspaceFingerprint computes a deterministic SHA-256 fingerprint of cwd.
// In git repositories it hashes HEAD, git status, staged/unstaged diffs, and untracked files.
// Outside git repositories it walks files deterministically (skipping .git and .agy-persist).
func WorkspaceFingerprint(cwd string) (string, error) {
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		return "", fmt.Errorf("abs cwd: %w", err)
	}
	if isGitRepo(absCwd) {
		return gitFingerprint(absCwd)
	}
	return nonGitFingerprint(absCwd)
}

func isGitRepo(cwd string) bool {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "git", "-C", cwd, "rev-parse", "--is-inside-work-tree")
	out, err := cmd.Output()
	return err == nil && strings.TrimSpace(string(out)) == "true"
}

func runGitQuiet(cwd string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	full := append([]string{"-C", cwd}, args...)
	cmd := exec.CommandContext(ctx, "git", full...)
	return cmd.Output()
}

func gitFingerprint(cwd string) (string, error) {
	h := sha256.New()
	writeSection := func(name string, data []byte) {
		_, _ = fmt.Fprintf(h, "==%s==\n", name)
		_, _ = h.Write(data)
		_, _ = h.Write([]byte("\n"))
	}

	head, err := runGitQuiet(cwd, "rev-parse", "HEAD")
	if err != nil {
		head = []byte("UNBORN")
	}
	writeSection("HEAD", bytes.TrimSpace(head))

	status, err := runGitQuiet(cwd, "status", "--porcelain=v1", "-uall")
	if err != nil {
		return "", fmt.Errorf("git status: %w", err)
	}
	// Filter out .agy-persist/ entries if not gitignored.
	var filteredStatus []string
	for _, line := range strings.Split(string(status), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		if strings.Contains(line, ".agy-persist/") || strings.HasSuffix(strings.TrimSpace(line), ".agy-persist") {
			continue
		}
		filteredStatus = append(filteredStatus, line)
	}
	sort.Strings(filteredStatus)
	writeSection("STATUS", []byte(strings.Join(filteredStatus, "\n")))

	diffUnstaged, _ := runGitQuiet(cwd, "diff")
	writeSection("DIFF", diffUnstaged)

	diffCached, _ := runGitQuiet(cwd, "diff", "--cached")
	writeSection("DIFF_CACHED", diffCached)

	untrackedRaw, _ := runGitQuiet(cwd, "ls-files", "--others", "--exclude-standard")
	var untracked []string
	for _, line := range strings.Split(string(untrackedRaw), "\n") {
		rel := strings.TrimSpace(line)
		if rel == "" || rel == ".agy-persist" || strings.HasPrefix(rel, ".agy-persist/") {
			continue
		}
		untracked = append(untracked, rel)
	}
	sort.Strings(untracked)
	_, _ = fmt.Fprintln(h, "==UNTRACKED==")
	for _, rel := range untracked {
		hashFileEntry(h, cwd, rel)
	}

	return hex.EncodeToString(h.Sum(nil)), nil
}

func nonGitFingerprint(cwd string) (string, error) {
	var paths []string
	err := filepath.WalkDir(cwd, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, err := filepath.Rel(cwd, path)
		if err != nil || rel == "." {
			return nil
		}
		name := d.Name()
		if d.IsDir() && (name == ".git" || name == ".agy-persist") {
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
		hashFileEntry(h, cwd, rel)
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

func hashFileEntry(h hash.Hash, cwd, rel string) {
	full := filepath.Join(cwd, filepath.FromSlash(rel))
	info, err := os.Lstat(full)
	if err != nil {
		_, _ = fmt.Fprintf(h, "%s|MISSING\n", rel)
		return
	}
	_, _ = fmt.Fprintf(h, "%s|%s|%d|%d\n", rel, info.Mode().String(), info.Size(), info.ModTime().UnixNano())
	if info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= maxUntrackedHashLen {
		if data, err := os.ReadFile(full); err == nil {
			sum := sha256.Sum256(data)
			_, _ = fmt.Fprintf(h, "  sha256=%x\n", sum)
		}
	}
}

// CheckDeliverables checks that every required deliverable path exists and is non-empty.
func CheckDeliverables(cwd string, deliverables []string) (missing []string, empty []string, err error) {
	for _, raw := range deliverables {
		d := strings.TrimSpace(raw)
		if d == "" {
			continue
		}
		full := d
		if !filepath.IsAbs(full) {
			full = filepath.Join(cwd, d)
		}
		info, statErr := os.Stat(full)
		if statErr != nil {
			if os.IsNotExist(statErr) {
				missing = append(missing, d)
				continue
			}
			return nil, nil, fmt.Errorf("stat deliverable %q: %w", d, statErr)
		}
		if info.IsDir() {
			entries, readErr := os.ReadDir(full)
			if readErr != nil {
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

// Run executes deliverable checks and opts.VerifyCmd with process-group kill on timeout.
func Run(ctx context.Context, opts Options) Result {
	start := time.Now()
	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}

	fp := opts.WorkspaceFP
	if fp == "" {
		if computed, err := WorkspaceFingerprint(opts.Cwd); err == nil {
			fp = computed
		}
	}

	res := Result{
		WorkspaceFP: fp,
	}

	missing, empty, delivErr := CheckDeliverables(opts.Cwd, opts.Deliverables)
	if delivErr != nil {
		res.ExitCode = 1
		res.Output = delivErr.Error()
		res.Summary = fmt.Sprintf("FAIL: deliverable check error: %v", delivErr)
		res.Tail = extractTail(res.Output)
		res.NormalizedTail = NormalizeErrorTail(res.Tail)
		res.ErrorHash = ErrorHash(fp, res.NormalizedTail)
		res.Duration = time.Since(start)
		return res
	}
	res.MissingDeliverables = missing
	res.EmptyDeliverables = empty

	cmdOutput := ""
	if strings.TrimSpace(opts.VerifyCmd) != "" {
		exitCode, timedOut, out := runShellWithTimeout(ctx, opts.Cwd, opts.VerifyCmd, timeout)
		res.ExitCode = exitCode
		res.TimedOut = timedOut
		cmdOutput = out
	}

	res.Duration = time.Since(start)

	var failureParts []string
	if len(missing) > 0 {
		failureParts = append(failureParts, "Missing deliverables: "+strings.Join(missing, ", "))
	}
	if len(empty) > 0 {
		failureParts = append(failureParts, "Empty deliverables: "+strings.Join(empty, ", "))
	}
	if res.TimedOut {
		failureParts = append(failureParts, fmt.Sprintf("verify_cmd timed out after %s", timeout))
	} else if res.ExitCode != 0 {
		failureParts = append(failureParts, fmt.Sprintf("verify_cmd exited with code %d", res.ExitCode))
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
	res.ErrorHash = ErrorHash(fp, res.NormalizedTail)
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

func runShellWithTimeout(ctx context.Context, cwd, command string, timeout time.Duration) (exitCode int, timedOut bool, output string) {
	tctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.Command("sh", "-c", command)
	cmd.Dir = cwd
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 2 * time.Second

	buf := newBoundedBuffer(maxCapturedBytes)
	cmd.Stdout = buf
	cmd.Stderr = buf

	if err := cmd.Start(); err != nil {
		return 127, false, fmt.Sprintf("failed to start verify command: %v", err)
	}

	pgid := cmd.Process.Pid
	done := make(chan error, 1)
	go func() {
		done <- cmd.Wait()
	}()

	var waitErr error
	select {
	case waitErr = <-done:
	case <-tctx.Done():
		timedOut = errors.Is(tctx.Err(), context.DeadlineExceeded)
		// Kill entire process group so background children cannot outlive timeout.
		_ = syscall.Kill(-pgid, syscall.SIGKILL)
		waitErr = <-done
	}

	if timedOut {
		return 124, true, buf.String()
	}
	if ctx.Err() != nil {
		return 130, false, buf.String()
	}
	if waitErr != nil {
		var exitErr *exec.ExitError
		if errors.As(waitErr, &exitErr) {
			return exitErr.ExitCode(), false, buf.String()
		}
		return 1, false, buf.String() + "\n" + waitErr.Error()
	}
	return 0, false, buf.String()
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

// ErrorHash computes SHA-256(workspaceFP + "\n" + normalizedTail).
func ErrorHash(workspaceFP, normalizedTail string) string {
	sum := sha256.Sum256([]byte(workspaceFP + "\n" + normalizedTail))
	return hex.EncodeToString(sum[:])
}

// DiscardReader is a helper unused externally; kept internal if needed.
var _ = io.Discard
