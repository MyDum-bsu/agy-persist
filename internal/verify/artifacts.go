package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const maxArtifactEntries = 100_000

var (
	errEntryLimit = errors.New("entry limit exceeded")
	errFileLimit  = errors.New("file byte limit exceeded")
	errCycle      = errors.New("directory cycle")
	errSpecial    = errors.New("not a regular file or directory")
	errDangling   = errors.New("dangling symlink")
	errEscape     = errors.New("symlink escapes workspace")
)

// ArtifactIssue classifies a rejected path, retaining the underlying error for
// callers that need to distinguish cancellation from a mechanical failure.
type ArtifactIssue struct {
	Path string `json:"path"`
	Kind string `json:"kind"`
	Err  error  `json:"-"`
}

func (i ArtifactIssue) Error() string {
	return fmt.Sprintf("deliverable %q (%s): %v", i.Path, i.Kind, i.Err)
}

func (i ArtifactIssue) Unwrap() error { return i.Err }

type ArtifactReport struct {
	Passed              bool              `json:"passed"`
	ArtifactDigests     map[string]string `json:"artifact_digests,omitempty"`
	Issues              []ArtifactIssue   `json:"issues,omitempty"`
	MissingDeliverables []string          `json:"missing_deliverables,omitempty"`
	EmptyDeliverables   []string          `json:"empty_deliverables,omitempty"`
	Entries             int               `json:"entries"`
	Err                 error             `json:"-"`
}

func (r *ArtifactReport) reject(path, kind string, err error) {
	issue := ArtifactIssue{Path: path, Kind: kind, Err: err}
	r.Issues = append(r.Issues, issue)
	switch kind {
	case "missing":
		r.MissingDeliverables = append(r.MissingDeliverables, path)
	case "empty":
		r.EmptyDeliverables = append(r.EmptyDeliverables, path)
	default:
		if r.Err == nil {
			r.Err = issue
		}
	}
}

func issueKind(err error) string {
	switch {
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	case errors.Is(err, errEntryLimit):
		return "limit"
	case errors.Is(err, errCycle), isSymlinkLoopError(err):
		return "cycle"
	case errors.Is(err, errSpecial):
		return "special"
	case errors.Is(err, errDangling):
		return "dangling"
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	// os.Root's escape sentinel is not exported. This only labels the
	// diagnostic; every unknown error fails closed as well.
	case errors.Is(err, errEscape), strings.Contains(err.Error(), "path escapes from parent"):
		return "escape"
	default:
		return "unreadable"
	}
}

// InspectDeliverables is the mandatory, post-command audit. A bounded or
// unavailable workspace fingerprint never substitutes for this report.
func InspectDeliverables(ctx context.Context, cwd string, deliverables []string) ArtifactReport {
	var report ArtifactReport
	if ctx == nil {
		ctx = context.Background()
	}
	if err := ctx.Err(); err != nil {
		report.reject(".", issueKind(err), err)
		return report
	}
	if len(deliverables) == 0 {
		report.Passed = true
		return report
	}
	if len(deliverables) > maxArtifactEntries {
		report.reject(".", "limit", errEntryLimit)
		return report
	}
	if err := ValidateDeliverables(deliverables); err != nil {
		report.reject(".", "invalid", err)
		return report
	}
	absCwd, err := filepath.Abs(cwd)
	if err != nil {
		report.reject(".", "unreadable", err)
		return report
	}
	root, err := os.OpenRoot(absCwd)
	if err != nil {
		report.reject(".", "unreadable", err)
		return report
	}
	defer root.Close()
	tree := newTreeReader(ctx, root, maxArtifactEntries)
	report.ArtifactDigests = make(map[string]string, len(deliverables))
	for _, path := range deliverables {
		if err := tree.claim(1); err != nil {
			report.reject(path, issueKind(err), err)
			break
		}
		digest, nonempty, err := tree.digest(filepath.Clean(path))
		switch {
		case err != nil:
			report.reject(path, issueKind(err), err)
		case !nonempty:
			report.reject(path, "empty", errors.New("no nonempty regular file"))
		default:
			report.ArtifactDigests[path] = hex.EncodeToString(digest)
		}
		if ctx.Err() != nil || errors.Is(err, errEntryLimit) {
			break
		}
	}
	if err := ctx.Err(); err != nil && report.Err == nil {
		report.reject(".", issueKind(err), err)
	}
	sort.Strings(report.MissingDeliverables)
	sort.Strings(report.EmptyDeliverables)
	report.Entries = tree.entries
	report.Passed = len(report.Issues) == 0
	return report
}

// CheckDeliverables preserves the original missing/empty/error API.
func CheckDeliverables(cwd string, deliverables []string) (missing, empty []string, err error) {
	report := InspectDeliverables(context.Background(), cwd, deliverables)
	return report.MissingDeliverables, report.EmptyDeliverables, report.Err
}

// treeReader shares rooted I/O primitives, not a verdict or budget, between
// artifact inspection and auxiliary hashing. Only the latter tolerates graph
// back-edges, excludes Git metadata and imposes a file byte ceiling.
type treeReader struct {
	ctx            context.Context
	root           *os.Root
	active         map[fileID]bool
	entries, limit int
	auxiliary      bool
	buf            []byte
}

func newTreeReader(ctx context.Context, root *os.Root, limit int) *treeReader {
	return &treeReader{ctx: ctx, root: root, limit: limit, active: make(map[fileID]bool), buf: make([]byte, 32<<10)}
}

func (w *treeReader) claim(n int) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	if n > w.limit-w.entries {
		return errEntryLimit
	}
	w.entries += n
	return nil
}

// Retain only bounded names, not an unbounded directory of DirEntry objects.
// Sorting makes the digest independent of filesystem enumeration order.
func (w *treeReader) names(f *os.File) ([]string, error) {
	var names []string
	for {
		if err := w.ctx.Err(); err != nil {
			return nil, err
		}
		batch, err := f.ReadDir(256)
		if err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if err := w.claim(len(batch)); err != nil {
			return nil, err
		}
		for _, item := range batch {
			names = append(names, item.Name())
		}
		if errors.Is(err, io.EOF) {
			sort.Strings(names)
			return names, nil
		}
	}
}

func (w *treeReader) fileDigest(f *os.File, size int64) ([]byte, bool, error) {
	if w.auxiliary && size > maxFingerprintFileBytes {
		return nil, false, errFileLimit
	}
	h := sha256.New()
	var total int64
	for {
		if err := w.ctx.Err(); err != nil {
			return nil, false, err
		}
		n, err := f.Read(w.buf)
		total += int64(n)
		if w.auxiliary && total > maxFingerprintFileBytes {
			return nil, false, errFileLimit
		}
		h.Write(w.buf[:n])
		if errors.Is(err, io.EOF) {
			if total != size {
				return nil, false, errors.New("file changed during read")
			}
			return h.Sum(nil), total > 0, nil
		}
		if err != nil {
			return nil, false, err
		}
	}
}

func (w *treeReader) digest(rel string) ([]byte, bool, error) {
	if err := w.ctx.Err(); err != nil {
		return nil, false, err
	}
	info, err := w.root.Lstat(rel)
	if err != nil {
		return nil, false, err
	}
	var link string
	if info.Mode()&os.ModeSymlink != 0 {
		link, err = w.root.Readlink(rel)
		if err != nil {
			return nil, false, err
		}
		// os.Root rejects *all* absolute targets. A canonical absolute
		// alias to a path beneath this very root can be opened by its
		// relative name. Never clean away '..' across a possible symlink
		// or open an absolute target outside the root handle.
		if filepath.IsAbs(link) {
			target, err := filepath.Rel(w.root.Name(), link)
			if err != nil || !filepath.IsLocal(target) || filepath.Clean(link) != link {
				return nil, false, errEscape
			}
			rel = target
		}
		info, err = w.root.Stat(rel)
		if errors.Is(err, os.ErrNotExist) {
			return nil, false, errDangling
		}
		if err != nil {
			return nil, false, err
		}
	}
	if !info.IsDir() && !info.Mode().IsRegular() {
		return nil, false, errSpecial
	}
	f, err := w.root.OpenFile(rel, rootedReadFlags, 0)
	if err != nil {
		return nil, false, err
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil {
		return nil, false, err
	}
	if opened.Mode().Type() != info.Mode().Type() {
		return nil, false, errors.New("type changed during open")
	}
	var sum []byte
	var nonempty bool
	if opened.IsDir() {
		sum, nonempty, err = w.dirDigest(rel, f, opened)
	} else {
		sum, nonempty, err = w.fileDigest(f, opened.Size())
	}
	if link != "" && err == nil {
		h := sha256.New()
		fmt.Fprintf(h, "link\x00%s\x00", link)
		h.Write(sum)
		sum = h.Sum(nil)
	}
	return sum, nonempty, err
}

func (w *treeReader) dirDigest(rel string, f *os.File, info os.FileInfo) ([]byte, bool, error) {
	id, err := rootedFileID(f, info)
	if err != nil {
		return nil, false, err
	}
	if w.active[id] {
		if w.auxiliary {
			// The legacy fingerprint API records graph back-edges. An audit
			// always rejects them, even if there is also a good sibling.
			sum := sha256.Sum256([]byte("cycle"))
			return sum[:], false, nil
		}
		return nil, false, errCycle
	}
	w.active[id] = true
	defer delete(w.active, id)
	names, err := w.names(f)
	if err != nil {
		return nil, false, err
	}
	h := sha256.New()
	h.Write([]byte("dir\x00"))
	var firstErr error
	nonempty := false
	for _, name := range names {
		if w.auxiliary && name == ".git" {
			return nil, false, errNestedRepo
		}
		child := filepath.Join(rel, name)
		sum, hasBytes, err := w.digest(child)
		if err != nil {
			if w.ctx.Err() != nil || errors.Is(err, errEntryLimit) || w.auxiliary {
				return nil, false, err
			}
			if firstErr == nil {
				firstErr = fmt.Errorf("%q: %w", child, err)
			}
			continue
		}
		fmt.Fprintf(h, "%s\x00", name)
		h.Write(sum)
		// Do not return on the first nonempty descendant: later siblings
		// may still be escaping links, cycles or unreadable entries.
		nonempty = nonempty || hasBytes
	}
	return h.Sum(nil), nonempty, firstErr
}
