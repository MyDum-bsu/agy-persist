package verify

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
	"unicode/utf8"

	"agy-persistent/internal/safety"
)

// GatePlan contains the exact, ordered execution contract, not display text.
type GatePlan struct {
	VerifyCmds   []string `json:"verify_cmds"`
	Deliverables []string `json:"deliverables"`
}

func (p GatePlan) Validate() error {
	if len(p.VerifyCmds) == 0 && len(p.Deliverables) == 0 {
		return errors.New("no verification command or deliverables configured")
	}
	for i, cmd := range p.VerifyCmds {
		if strings.TrimSpace(cmd) == "" || strings.ContainsRune(cmd, 0) || !utf8.ValidString(cmd) {
			return fmt.Errorf("invalid verification command at index %d", i)
		}
	}
	return ValidateDeliverables(p.Deliverables)
}

// ContractDigest treats absent and empty lists identically. Never trim or
// reorder executable strings when deriving the immutable contract identity.
func (p GatePlan) ContractDigest() string {
	if p.VerifyCmds == nil {
		p.VerifyCmds = []string{}
	}
	if p.Deliverables == nil {
		p.Deliverables = []string{}
	}
	data, _ := json.Marshal(p) // Only strings and slices of strings.
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

type ProcIdentity struct {
	PID        int
	PGID       int
	StartTicks string
	JobName    string
}

// GateHooks links the runner to the caller's durable settlement protocol.
// OnProcessStart must finish its transaction before AcquireGateLock runs.
type GateHooks struct {
	BeforeCommandStart func(ctx context.Context, cmdIndex int) error
	OnProcessStart     func(ctx context.Context, cmdIndex int, proc ProcIdentity) error
	AcquireGateLock    func(ctx context.Context) (release func(), err error)
	ConfirmRelease     func(ctx context.Context, cmdIndex int) error
	OnCommandFinish    func(ctx context.Context, cmdIndex int, cleanupErr error) error

	// Per-run barriers for deterministic tests of both sides of the gate.
	afterRegister func()
	beforeRelease func()
}

type PlanOptions struct {
	Cwd         string
	Plan        GatePlan
	Hooks       GateHooks
	Timeout     time.Duration
	precomputed string // Only for the legacy Run adapter.
}

var ErrCanceled = errors.New("verifier release canceled")

// RunPlan has one deadline, not a fresh timeout per command or probe.
func RunPlan(ctx context.Context, opts PlanOptions) (res Result) {
	start := time.Now()
	defer func() { res.Duration = time.Since(start) }()
	res.FailedCmdIndex = -1
	if ctx == nil {
		ctx = context.Background()
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, opts.Timeout)
	defer cancel()
	if err := opts.Plan.Validate(); err != nil {
		res.fail(err.Error())
		return res
	}
	cwd, err := filepath.Abs(opts.Cwd)
	if err != nil {
		res.fail(err.Error())
		return res
	}
	if opts.precomputed != "" {
		res.PreWorkspaceFP, res.PreFPComplete = opts.precomputed, true
	} else {
		pre := ComputeFingerprint(ctx, cwd, opts.Plan.Deliverables)
		res.PreWorkspaceFP, res.PreFPComplete, res.HasNestedRepo = pre.WorkspaceFP, pre.Complete, pre.HasNestedRepo
	}
	res.WorkspaceFP = res.PreWorkspaceFP
	if res.interrupted(ctx, opts.Timeout) {
		return res
	}
	for i, command := range opts.Plan.VerifyCmds {
		res.runCommand(ctx, cwd, command, i, opts.Hooks)
		if res.interrupted(ctx, opts.Timeout) || res.ExitCode != 0 {
			res.FailedCmdIndex = i
			break
		}
	}
	if res.FailedCmdIndex == -1 {
		res.audit(ctx, cwd, opts.Plan.Deliverables)
		if res.interrupted(ctx, opts.Timeout) {
			return res
		}
	}
	// Observe changes even when a command returned nonzero. Do not do
	// further I/O after revocation, registration failure or uncertain cleanup.
	if ctx.Err() == nil && res.RegisterErr == nil && res.CleanupErr == nil {
		post := ComputeFingerprint(ctx, cwd, opts.Plan.Deliverables)
		res.PostWorkspaceFP, res.PostFPComplete = post.WorkspaceFP, post.Complete
		res.HasNestedRepo = res.HasNestedRepo || post.HasNestedRepo
	}
	if res.ExitCode == 0 && !res.interrupted(ctx, opts.Timeout) {
		res.Passed, res.Summary = true, "PASS"
	}
	return res
}

func (r *Result) interrupted(ctx context.Context, timeout time.Duration) bool {
	switch ctx.Err() {
	case context.DeadlineExceeded:
		r.TimedOut, r.ExitCode = true, 124
		r.fail(fmt.Sprintf("verify_cmd timed out after %s", timeout))
	case context.Canceled:
		r.ExitCode = 130
		r.fail("verification canceled")
	default:
		return false
	}
	return true
}

// gatedCommand is suspended until release. kill is safe to invoke concurrently
// with enrollment; cleanup runs only after Wait and the deadline watcher finish.
type gatedCommand struct {
	cmd      *exec.Cmd
	identity ProcIdentity
	release  func() error
	kill     func()
	cleanup  func(context.Context) error
}

// releaseGated holds the per-goal lock across *both* the final CAS and the
// physical pipe write/thread resume. A stale child is killed before unlock.
func (h GateHooks) releaseGated(ctx context.Context, i int, child *gatedCommand) (err error) {
	if h.afterRegister != nil {
		h.afterRegister()
	}
	if h.AcquireGateLock != nil {
		unlock, err := h.AcquireGateLock(ctx)
		if err != nil {
			child.kill()
			return err
		}
		if unlock == nil {
			child.kill()
			return errors.New("missing verifier gate unlock")
		}
		defer unlock()
	}
	defer func() {
		if err != nil {
			child.kill()
		}
	}()
	if err := ctx.Err(); err != nil {
		return err
	}
	if h.ConfirmRelease != nil {
		if err := h.ConfirmRelease(ctx, i); err != nil {
			if errors.Is(err, ErrCanceled) {
				return err
			}
			return fmt.Errorf("%w: %w", ErrCanceled, err)
		}
	}
	if h.beforeRelease != nil {
		h.beforeRelease()
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	return child.release()
}

func (r *Result) runCommand(ctx context.Context, cwd, command string, index int, hooks GateHooks) {
	if ctx.Err() != nil {
		return
	}
	if hooks.BeforeCommandStart != nil {
		if err := hooks.BeforeCommandStart(ctx, index); err != nil {
			r.RegisterErr = err
			r.fail("verify command admission error: " + err.Error())
			return
		}
	}
	if ctx.Err() != nil {
		return
	}
	buf := safety.NewSanitizingBuffer(maxCapturedBytes)
	child, err := startGatedCommand(cwd, command, buf)
	if err != nil {
		r.ExitCode = 127
		r.fail("failed to start verify command: " + err.Error())
		return
	}
	// Reap even while registration or gate acquisition blocks. A concurrent
	// revoker can hold that lock until it has confirmed the group is gone.
	wait := make(chan error, 1)
	go func() { wait <- child.cmd.Wait() }()
	// Install cancellation before a potentially blocking registration.
	stopped := make(chan struct{})
	stop := context.AfterFunc(ctx, func() { child.kill(); close(stopped) })
	if hooks.OnProcessStart != nil {
		r.RegisterErr = hooks.OnProcessStart(ctx, index, child.identity)
	}
	registered := r.RegisterErr == nil
	if !registered {
		child.kill()
	} else {
		r.RegisterErr = hooks.releaseGated(ctx, index, child)
	}
	waitErr := <-wait
	if !stop() {
		<-stopped
	}
	r.CleanupErr = child.cleanup(ctx)
	if registered && hooks.OnCommandFinish != nil {
		if err := hooks.OnCommandFinish(ctx, index, r.CleanupErr); err != nil {
			r.CleanupErr = errors.Join(r.CleanupErr, err)
		}
	}
	out := buf.String()
	r.CommandOutputs = append(r.CommandOutputs, out)
	r.Output = suffixUTF8(r.Output+out, maxCapturedBytes)
	switch {
	case r.CleanupErr != nil:
		r.fail("verify process group cleanup unconfirmed: " + r.CleanupErr.Error())
	case r.RegisterErr != nil:
		if errors.Is(r.RegisterErr, ErrCanceled) || errors.Is(r.RegisterErr, context.Canceled) {
			r.ExitCode = 130
		}
		r.fail("verify process registration or release error: " + r.RegisterErr.Error())
	case waitErr != nil:
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			r.ExitCode = ee.ExitCode()
			r.fail(fmt.Sprintf("verify_cmd exited with code %d", r.ExitCode))
		} else {
			r.fail("verify command wait error: " + waitErr.Error())
		}
	}
}
