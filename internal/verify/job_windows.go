//go:build windows

package verify

import (
	"crypto/rand"
	"errors"
	"fmt"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

// Keep the verifier independent of store and non-stdlib dependencies. Call
// CreateJobObjectW directly: wrappers that only check a zero handle lose the
// ERROR_ALREADY_EXISTS last-error returned together with a *valid* handle.
var (
	kernel32      = syscall.NewLazyDLL("kernel32.dll")
	createJob     = kernel32.NewProc("CreateJobObjectW")
	setJobInfo    = kernel32.NewProc("SetInformationJobObject")
	queryJobInfo  = kernel32.NewProc("QueryInformationJobObject")
	assignProcess = kernel32.NewProc("AssignProcessToJobObject")
	terminateJob  = kernel32.NewProc("TerminateJobObject")
	threadFirst   = kernel32.NewProc("Thread32First")
	threadNext    = kernel32.NewProc("Thread32Next")
	openThread    = kernel32.NewProc("OpenThread")
	threadOwner   = kernel32.NewProc("GetProcessIdOfThread")
	resumeThread  = kernel32.NewProc("ResumeThread")
)

const (
	jobObjectBasicAccountingInformation = 1
	jobObjectExtendedLimitInformation   = 9
	jobObjectLimitKillOnJobClose        = 0x2000
	processSetQuota                     = 0x0100
	threadSuspendResume                 = 0x0002
	threadQueryLimitedInformation       = 0x0800
)

// Layout of JOBOBJECT_EXTENDED_LIMIT_INFORMATION from winnt.h. Only
// BasicLimitInformation.LimitFlags is set. The basic limits are 8-byte aligned.
type jobExtendedLimits struct {
	processTime, jobTime         int64
	limitFlags                   uint32
	minWorkingSet, maxWorkingSet uintptr
	activeLimit                  uint32
	affinity                     uintptr
	priority, scheduling         uint32
	_                            [8 - unsafe.Sizeof(uintptr(0))]byte
	ioCounters                   [6]uint64
	memoryLimits                 [4]uintptr
}

// ProcessJob owns a named kill-on-close Job Object. Its name is independent
// of any goal, database, generation, or invocation identifier.
type ProcessJob struct {
	mu     sync.Mutex
	handle syscall.Handle
	name   string
}

func newUUIDv4() string {
	var id [16]byte
	rand.Read(id[:])
	id[6] = id[6]&0x0f | 0x40
	id[8] = id[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", id[:4], id[4:6], id[6:8], id[8:10], id[10:])
}

func NewProcessJob() (*ProcessJob, error) {
	for attempt := 0; attempt < 3; attempt++ {
		name := `Local\agy-persistent-job-` + newUUIDv4()
		ptr, err := syscall.UTF16PtrFromString(name)
		if err != nil {
			return nil, err
		}
		h, _, lastErr := createJob.Call(0, uintptr(unsafe.Pointer(ptr)))
		if errors.Is(lastErr, syscall.ERROR_ALREADY_EXISTS) {
			if h != 0 {
				_ = syscall.CloseHandle(syscall.Handle(h))
			}
			continue
		}
		if h == 0 {
			return nil, fmt.Errorf("CreateJobObjectW: %w", lastErr)
		}
		limits := jobExtendedLimits{limitFlags: jobObjectLimitKillOnJobClose}
		ok, _, err := setJobInfo.Call(h, jobObjectExtendedLimitInformation, uintptr(unsafe.Pointer(&limits)), unsafe.Sizeof(limits))
		if ok == 0 {
			_ = syscall.CloseHandle(syscall.Handle(h))
			return nil, fmt.Errorf("SetInformationJobObject: %w", err)
		}
		return &ProcessJob{handle: syscall.Handle(h), name: name}, nil
	}
	return nil, fmt.Errorf("CreateJobObjectW: %w", syscall.ERROR_ALREADY_EXISTS)
}

func (j *ProcessJob) JobName() string { return j.name }

func (j *ProcessJob) AssignPID(pid int) error {
	if j == nil {
		return errors.New("missing job object")
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return errors.New("job object is closed")
	}
	proc, err := syscall.OpenProcess(processSetQuota|syscall.PROCESS_TERMINATE, false, uint32(pid))
	if err != nil {
		return fmt.Errorf("OpenProcess(%d) for job assign: %w", pid, err)
	}
	defer syscall.CloseHandle(proc)
	ok, _, err := assignProcess.Call(uintptr(j.handle), uintptr(proc))
	if ok == 0 {
		return fmt.Errorf("AssignProcessToJobObject(%d): %w", pid, err)
	}
	return nil
}

func (j *ProcessJob) Terminate(exitCode uint32) error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	ok, _, err := terminateJob.Call(uintptr(j.handle), uintptr(exitCode))
	if ok == 0 {
		return fmt.Errorf("TerminateJobObject: %w", err)
	}
	return nil
}

// A job handle isn't signaled on every normal exit. Check ActiveProcesses
// explicitly before allowing the caller to clear durable ownership evidence.
func (j *ProcessJob) waitEmpty() error {
	j.mu.Lock()
	defer j.mu.Unlock()
	deadline := time.Now().Add(2 * time.Second)
	for {
		var accounting struct {
			times                                 [4]int64
			pageFaults, total, active, terminated uint32
		}
		ok, _, err := queryJobInfo.Call(uintptr(j.handle), jobObjectBasicAccountingInformation,
			uintptr(unsafe.Pointer(&accounting)), unsafe.Sizeof(accounting), 0)
		if ok == 0 {
			return fmt.Errorf("QueryInformationJobObject: %w", err)
		}
		if accounting.active == 0 {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("verify job still has %d active processes", accounting.active)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func (j *ProcessJob) Close() error {
	if j == nil {
		return nil
	}
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.handle == 0 {
		return nil
	}
	h := j.handle
	j.handle = 0
	return syscall.CloseHandle(h)
}

// ResumeProcessThreads resumes a CREATE_SUSPENDED child only after verifying
// the thread still belongs to pid (thread IDs can be reused after a snapshot).
func ResumeProcessThreads(pid int) error {
	if pid <= 0 {
		return fmt.Errorf("invalid pid %d", pid)
	}
	snap, err := syscall.CreateToolhelp32Snapshot(syscall.TH32CS_SNAPTHREAD, 0)
	if err != nil {
		return fmt.Errorf("CreateToolhelp32Snapshot: %w", err)
	}
	defer syscall.CloseHandle(snap)
	var entry struct{ size, usage, id, owner, base, delta, flags uint32 }
	next := threadFirst
	resumed := false
	for {
		entry.size = uint32(unsafe.Sizeof(entry))
		ok, _, err := next.Call(uintptr(snap), uintptr(unsafe.Pointer(&entry)))
		if ok == 0 {
			if !errors.Is(err, syscall.ERROR_NO_MORE_FILES) {
				return fmt.Errorf("enumerate threads: %w", err)
			}
			break
		}
		next = threadNext
		if entry.owner != uint32(pid) {
			continue
		}
		th, _, err := openThread.Call(threadSuspendResume|threadQueryLimitedInformation, 0, uintptr(entry.id))
		if th == 0 {
			return fmt.Errorf("OpenThread: %w", err)
		}
		owner, _, _ := threadOwner.Call(th)
		if owner != uintptr(pid) {
			syscall.CloseHandle(syscall.Handle(th))
			return errors.New("verify thread owner changed")
		}
		count, _, err := resumeThread.Call(th)
		syscall.CloseHandle(syscall.Handle(th))
		if uint32(count) == ^uint32(0) {
			return fmt.Errorf("ResumeThread: %w", err)
		}
		resumed = resumed || count == 1
	}
	if !resumed {
		return fmt.Errorf("no suspended thread found to resume for pid %d", pid)
	}
	return nil
}
