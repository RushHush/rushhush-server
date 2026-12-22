package supervisor

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/exec"
	"sync"
	"time"
)

// ProcessSpec describes a managed sidecar binary such as livekit-server or easytier-core.
type ProcessSpec struct {
	Name    string
	Binary  string
	Args    []string
	WorkDir string
	Env     []string
}

// Status reports the current lifecycle state of a managed child process.
type Status struct {
	Name    string
	Running bool
	LastErr string
}

// Supervisor launches, logs, restarts, and gracefully stops sidecar processes.
type Supervisor struct {
	specs     []ProcessSpec
	mu        sync.RWMutex
	state     map[string]Status
	restartCh map[string]chan struct{}
	logSink   func(source, level, message string)
}

func New(specs ...ProcessSpec) *Supervisor {
	st := make(map[string]Status, len(specs))
	rch := make(map[string]chan struct{}, len(specs))
	for _, s := range specs {
		st[s.Name] = Status{Name: s.Name}
		rch[s.Name] = make(chan struct{}, 1)
	}
	return &Supervisor{specs: specs, state: st, restartCh: rch}
}

// SetLogSink registers an optional callback for child process log lines.
func (s *Supervisor) SetLogSink(fn func(source, level, message string)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.logSink = fn
}

// Restart triggers a graceful restart of the named managed process.
// Returns false if no process with that name is registered.
func (s *Supervisor) Restart(name string) bool {
	s.mu.RLock()
	ch, ok := s.restartCh[name]
	s.mu.RUnlock()
	if !ok {
		return false
	}
	s.emitLog(name, "info", "restart requested")
	select {
	case ch <- struct{}{}:
	default:
	}
	return true
}

func (s *Supervisor) emitLog(source, level, message string) {
	s.mu.RLock()
	sink := s.logSink
	s.mu.RUnlock()
	if sink != nil {
		sink(source, level, message)
		fmt.Fprintf(os.Stderr, "%s [%s] %s\n", time.Now().Format("2006/01/02 15:04:05"), source, message)
		return
	}
	log.Printf("[%s] %s", source, message)
}

// Run starts all configured sidecar processes until ctx is cancelled.
func (s *Supervisor) Run(ctx context.Context) error {
	if len(s.specs) == 0 {
		<-ctx.Done()
		return nil
	}

	var wg sync.WaitGroup
	for _, spec := range s.specs {
		wg.Add(1)
		go func(ps ProcessSpec) {
			defer wg.Done()
			s.runOne(ctx, ps)
		}(spec)
	}
	wg.Wait()
	return nil
}

func (s *Supervisor) Statuses() []Status {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Status, 0, len(s.specs))
	for _, spec := range s.specs {
		out = append(out, s.state[spec.Name])
	}
	return out
}

func (s *Supervisor) setStatus(name string, running bool, errMsg string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state[name] = Status{Name: name, Running: running, LastErr: errMsg}
}

func (s *Supervisor) runOne(ctx context.Context, spec ProcessSpec) {
	s.mu.RLock()
	rch := s.restartCh[spec.Name]
	s.mu.RUnlock()

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			s.setStatus(spec.Name, false, "")
			return
		}

		// Drain any queued restart signal before starting.
		select {
		case <-rch:
		default:
		}

		if _, err := os.Stat(spec.Binary); err != nil {
			msg := fmt.Sprintf("binary not found: %s", spec.Binary)
			s.setStatus(spec.Name, false, msg)
			s.emitLog(spec.Name, "warn", msg)
			select {
			case <-ctx.Done():
				return
			case <-rch:
				backoff = time.Second
				continue
			case <-time.After(10 * time.Second):
				continue
			}
		}

		procCtx, procCancel := context.WithCancel(ctx)
		cmd := exec.CommandContext(procCtx, spec.Binary, spec.Args...)
		cmd.Dir = spec.WorkDir
		if len(spec.Env) > 0 {
			cmd.Env = append(os.Environ(), spec.Env...)
		}

		restarted := make(chan struct{}, 1)
		stopWatch := make(chan struct{})
		go func() {
			select {
			case <-rch:
				select {
				case restarted <- struct{}{}:
				default:
				}
				procCancel()
			case <-stopWatch:
			case <-procCtx.Done():
			}
		}()

		stdout, _ := cmd.StdoutPipe()
		stderr, _ := cmd.StderrPipe()
		if err := cmd.Start(); err != nil {
			close(stopWatch)
			procCancel()
			s.setStatus(spec.Name, false, err.Error())
			s.emitLog(spec.Name, "error", fmt.Sprintf("start failed: %v", err))
		} else {
			s.setStatus(spec.Name, true, "")
			s.emitLog(spec.Name, "info", fmt.Sprintf("started (pid=%d)", cmd.Process.Pid))
			go s.pipeLogs(spec.Name, "info", stdout)
			go s.pipeLogs(spec.Name, "warn", stderr)
			err := cmd.Wait()
			close(stopWatch)
			procCancel()
			if ctx.Err() != nil {
				s.setStatus(spec.Name, false, "")
				s.emitLog(spec.Name, "info", "stopped cleanly")
				return
			}
			select {
			case <-restarted:
				s.setStatus(spec.Name, false, "")
				s.emitLog(spec.Name, "info", "restarting now")
				backoff = time.Second
				continue
			default:
			}
			s.setStatus(spec.Name, false, errString(err))
			s.emitLog(spec.Name, "warn", fmt.Sprintf("exited unexpectedly: %v (restarting in %s)", err, backoff))
			backoff = min(backoff*2, 30*time.Second)
		}

		select {
		case <-ctx.Done():
			return
		case <-rch:
			backoff = time.Second
		case <-time.After(backoff):
		}
	}
}

func (s *Supervisor) pipeLogs(prefix, level string, r io.Reader) {
	if r == nil {
		return
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		s.emitLog(prefix, level, sc.Text())
	}
}

func errString(err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	return err.Error()
}
