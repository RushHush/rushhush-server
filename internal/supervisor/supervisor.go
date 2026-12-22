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
	specs []ProcessSpec
	mu    sync.RWMutex
	state map[string]Status
}

func New(specs ...ProcessSpec) *Supervisor {
	st := make(map[string]Status, len(specs))
	for _, s := range specs {
		st[s.Name] = Status{Name: s.Name}
	}
	return &Supervisor{specs: specs, state: st}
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
	backoff := time.Second
	for {
		if ctx.Err() != nil {
			s.setStatus(spec.Name, false, "")
			return
		}

		if _, err := os.Stat(spec.Binary); err != nil {
			msg := fmt.Sprintf("binary not found: %s", spec.Binary)
			s.setStatus(spec.Name, false, msg)
			log.Printf("[%s] %s", spec.Name, msg)
			select {
			case <-ctx.Done():
				return
			case <-time.After(10 * time.Second):
				continue
			}
		}

		cmd := exec.CommandContext(ctx, spec.Binary, spec.Args...)
		cmd.Dir = spec.WorkDir
		if len(spec.Env) > 0 {
			cmd.Env = append(os.Environ(), spec.Env...)
		}

		stdout, _ := cmd.StdoutPipe()
		stderr, _ := cmd.StderrPipe()
		if err := cmd.Start(); err != nil {
			s.setStatus(spec.Name, false, err.Error())
			log.Printf("[%s] start failed: %v", spec.Name, err)
		} else {
			s.setStatus(spec.Name, true, "")
			log.Printf("[%s] started (pid=%d)", spec.Name, cmd.Process.Pid)
			go pipeLogs(spec.Name, stdout)
			go pipeLogs(spec.Name, stderr)
			err := cmd.Wait()
			s.setStatus(spec.Name, false, errString(err))
			if ctx.Err() != nil {
				log.Printf("[%s] stopped cleanly", spec.Name)
				return
			}
			log.Printf("[%s] exited unexpectedly: %v (restarting in %s)", spec.Name, err, backoff)
			backoff = min(backoff*2, 30*time.Second)
		}

		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
	}
}

func pipeLogs(prefix string, r io.Reader) {
	if r == nil {
		return
	}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		log.Printf("[%s] %s", prefix, sc.Text())
	}
}

func errString(err error) string {
	if err == nil || errors.Is(err, context.Canceled) {
		return ""
	}
	return err.Error()
}
