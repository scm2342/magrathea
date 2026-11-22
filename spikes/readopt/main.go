// Command readopt is a throwaway agent for the Phase 0 spike re-adopt (plans/spikes/re-adopt.md, ADR-0009).
// It starts Nebula as a child process, or re-adopts a Nebula process that already runs, and then supervises it
// through the local control socket of Nebula (`nebula -config <file> ctl <command>`).
package main

import (
	"context"
	"flag"
	"io"
	"log"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

var (
	nebulaBin = flag.String("nebula", "nebula", "path of the nebula binary")
	config    = flag.String("config", "", "path of the nebula configuration")
	output    = flag.String("output", "file", "output of the child: pipe (through this process) or file")
	logFile   = flag.String("log-file", "/var/log/nebula-child.log", "log file for -output=file")
)

// ctl runs a command on the control socket of the running Nebula.
func ctl(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, *nebulaBin, append([]string{"-config", *config, "ctl"}, args...)...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

func start() {
	cmd := exec.Command(*nebulaBin, "-config", *config)
	// A new session: the child does not receive signals for the process group of the agent.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	switch *output {
	case "pipe":
		stdout, err := cmd.StdoutPipe()
		if err != nil {
			log.Fatal(err)
		}
		cmd.Stderr = cmd.Stdout
		go func() { _, _ = io.Copy(os.Stdout, stdout) }()
	default:
		f, err := os.OpenFile(*logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			log.Fatal(err)
		}
		cmd.Stdout, cmd.Stderr = f, f
	}
	if err := cmd.Start(); err != nil {
		log.Fatalf("start nebula: %v", err)
	}
	log.Printf("STARTED nebula pid=%d output=%s", cmd.Process.Pid, *output)
	go func() {
		err := cmd.Wait()
		log.Printf("CHILD-EXIT pid=%d err=%v", cmd.Process.Pid, err)
	}()
}

func main() {
	flag.Parse()
	log.SetFlags(log.Lmicroseconds)
	log.Printf("AGENT pid=%d", os.Getpid())

	if v, err := ctl("version"); err == nil {
		log.Printf("READOPTED running nebula: %s", v)
		if out, err := ctl("reload"); err != nil {
			log.Printf("RELOAD-FAILED %v: %s", err, out)
		} else {
			log.Printf("RELOAD-OK %s", out)
		}
	} else {
		start()
	}

	// Supervise through the control socket. The re-adopted process is not our child, so Wait is not possible.
	failures := 0
	for range time.Tick(time.Second) {
		if _, err := ctl("version"); err == nil {
			failures = 0
			continue
		}
		failures++
		log.Printf("UNREACHABLE nebula (%d)", failures)
		if failures >= 3 {
			log.Printf("RESTART nebula")
			start()
			failures = 0
			time.Sleep(3 * time.Second)
		}
	}
}
