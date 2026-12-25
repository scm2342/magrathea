//go:build !magrathea_agent

package main

// magrathea admin report (release 0.53, plan 65 §4): the statistics of the reports and the identified values of
// devices. Each read of identified values is an audit event, and the users of the devices see it (magrathea reports
// reads). The values are data of a client: not verified (ADR-0014).

import (
	"flag"
	"fmt"
	"strings"
	"time"

	apiv1 "github.com/scm2342/magrathea/gen/magrathea/api/v1"
	raftv1 "github.com/scm2342/magrathea/gen/magrathea/raft/v1"
	"github.com/scm2342/magrathea/internal/admin"
)

// adminReportsShow is admin report show [-days 7]: the statistics of the closed windows (one UTC day each).
func adminReportsShow(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	days := fs.Int("days", 7, "the days back from today (UTC); 0: all")
	return func() error {
		if fs.NArg() != 0 || *days < 0 {
			return errUsage
		}
		var from int64
		if *days > 0 {
			from = time.Now().UTC().Truncate(24*time.Hour).AddDate(0, 0, -*days).UnixMilli()
		}
		r, err := st.c.ReportWindows(st.ctx, from, "")
		if err != nil {
			return err
		}
		if r.GetDocumentId() == "" {
			fmt.Fprintln(x.stdout, "The network has no reporting grant (magrathea admin document put -type reporting).")
		}
		if len(r.GetWindows()) == 0 {
			fmt.Fprintln(x.stdout, "No closed statistics in this time (a window closes at the end of each UTC day).")
		}
		for _, w := range r.GetWindows() {
			for _, l := range admin.WindowLines(w) {
				fmt.Fprintln(x.stdout, cleanLines(l))
			}
		}
		return nil
	}
}

// adminReportsDevice is admin report device [-class c,…] [-since 24h] <device>… | -all: the identified values.
func adminReportsDevice(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	all := fs.Bool("all", false, "all devices (no names)")
	classes := fs.String("class", "", "the classes, separated by commas (default: each class that you can read)")
	since := durationFlag(fs, "since", 24*time.Hour, "the time back from now")
	return func() error {
		if (*all) == (fs.NArg() > 0) || *since <= 0 {
			return errUsage
		}
		req := &apiv1.StartReportReadRequest{Devices: fs.Args(), All: *all,
			FromMs: time.Now().Add(-*since).UnixMilli()}
		if *classes != "" {
			req.Classes = strings.Split(*classes, ",")
		}
		r, err := st.c.DeviceReports(st.ctx, req)
		if err != nil {
			return err
		}
		fmt.Fprintf(x.stdout, "Read %s (an audit event; the users of the devices see this read). The values are "+
			"data of the devices: not verified.\n", strings.Join(r.Classes, ", "))
		printStoredReports(x, r)
		return nil
	}
}

// printStoredReports prints the values and the server nodes that did not answer.
func printStoredReports(x cmdIO, r *admin.ReportsResult) {
	if len(r.Reports) == 0 {
		fmt.Fprintln(x.stdout, "No values in this time.")
	}
	for _, s := range r.Reports {
		for _, l := range admin.StoredReportLines(s) {
			fmt.Fprintln(x.stdout, cleanLines(l))
		}
	}
	if len(r.Missing) > 0 {
		fmt.Fprintf(x.stderr, "Incomplete: no answer from the server nodes %s.\n", strings.Join(r.Missing, ", "))
	}
	if t := r.TruncatedText(); t != "" {
		fmt.Fprintln(x.stderr, t)
	}
}

// adminReportsService is admin report service <device> on|off (plan 65 §3.5): an owner requests the reports of a
// service device; the device sends them after the local consent of its root.
func adminReportsService(fs *flag.FlagSet, st *clientCtx, x cmdIO) func() error {
	return func() error {
		if fs.NArg() != 2 || (fs.Arg(1) != "on" && fs.Arg(1) != "off") {
			return errUsage
		}
		dev, err := st.c.Device(st.ctx, fs.Arg(0))
		if err != nil {
			return err
		}
		return appliedTo(x.stdout)(st.c.Submit(st.ctx, admin.Op(&raftv1.SetServiceReporting{DeviceId: dev.GetId(),
			On: fs.Arg(1) == "on"})))
	}
}
