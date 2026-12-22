package mobile

import (
	"fmt"
	"log/slog"
	"time"
)

// logsMax is the largest size of the text of Logs (as the scope logs of the debug mode).
const logsMax = 256 << 10

// Logs returns the newest log lines of this phone for "Share the logs" (question 535): the lines of the core, the
// agent and Nebula at the level info and higher, at most 256 KiB, the oldest first, after a first line with the
// version and the time. The lines have addresses and names of the network, never a key or the name of a DNS query: the
// app asks the user before it shares them.
func (c *Core) Logs() string {
	head := fmt.Sprintf("# Magrathea %s, the log of this phone at %s\n", Version, time.Now().UTC().Format(time.RFC3339))
	return head + c.ring.Text(slog.LevelInfo, logsMax)
}
