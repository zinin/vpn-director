package main

import (
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/zinin/vpn-director/server/internal/countrylists"
)

// countryListsReader answers the state of the country lists' verdict, <dataDir>/ipsets/freshness.json,
// which `vpn-director.sh update` writes. No evidence when the data directory is unknown or the file
// is missing (silently) or invalid: an invalid file is a WARN once per file - its error, size and
// modification time - not once a minute. VPN Director is stopped while stoppedMarker exists; an
// uptime that cannot be read counts as none, which keeps the "not checked" rule quiet. The closure
// is the producer's alone: it keeps the last warning without a lock.
func countryListsReader(dataDir func() (string, error), stoppedMarker string,
	uptime func() (time.Duration, error), now func() time.Time) func() countrylists.State {
	var warned string
	return func() countrylists.State {
		dir, err := dataDir()
		if err != nil || dir == "" {
			return countrylists.State{}
		}
		path := countrylists.Path(dir)
		verdict, err := countrylists.Load(path)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				warned = ""
				return countrylists.State{}
			}
			key := err.Error()
			if info, statErr := os.Lstat(path); statErr == nil {
				key = fmt.Sprintf("%s|%d|%d", key, info.Size(), info.ModTime().UnixNano())
			}
			if key != warned {
				warned = key
				slog.Warn("Country lists verdict file is invalid; ignoring it", "path", path, "error", err)
			}
			return countrylists.State{}
		}
		warned = ""
		_, statErr := os.Stat(stoppedMarker)
		up, err := uptime()
		if err != nil {
			up = 0
		}
		return countrylists.Evaluate(verdict, now(), statErr == nil, up)
	}
}

// readUptime is the first field of /proc/uptime: the seconds since the boot.
func readUptime() (time.Duration, error) {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0, err
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0, errors.New("/proc/uptime is empty")
	}
	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0, err
	}
	return time.Duration(seconds * float64(time.Second)), nil
}
