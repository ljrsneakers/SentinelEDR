//go:build linux

package fim

import (
	"errors"
	"io/fs"
	"path/filepath"
	"strconv"
	"sync"
	"sync/atomic"
	"unsafe"

	"golang.org/x/sys/unix"
)

const realtimeWatchMask = unix.IN_ATTRIB | unix.IN_CLOSE_WRITE | unix.IN_CREATE |
	unix.IN_DELETE | unix.IN_DELETE_SELF | unix.IN_MOVE_SELF |
	unix.IN_MOVED_FROM | unix.IN_MOVED_TO

type inotifyMonitor struct {
	fd       int
	notices  chan realtimeNotice
	failures chan struct{}
	done     chan struct{}
	closed   atomic.Bool
	once     sync.Once
}

func openRealtimeMonitor(roots []string, maxWatches int) (realtimeSession, error) {
	if maxWatches <= 0 || maxWatches > hardRealtimeMaxWatches || len(roots) == 0 {
		return realtimeSession{}, errRealtimeUnavailable
	}
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return realtimeSession{}, errRealtimeUnavailable
	}
	monitor := &inotifyMonitor{
		fd: fd, notices: make(chan realtimeNotice, 1), failures: make(chan struct{}, 1), done: make(chan struct{}),
	}
	if err := monitor.addRoots(roots, maxWatches); err != nil {
		_ = unix.Close(fd)
		return realtimeSession{}, errRealtimeUnavailable
	}
	go monitor.readLoop()
	return realtimeSession{notices: monitor.notices, failures: monitor.failures, close: monitor.Close}, nil
}

func (m *inotifyMonitor) addRoots(roots []string, maxWatches int) error {
	seen := make(map[string]struct{})
	for _, rootPath := range roots {
		root, err := openMonitoredRoot(rootPath)
		if err != nil {
			return err
		}
		walkErr := filepath.WalkDir(rootPath, func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if !entry.IsDir() {
				return nil
			}
			if _, exists := seen[path]; exists {
				return nil
			}
			if len(seen) >= maxWatches {
				return errRealtimeUnavailable
			}
			dir, openErr := root.openDirectory(path)
			if openErr != nil {
				return openErr
			}
			procPath := "/proc/self/fd/" + strconv.Itoa(int(dir.Fd()))
			_, addErr := unix.InotifyAddWatch(m.fd, procPath, realtimeWatchMask|unix.IN_ONLYDIR)
			_ = dir.Close()
			if addErr != nil {
				return addErr
			}
			seen[path] = struct{}{}
			return nil
		})
		unchanged := root.unchanged()
		root.close()
		if walkErr != nil || !unchanged {
			return errRealtimeUnavailable
		}
	}
	return nil
}

func (m *inotifyMonitor) readLoop() {
	defer close(m.done)
	buffer := make([]byte, 64<<10)
	headerSize := int(unsafe.Sizeof(unix.InotifyEvent{}))
	for !m.closed.Load() {
		poll := []unix.PollFd{{Fd: int32(m.fd), Events: unix.POLLIN}}
		ready, err := unix.Poll(poll, 1000)
		if m.closed.Load() {
			return
		}
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			m.fail()
			return
		}
		if ready == 0 {
			continue
		}
		n, err := unix.Read(m.fd, buffer)
		if err != nil {
			if errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) {
				continue
			}
			m.fail()
			return
		}
		if n <= 0 {
			m.fail()
			return
		}
		rebuild := false
		valid := true
		for offset := 0; offset < n; {
			if n-offset < headerSize {
				valid = false
				break
			}
			event := (*unix.InotifyEvent)(unsafe.Pointer(&buffer[offset]))
			size := headerSize + int(event.Len)
			if size < headerSize || size > n-offset {
				valid = false
				break
			}
			mask := uint32(event.Mask)
			if mask&(unix.IN_CREATE|unix.IN_DELETE|unix.IN_DELETE_SELF|unix.IN_MOVE_SELF|
				unix.IN_MOVED_FROM|unix.IN_MOVED_TO|unix.IN_IGNORED|unix.IN_Q_OVERFLOW) != 0 {
				rebuild = true
			}
			offset += size
		}
		if !valid {
			m.fail()
			return
		}
		m.sendNotice(rebuild)
	}
}

// sendNotice coalesces bursts into one pending wakeup without ever letting a
// later tree-shape change be hidden behind an already-buffered content-only
// notice. There is a single producer (readLoop), so replacing the one buffered
// value is race-free with the consumer.
func (m *inotifyMonitor) sendNotice(rebuild bool) {
	notice := realtimeNotice{rebuild: rebuild}
	select {
	case m.notices <- notice:
		return
	default:
	}
	if !rebuild {
		return
	}
	select {
	case pending := <-m.notices:
		if pending.rebuild {
			notice = pending
		}
	default:
	}
	select {
	case m.notices <- notice:
	default:
	}
}

func (m *inotifyMonitor) fail() {
	select {
	case m.failures <- struct{}{}:
	default:
	}
}

func (m *inotifyMonitor) Close() error {
	var closeErr error
	m.once.Do(func() {
		m.closed.Store(true)
		closeErr = unix.Close(m.fd)
		<-m.done
	})
	return closeErr
}
