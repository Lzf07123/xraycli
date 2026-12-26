package app

import (
	"context"
	"errors"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"
	"unsafe"

	"xrayctl/internal/mesh"
)

func terminalIoctl(fd uintptr, op uintptr, data unsafe.Pointer) error {
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, fd, op, uintptr(data))
	if errno != 0 {
		return errno
	}
	return nil
}

// Use the existing Linux terminal, retaining signals and output processing.
// A timed read avoids a goroutine left blocked on stdin after shutdown.
func (rt meshRuntime) interactiveDashboard(v clusterView, interval time.Duration) (handled bool, err error) {
	in, ok := rt.stdin.(*os.File)
	out, tty := rt.stdout.(*os.File)
	if !ok || !tty || os.Getenv("TERM") == "dumb" {
		return false, nil
	}
	var saved syscall.Termios
	var size [4]uint16
	if terminalIoctl(in.Fd(), syscall.TCGETS, unsafe.Pointer(&saved)) != nil ||
		terminalIoctl(out.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&size)) != nil {
		return false, nil
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP, syscall.SIGTSTP, syscall.SIGQUIT)
	defer stop()
	mode := saved
	mode.Lflag &^= syscall.ICANON | syscall.ECHO
	mode.Cc[syscall.VMIN], mode.Cc[syscall.VTIME] = 0, 2
	if err = terminalIoctl(in.Fd(), syscall.TCSETS, unsafe.Pointer(&mode)); err != nil {
		return true, err
	}
	defer func() {
		restore := terminalIoctl(in.Fd(), syscall.TCSETS, unsafe.Pointer(&saved))
		_, reset := io.WriteString(out, "\x1b[?25h\x1b[?1049l")
		err = errors.Join(err, restore, reset)
	}()
	if _, err = io.WriteString(out, "\x1b[?1049h\x1b[?25l"); err != nil {
		return true, err
	}
	var d dashboardState
	color := os.Getenv("NO_COLOR") == ""
	var unavailable bool
	var buf [32]byte
	next := time.Now().Add(interval)
	draw := true
	escape := 0
	for ctx.Err() == nil {
		if !time.Now().Before(next) {
			snapshot, readErr := rt.observeCluster()
			unavailable = readErr != nil
			if !unavailable {
				v = snapshot
			}
			next = time.Now().Add(interval)
			draw = true
		}
		prev := size
		if err = terminalIoctl(out.Fd(), syscall.TIOCGWINSZ, unsafe.Pointer(&size)); err != nil {
			return true, err
		}
		if draw || prev != size {
			var events []mesh.Event
			if !unavailable && d.page == 'e' {
				events, err = rt.recentEvents()
				if err != nil {
					return true, err
				}
			}
			frame := d.render(v, events, max(1, int(size[1])), max(1, int(size[0])))
			if unavailable {
				frame = "暂时无法读取集群快照，将自动重试。按 R 刷新，Q 退出。"
			} else if color {
				lines := strings.Split(frame, "\r\n")
				for i, line := range lines {
					switch {
					case i == 0:
						lines[i] = "\x1b[1;36m" + line + "\x1b[0m"
					case i == 3 || i == len(lines)-1:
						lines[i] = "\x1b[1m" + line + "\x1b[0m"
					case strings.HasPrefix(line, "> "):
						lines[i] = "\x1b[7m" + line + "\x1b[0m"
					case strings.HasPrefix(line, "critical"):
						lines[i] = "\x1b[31m" + line + "\x1b[0m"
					case strings.HasPrefix(line, "warning"):
						lines[i] = "\x1b[33m" + line + "\x1b[0m"
					}
				}
				frame = strings.Join(lines, "\r\n")
			}
			if _, err = io.WriteString(out, "\x1b[H\x1b[2J"+frame); err != nil {
				return true, err
			}
			draw = false
		}
		n, readErr := syscall.Read(int(in.Fd()), buf[:])
		if readErr == syscall.EINTR {
			continue
		}
		if readErr != nil {
			return true, readErr
		}
		for _, key := range buf[:n] {
			switch {
			case key == 27:
				escape = 1
				continue
			case escape == 1 && (key == '[' || key == 'O'):
				escape = 2
				continue
			case escape == 2 && key == 'A':
				key = 'k'
			case escape == 2 && key == 'B':
				key = 'j'
			}
			escape = 0
			if d.key(key, len(v.Nodes)) {
				return true, nil
			}
			if key == 'r' || key == 'R' {
				next = time.Time{}
			}
			draw = true
		}
	}
	return true, nil
}
