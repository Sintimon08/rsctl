//go:build linux

package dataplane

import (
	"syscall"

	"golang.org/x/sys/unix"
)

// reusePortSupported сообщает, доступна ли опция SO_REUSEPORT.
const reusePortSupported = true

// setReusePort включает SO_REUSEPORT на сокете.
//
// Зачем это нужно: с SO_REUSEPORT несколько сокетов могут слушать один и тот же
// порт, и ядро само распределяет входящие соединения между их очередями accept.
// Это снимает конкуренцию за единственную очередь и заметно поднимает потолок
// по числу принимаемых соединений на многоядерной машине — что для мишени
// нагрузочного тестирования принципиально.
func setReusePort(network, address string, c syscall.RawConn) error {
	var sockErr error
	err := c.Control(func(fd uintptr) {
		// SO_REUSEADDR позволяет переиспользовать адрес в состоянии TIME_WAIT.
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEADDR, 1); err != nil {
			sockErr = err
			return
		}
		if err := unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_REUSEPORT, 1); err != nil {
			sockErr = err
			return
		}
	})
	if err != nil {
		return err
	}
	return sockErr
}
