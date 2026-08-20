//go:build !linux

package dataplane

import "syscall"

// reusePortSupported сообщает, доступна ли опция SO_REUSEPORT.
// Вне Linux она не используется: целевая платформа RSctl — Linux VM,
// а на прочих системах сервис собирается лишь для разработки и тестов.
const reusePortSupported = false

// setReusePort вне Linux является пустой операцией.
func setReusePort(network, address string, c syscall.RawConn) error { return nil }
