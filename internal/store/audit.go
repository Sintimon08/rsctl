// Package store отвечает за журналирование: аудит управляющих действий и
// кольцевой буфер последних входящих запросов для дашборда.
package store

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// AuditEntry — одна запись журнала управляющих действий.
//
// Значения секретов сюда не попадают никогда: в поле Detail допустимы только
// имена, пути и идентификаторы.
type AuditEntry struct {
	Time   time.Time `json:"time"`
	Actor  string    `json:"actor"`
	Remote string    `json:"remote,omitempty"`
	Action string    `json:"action"`
	Target string    `json:"target,omitempty"`
	Result string    `json:"result"`
	Detail string    `json:"detail,omitempty"`
}

// Audit — журнал управляющих действий: кольцевой буфер в памяти
// плюс необязательная дозапись в файл.
type Audit struct {
	mu    sync.Mutex
	ring  []AuditEntry
	idx   int
	count int

	file *os.File
	enc  *json.Encoder
}

// NewAudit создаёт журнал аудита.
// Если path пуст, ведётся только буфер в памяти.
func NewAudit(path string, ringSize int) (*Audit, error) {
	if ringSize <= 0 {
		ringSize = 1000
	}
	a := &Audit{ring: make([]AuditEntry, ringSize)}

	if path == "" {
		return a, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("создание каталога для журнала аудита: %w", err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o640)
	if err != nil {
		return nil, fmt.Errorf("открытие журнала аудита %s: %w", path, err)
	}
	a.file = f
	a.enc = json.NewEncoder(f)
	return a, nil
}

// Record добавляет запись в журнал.
func (a *Audit) Record(e AuditEntry) {
	if e.Time.IsZero() {
		e.Time = time.Now()
	}
	if e.Result == "" {
		e.Result = "ok"
	}

	a.mu.Lock()
	a.ring[a.idx] = e
	a.idx = (a.idx + 1) % len(a.ring)
	if a.count < len(a.ring) {
		a.count++
	}
	enc := a.enc
	if enc != nil {
		// Ошибка записи в файл не должна ломать управляющую операцию:
		// журнал в памяти всё равно сохранён.
		_ = enc.Encode(e)
	}
	a.mu.Unlock()
}

// Recent возвращает последние n записей, новые первыми.
func (a *Audit) Recent(n int) []AuditEntry {
	a.mu.Lock()
	defer a.mu.Unlock()
	if n <= 0 || n > a.count {
		n = a.count
	}
	out := make([]AuditEntry, 0, n)
	for i := 0; i < n; i++ {
		pos := (a.idx - 1 - i + len(a.ring)*2) % len(a.ring)
		out = append(out, a.ring[pos])
	}
	return out
}

// Close закрывает файл журнала.
func (a *Audit) Close() error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.file == nil {
		return nil
	}
	err := a.file.Close()
	a.file = nil
	a.enc = nil
	return err
}
