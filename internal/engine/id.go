package engine

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// newID генерирует идентификатор объекта управления вида "lsn-3f2a1b4c".
//
// Идентификаторы задаются пользователем в подавляющем большинстве случаев;
// эта функция нужна лишь тогда, когда клиент API создал объект, не указав id.
func newID(prefix string) string {
	buf := make([]byte, 4)
	if _, err := rand.Read(buf); err != nil {
		// Источник случайности недоступен — используем время.
		// Уникальность в пределах процесса всё равно обеспечивается.
		return fmt.Sprintf("%s-%x", prefix, time.Now().UnixNano())
	}
	return prefix + "-" + hex.EncodeToString(buf)
}
