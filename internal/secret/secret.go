// Package secret содержит примитивы работы с секретами: хэширование паролей,
// сравнение токенов за постоянное время и маскирование значений для логов.
//
// Хэширование пароля использует PBKDF2-HMAC-SHA256 из стандартной библиотеки
// (доступен начиная с Go 1.24). Это сознательный выбор: он избавляет от внешней
// зависимости и позволяет собирать полностью статический бинарник. Argon2id был
// бы предпочтительнее по стойкости к GPU-перебору, но требует golang.org/x/crypto;
// при необходимости алгоритм заменяется точечно — формат хэша содержит его имя.
package secret

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"
)

// DefaultIterations — число итераций PBKDF2 по умолчанию.
const DefaultIterations = 210_000

const (
	algPBKDF2  = "pbkdf2-sha256"
	saltLen    = 16
	keyLen     = 32
	hashFields = 4
)

// HashPassword возвращает строковое представление хэша пароля.
// Формат: pbkdf2-sha256$<итерации>$<соль base64>$<хэш base64>.
func HashPassword(plain string) (string, error) {
	salt := make([]byte, saltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("генерация соли: %w", err)
	}
	key, err := pbkdf2.Key(sha256.New, plain, salt, DefaultIterations, keyLen)
	if err != nil {
		return "", fmt.Errorf("вычисление PBKDF2: %w", err)
	}
	return fmt.Sprintf("%s$%d$%s$%s",
		algPBKDF2,
		DefaultIterations,
		base64.RawStdEncoding.EncodeToString(salt),
		base64.RawStdEncoding.EncodeToString(key),
	), nil
}

// VerifyPassword сверяет пароль с хэшем за постоянное время.
func VerifyPassword(hash, plain string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != hashFields || parts[0] != algPBKDF2 {
		return false
	}
	iter, err := strconv.Atoi(parts[1])
	if err != nil || iter <= 0 {
		return false
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil {
		return false
	}
	got, err := pbkdf2.Key(sha256.New, plain, salt, iter, len(want))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(got, want) == 1
}

// ValidHashFormat проверяет, что строка похожа на корректный хэш пароля.
func ValidHashFormat(hash string) bool {
	parts := strings.Split(hash, "$")
	if len(parts) != hashFields || parts[0] != algPBKDF2 {
		return false
	}
	// Число итераций должно быть положительным: иначе VerifyPassword такой хэш
	// отвергнет, и конфигурация, прошедшая проверку, привела бы к тому,
	// что вход в панель был бы невозможен без единого сообщения об ошибке.
	if iter, err := strconv.Atoi(parts[1]); err != nil || iter <= 0 {
		return false
	}
	if _, err := base64.RawStdEncoding.DecodeString(parts[2]); err != nil {
		return false
	}
	_, err := base64.RawStdEncoding.DecodeString(parts[3])
	return err == nil
}

// HashToken возвращает hex-представление SHA-256 от токена.
// Токены хранятся только в виде хэшей — исходное значение нигде не сохраняется.
func HashToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	return hex.EncodeToString(sum[:])
}

// EqualConstantTime сравнивает две строки за постоянное время.
func EqualConstantTime(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewToken генерирует случайный токен, пригодный для использования как bearer.
func NewToken() (string, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("генерация токена: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// Redact маскирует секрет для безопасного вывода в лог или UI.
// Возвращает описание вида "<скрыто, 43 симв., sha256:1a2b3c4d>", чтобы можно
// было сопоставить значения между собой, не раскрывая их.
func Redact(s string) string {
	if s == "" {
		return "<пусто>"
	}
	sum := sha256.Sum256([]byte(s))
	return fmt.Sprintf("<скрыто, %d симв., sha256:%s>", len(s), hex.EncodeToString(sum[:4]))
}
