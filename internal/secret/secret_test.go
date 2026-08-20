package secret

import (
	"strings"
	"testing"
)

// TestHashVerifyRoundtrip проверяет базовый цикл хэширования и проверки пароля.
func TestHashVerifyRoundtrip(t *testing.T) {
	const pw = "п@роль-с-Юникодом-42"

	h, err := HashPassword(pw)
	if err != nil {
		t.Fatalf("HashPassword: %v", err)
	}
	if strings.Contains(h, pw) {
		t.Fatal("хэш не должен содержать исходный пароль")
	}
	if !VerifyPassword(h, pw) {
		t.Error("верный пароль должен приниматься")
	}
	if VerifyPassword(h, pw+"x") {
		t.Error("неверный пароль должен отвергаться")
	}
	if VerifyPassword(h, "") {
		t.Error("пустой пароль должен отвергаться")
	}
}

// TestHashIsSalted проверяет, что одинаковые пароли дают разные хэши.
// Без соли одинаковые пароли разных пользователей были бы видны как совпадение.
func TestHashIsSalted(t *testing.T) {
	h1, _ := HashPassword("одинаковый")
	h2, _ := HashPassword("одинаковый")
	if h1 == h2 {
		t.Error("два хэша одного пароля не должны совпадать — соль не применяется")
	}
	if !VerifyPassword(h1, "одинаковый") || !VerifyPassword(h2, "одинаковый") {
		t.Error("оба хэша должны проверяться успешно")
	}
}

// TestVerifyRejectsMalformed проверяет устойчивость к испорченным хэшам.
// Проверка не должна паниковать ни при каком мусоре на входе.
func TestVerifyRejectsMalformed(t *testing.T) {
	bad := []string{
		"", "мусор", "pbkdf2-sha256", "pbkdf2-sha256$abc$x$y",
		"pbkdf2-sha256$1000$!!!$!!!", "bcrypt$10$соль$хэш",
		"pbkdf2-sha256$0$c29sdA$aGFzaA", "$$$",
	}
	for _, h := range bad {
		if VerifyPassword(h, "любой") {
			t.Errorf("испорченный хэш %q не должен приниматься", h)
		}
		if ValidHashFormat(h) {
			t.Errorf("испорченный хэш %q не должен считаться корректным по формату", h)
		}
	}
}

// TestValidHashFormat проверяет распознавание корректного формата.
func TestValidHashFormat(t *testing.T) {
	h, _ := HashPassword("x")
	if !ValidHashFormat(h) {
		t.Errorf("свежий хэш должен считаться корректным: %q", h)
	}
	if !strings.HasPrefix(h, "pbkdf2-sha256$") {
		t.Errorf("формат должен начинаться с имени алгоритма, чтобы его можно было сменить: %q", h)
	}
}

// TestHashToken проверяет детерминированность и необратимость хэша токена.
func TestHashToken(t *testing.T) {
	const tok = "секретный-токен"
	h1, h2 := HashToken(tok), HashToken(tok)
	if h1 != h2 {
		t.Error("хэш токена должен быть детерминированным")
	}
	if len(h1) != 64 {
		t.Errorf("ожидался hex SHA-256 длиной 64 символа, получено %d", len(h1))
	}
	if strings.Contains(h1, tok) {
		t.Error("хэш не должен содержать исходный токен")
	}
	if HashToken(tok) == HashToken(tok+"x") {
		t.Error("разные токены должны давать разные хэши")
	}
}

// TestEqualConstantTime проверяет корректность сравнения.
func TestEqualConstantTime(t *testing.T) {
	if !EqualConstantTime("одинаково", "одинаково") {
		t.Error("равные строки должны считаться равными")
	}
	if EqualConstantTime("а", "б") {
		t.Error("разные строки не должны считаться равными")
	}
	if EqualConstantTime("короткая", "длинная строка") {
		t.Error("строки разной длины не должны считаться равными")
	}
}

// TestNewTokenUnique проверяет, что генератор не повторяется.
func TestNewTokenUnique(t *testing.T) {
	seen := map[string]bool{}
	for i := 0; i < 500; i++ {
		tok, err := NewToken()
		if err != nil {
			t.Fatalf("NewToken: %v", err)
		}
		if len(tok) < 40 {
			t.Fatalf("токен слишком короткий: %d символов", len(tok))
		}
		if seen[tok] {
			t.Fatal("генератор выдал повторяющийся токен")
		}
		seen[tok] = true
	}
}

// TestRedactHidesValue проверяет, что маскирование не раскрывает секрет,
// но позволяет сопоставлять значения между собой.
func TestRedactHidesValue(t *testing.T) {
	const s = "очень-секретное-значение"
	r := Redact(s)

	if strings.Contains(r, s) {
		t.Fatalf("маскированное значение не должно содержать исходное: %q", r)
	}
	if r != Redact(s) {
		t.Error("маскирование одного значения должно давать одинаковый результат")
	}
	if r == Redact(s+"x") {
		t.Error("разные значения должны маскироваться по-разному")
	}
	if Redact("") != "<пусто>" {
		t.Errorf("пустое значение должно помечаться явно, получено %q", Redact(""))
	}
}
