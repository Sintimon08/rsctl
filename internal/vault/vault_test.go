package vault

import (
	"testing"
	"time"

	"github.com/rsctl/rsctl/internal/certstore"
)

// TestShouldRotate проверяет порог перевыпуска сертификата.
//
// Решение принимается по доле прожитого срока действия, а не по TTL аренды:
// это переживает перезапуск процесса и рассинхронизацию с Vault.
func TestShouldRotate(t *testing.T) {
	now := time.Now()
	mk := func(elapsed, total time.Duration) *certstore.Entry {
		return &certstore.Entry{
			NotBefore: now.Add(-elapsed),
			NotAfter:  now.Add(total - elapsed),
		}
	}

	cases := []struct {
		name   string
		entry  *certstore.Entry
		ratio  float64
		jitter float64
		want   bool
	}{
		{"свежий сертификат не ротируется", mk(time.Hour, 100*time.Hour), 0.66, 0, false},
		{"на половине срока ещё рано", mk(50*time.Hour, 100*time.Hour), 0.66, 0, false},
		{"на двух третях пора", mk(67*time.Hour, 100*time.Hour), 0.66, 0, true},
		{"почти истёк — точно пора", mk(99*time.Hour, 100*time.Hour), 0.66, 0, true},
		{"отсутствующий сертификат требует выпуска", nil, 0.66, 0, true},
		{"отрицательный сдвиг приближает ротацию", mk(62*time.Hour, 100*time.Hour), 0.66, -0.05, true},
		{"положительный сдвиг отдаляет ротацию", mk(67*time.Hour, 100*time.Hour), 0.66, 0.05, false},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := shouldRotate(c.entry, c.ratio, c.jitter); got != c.want {
				t.Errorf("shouldRotate = %v, ожидалось %v", got, c.want)
			}
		})
	}
}

// TestShouldRotateClampsThreshold проверяет, что порог удерживается в разумных
// границах: даже абсурдные значения из конфигурации не приводят ни к ротации
// на каждом тике, ни к её отсутствию до самого истечения.
func TestShouldRotateClampsThreshold(t *testing.T) {
	now := time.Now()
	half := &certstore.Entry{NotBefore: now.Add(-50 * time.Hour), NotAfter: now.Add(50 * time.Hour)}

	if !shouldRotate(half, -5, 0) {
		t.Error("при отрицательном пороге он должен подниматься до нижней границы и давать ротацию")
	}
	if shouldRotate(half, 5, 0) {
		t.Error("при пороге выше единицы он должен опускаться до 0.95, а не ротировать на половине срока")
	}
}

// TestMergeSecrets проверяет правила наложения значений Vault на резервные.
func TestMergeSecrets(t *testing.T) {
	base := Secrets{
		AdminUsername:     "admin",
		AdminPasswordHash: "хэш-из-конфига",
		APITokenHashes:    []string{"токен-из-конфига"},
		Content:           map[string]string{"a": "из-конфига", "b": "только-в-конфиге"},
		Source:            "fallback",
	}

	t.Run("пустые значения не затирают резервные", func(t *testing.T) {
		got := mergeSecrets(base, Secrets{Source: "vault"})
		if got.AdminPasswordHash != "хэш-из-конфига" {
			t.Error("пустой пароль из Vault не должен затирать резервный: иначе частично "+
				"заполненное хранилище лишило бы доступа к панели, получено:", got.AdminPasswordHash)
		}
		if len(got.APITokenHashes) != 1 || got.APITokenHashes[0] != "токен-из-конфига" {
			t.Error("пустой список токенов не должен затирать резервный")
		}
	})

	t.Run("заданные значения перекрывают резервные", func(t *testing.T) {
		got := mergeSecrets(base, Secrets{
			AdminUsername:     "operator",
			AdminPasswordHash: "хэш-из-vault",
			Source:            "vault",
		})
		if got.AdminUsername != "operator" || got.AdminPasswordHash != "хэш-из-vault" {
			t.Errorf("значения из Vault должны перекрывать резервные, получено %+v", got)
		}
	})

	t.Run("список токенов заменяется целиком", func(t *testing.T) {
		got := mergeSecrets(base, Secrets{APITokenHashes: []string{"новый"}, Source: "vault"})
		if len(got.APITokenHashes) != 1 || got.APITokenHashes[0] != "новый" {
			t.Errorf("токены из Vault должны заменять резервные целиком, иначе отозванный "+
				"в Vault токен продолжал бы работать из старой записи; получено %v", got.APITokenHashes)
		}
	})

	t.Run("контент сливается по ключам", func(t *testing.T) {
		got := mergeSecrets(base, Secrets{
			Content: map[string]string{"a": "из-vault", "c": "только-в-vault"},
			Source:  "vault",
		})
		if got.Content["a"] != "из-vault" {
			t.Error("ключ из Vault должен перекрывать резервный")
		}
		if got.Content["b"] != "только-в-конфиге" {
			t.Error("ключ, которого нет в Vault, должен сохраниться из резерва")
		}
		if got.Content["c"] != "только-в-vault" {
			t.Error("новый ключ из Vault должен добавиться")
		}
	})

	t.Run("исходный набор не мутируется", func(t *testing.T) {
		_ = mergeSecrets(base, Secrets{Content: map[string]string{"a": "изменено"}, Source: "vault"})
		if base.Content["a"] != "из-конфига" {
			t.Error("mergeSecrets не должен изменять переданный резервный набор")
		}
	})
}

// TestCacheKeepsLastGood проверяет, что кэш отдаёт последние валидные значения.
// Это то свойство, благодаря которому недоступность Vault не роняет мишень.
func TestCacheKeepsLastGood(t *testing.T) {
	c := NewCache()

	if _, ok := c.Get(); ok {
		t.Fatal("пустой кэш не должен сообщать о наличии значений")
	}

	c.Set(Secrets{AdminPasswordHash: "первый", Content: map[string]string{"k": "v1"}})
	got, ok := c.Get()
	if !ok || got.AdminPasswordHash != "первый" {
		t.Fatalf("кэш не вернул сохранённое значение: %+v", got)
	}
	if v, ok := c.Content("k"); !ok || v != "v1" {
		t.Fatalf("контент из кэша: получено %q, ok=%v", v, ok)
	}

	// Изменение возвращённой копии не должно влиять на кэш.
	got.Content["k"] = "испорчено"
	if v, _ := c.Content("k"); v != "v1" {
		t.Error("Get должен возвращать копию, а не ссылку на внутреннее состояние")
	}
}

// TestToInt64 проверяет разбор числовых полей из ответов Vault,
// которые приходят в разных представлениях в зависимости от версии API.
func TestToInt64(t *testing.T) {
	cases := []struct {
		in   any
		want int64
	}{
		{int(42), 42},
		{int64(42), 42},
		{float64(42), 42},
		{"42", 42},
		{" 42 ", 42},
		{"не число", 0},
		{nil, 0},
	}
	for _, c := range cases {
		if got := toInt64(c.in); got != c.want {
			t.Errorf("toInt64(%#v) = %d, ожидалось %d", c.in, got, c.want)
		}
	}
}

// TestListField проверяет разбор списков, которые Vault отдаёт то массивом,
// то строкой через запятую.
func TestListField(t *testing.T) {
	data := map[string]any{
		"строкой": "a, b ,c",
		"массив":  []any{"x", "y"},
		"пусто":   "",
		"мусор":   42,
	}
	if got := listField(data, "строкой"); len(got) != 3 || got[0] != "a" || got[2] != "c" {
		t.Errorf("разбор строки через запятую: %v", got)
	}
	if got := listField(data, "массив"); len(got) != 2 || got[1] != "y" {
		t.Errorf("разбор массива: %v", got)
	}
	if got := listField(data, "пусто"); len(got) != 0 {
		t.Errorf("пустая строка должна давать пустой список, получено %v", got)
	}
	if got := listField(data, "мусор"); got != nil {
		t.Errorf("неподдерживаемый тип должен давать nil, получено %v", got)
	}
	if got := listField(data, "нет-ключа"); got != nil {
		t.Errorf("отсутствующий ключ должен давать nil, получено %v", got)
	}
}

// TestWithJitterStaysPositive проверяет, что разброс не даёт отрицательных пауз.
func TestWithJitterStaysPositive(t *testing.T) {
	for i := 0; i < 200; i++ {
		if d := withJitter(time.Second); d < 0 {
			t.Fatalf("получена отрицательная пауза: %v", d)
		}
	}
	if d := withJitter(0); d != 0 {
		t.Errorf("нулевая пауза должна оставаться нулевой, получено %v", d)
	}
}

// TestNextBackoff проверяет удвоение задержки с ограничением сверху.
func TestNextBackoff(t *testing.T) {
	d := time.Second
	for i := 0; i < 20; i++ {
		d = nextBackoff(d, 5*time.Minute)
	}
	if d != 5*time.Minute {
		t.Errorf("задержка должна упираться в максимум, получено %v", d)
	}
}
