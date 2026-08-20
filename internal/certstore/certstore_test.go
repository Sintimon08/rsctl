package certstore

import (
	"crypto/tls"
	"errors"
	"net"
	"sync"
	"testing"
	"time"
)

// makeEntry выпускает самоподписанный сертификат и оборачивает его в Entry.
func makeEntry(t *testing.T, cn string) *Entry {
	t.Helper()
	certPEM, keyPEM, err := GenerateSelfSigned(cn, []string{"localhost"}, []string{"127.0.0.1"}, time.Hour)
	if err != nil {
		t.Fatalf("GenerateSelfSigned: %v", err)
	}
	e, err := EntryFromPEM(certPEM, keyPEM, "self_signed")
	if err != nil {
		t.Fatalf("EntryFromPEM: %v", err)
	}
	return e
}

// TestGenerateSelfSignedIsUsable проверяет, что выпущенный сертификат
// разбирается и содержит ожидаемые имена.
func TestGenerateSelfSignedIsUsable(t *testing.T) {
	e := makeEntry(t, "rsctl.test")

	if e.Cert == nil || e.Cert.Leaf == nil {
		t.Fatal("сертификат должен быть разобран, включая лист")
	}
	if e.Cert.Leaf.Subject.CommonName != "rsctl.test" {
		t.Errorf("CN = %q, ожидалось rsctl.test", e.Cert.Leaf.Subject.CommonName)
	}
	if e.NotAfter.Before(time.Now()) {
		t.Error("срок действия должен быть в будущем")
	}
	if e.Serial == "" {
		t.Error("серийный номер должен быть заполнен — по нему видно факт ротации")
	}

	var foundIP bool
	for _, ip := range e.Cert.Leaf.IPAddresses {
		if ip.Equal(net.ParseIP("127.0.0.1")) {
			foundIP = true
		}
	}
	if !foundIP {
		t.Error("IP SAN 127.0.0.1 не попал в сертификат")
	}
}

// TestEntryFromPEMRejectsGarbage проверяет отказ на некорректном входе.
func TestEntryFromPEMRejectsGarbage(t *testing.T) {
	if _, err := EntryFromPEM("не-pem", "тоже-не-pem", "static"); err == nil {
		t.Error("некорректный PEM должен приводить к ошибке")
	}
	if _, err := EntryFromPEM("", "", "static"); err == nil {
		t.Error("пустой PEM должен приводить к ошибке")
	}
}

// TestHolderAtomicSwap — центральная проверка механизма горячей ротации:
// подмена сертификата меняет то, что отдаёт GetCertificate, и увеличивает
// счётчик ротаций, не требуя перезапуска слушателя.
func TestHolderAtomicSwap(t *testing.T) {
	h := NewHolder("web")

	if _, err := h.GetCertificate(&tls.ClientHelloInfo{}); err == nil {
		t.Error("до загрузки сертификата GetCertificate должен возвращать ошибку")
	}

	first := makeEntry(t, "первый")
	h.Set(first)

	if h.Rotations() != 0 {
		t.Error("первая установка сертификата не является ротацией")
	}
	got, err := h.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || got != first.Cert {
		t.Fatalf("GetCertificate вернул не тот сертификат: %v", err)
	}

	second := makeEntry(t, "второй")
	h.Set(second)

	if h.Rotations() != 1 {
		t.Errorf("после замены счётчик ротаций = %d, ожидалась 1", h.Rotations())
	}
	got, _ = h.GetCertificate(&tls.ClientHelloInfo{})
	if got != second.Cert {
		t.Error("после подмены GetCertificate должен отдавать новый сертификат")
	}
	if first.Serial == second.Serial {
		t.Error("два выпуска должны иметь разные серийные номера")
	}
}

// TestHolderErrorDoesNotDropCert проверяет, что зафиксированная ошибка
// обновления не отбирает действующий сертификат: он обязан продолжать
// обслуживать соединения до истечения срока.
func TestHolderErrorDoesNotDropCert(t *testing.T) {
	h := NewHolder("web")
	e := makeEntry(t, "рабочий")
	h.Set(e)

	h.SetError(errors.New("Vault недоступен"))

	got, err := h.GetCertificate(&tls.ClientHelloInfo{})
	if err != nil || got != e.Cert {
		t.Error("после ошибки обновления действующий сертификат должен остаться доступным")
	}
	msg, at := h.LastError()
	if msg != "Vault недоступен" || at.IsZero() {
		t.Errorf("ошибка не зафиксирована: %q, %v", msg, at)
	}

	// Успешная установка должна снимать признак ошибки.
	h.Set(makeEntry(t, "новый"))
	if msg, _ := h.LastError(); msg != "" {
		t.Errorf("успешное обновление должно очищать ошибку, осталось %q", msg)
	}
}

// TestHolderConcurrentSwap проверяет, что чтение и подмена сертификата
// безопасны при конкурентном доступе — именно так это происходит в бою:
// ротатор пишет, обработчики рукопожатий читают.
func TestHolderConcurrentSwap(t *testing.T) {
	h := NewHolder("web")
	h.Set(makeEntry(t, "старт"))

	stop := make(chan struct{})
	var wg sync.WaitGroup

	// Читатели имитируют TLS-рукопожатия.
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
					if c, err := h.GetCertificate(&tls.ClientHelloInfo{}); err != nil || c == nil {
						t.Error("чтение сертификата не должно давать сбоя во время ротации")
						return
					}
				}
			}
		}()
	}

	// Писатель имитирует ротатор.
	e1, e2 := makeEntry(t, "a"), makeEntry(t, "b")
	wg.Add(1)
	go func() {
		defer wg.Done()
		for i := 0; i < 200; i++ {
			if i%2 == 0 {
				h.Set(e1)
			} else {
				h.Set(e2)
			}
		}
		close(stop)
	}()

	wg.Wait()
	if h.Rotations() < 200 {
		t.Errorf("ожидалось не менее 200 ротаций, получено %d", h.Rotations())
	}
}

// TestStoreLifecycle проверяет работу реестра держателей.
func TestStoreLifecycle(t *testing.T) {
	s := NewStore()

	a := s.Holder("web")
	if b := s.Holder("web"); a != b {
		t.Error("повторный запрос должен давать тот же держатель")
	}
	if _, ok := s.Lookup("нет-такого"); ok {
		t.Error("Lookup не должен создавать держатель")
	}
	s.Holder("api")

	ids := s.IDs()
	if len(ids) != 2 || ids[0] != "api" || ids[1] != "web" {
		t.Errorf("список должен быть отсортирован: %v", ids)
	}

	s.Delete("web")
	if _, ok := s.Lookup("web"); ok {
		t.Error("после удаления держатель не должен находиться")
	}
	if len(s.All()) != 1 {
		t.Error("в реестре должен остаться один держатель")
	}
}

// TestTLSConfigDefaults проверяет параметры собираемой конфигурации TLS.
func TestTLSConfigDefaults(t *testing.T) {
	h := NewHolder("web")
	h.Set(makeEntry(t, "x"))

	c := TLSConfig(h, "", nil)
	if c.MinVersion != tls.VersionTLS12 {
		t.Errorf("минимальная версия по умолчанию должна быть TLS 1.2, получено %x", c.MinVersion)
	}
	if len(c.NextProtos) != 2 || c.NextProtos[0] != "h2" {
		t.Errorf("по умолчанию ALPN должен согласовывать h2 и http/1.1, получено %v", c.NextProtos)
	}
	if c.GetCertificate == nil {
		t.Error("конфигурация обязана отдавать сертификат через колбэк, иначе горячая ротация невозможна")
	}

	c13 := TLSConfig(h, "1.3", []string{"http/1.1"})
	if c13.MinVersion != tls.VersionTLS13 {
		t.Error("должна применяться заданная минимальная версия")
	}
	if len(c13.NextProtos) != 1 {
		t.Error("должен применяться заданный список ALPN")
	}
}
