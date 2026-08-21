package payload

import "testing"

// TestFillIsDeterministic — обе стороны обязаны получить одни и те же байты
// из одного числа: на этом стоит вся сверка длинных передач.
func TestFillIsDeterministic(t *testing.T) {
	a := make([]byte, 1000)
	b := make([]byte, 1000)
	Fill(a, 0, 42)
	Fill(b, 0, 42)
	for i := range a {
		if a[i] != b[i] {
			t.Fatalf("расхождение на байте %d", i)
		}
	}
}

// TestFillRandomAccess — содержимое куска не должно зависеть от того, читали
// ли предыдущие: иначе мишень не смогла бы отдавать поток без состояния.
func TestFillRandomAccess(t *testing.T) {
	whole := make([]byte, 4096)
	Fill(whole, 0, 7)

	for _, off := range []int64{0, 1, 7, 8, 9, 100, 1023, 4000} {
		part := make([]byte, 64)
		Fill(part, off, 7)
		for i := range part {
			if int(off)+i >= len(whole) {
				break
			}
			if part[i] != whole[int(off)+i] {
				t.Fatalf("смещение %d: расхождение на байте %d", off, i)
			}
		}
	}
}

func TestEqual(t *testing.T) {
	buf := make([]byte, 512)
	Fill(buf, 128, 99)
	if got := Equal(buf, 128, 99); got != -1 {
		t.Fatalf("совпадающее содержимое отвергнуто на смещении %d", got)
	}
	// Подмена одного байта обязана находиться, и именно на своём месте.
	buf[300]++
	if got := Equal(buf, 128, 99); got != 128+300 {
		t.Fatalf("расхождение найдено на %d вместо %d", got, 128+300)
	}
	// Другое зерно — другое содержимое.
	if Equal(buf, 128, 100) == -1 {
		t.Fatal("содержимое другого зерна должно отличаться")
	}
}

// TestNotCompressible — содержимое не должно быть сжимаемым: иначе замер
// пропускной способности мерил бы работу сжатия, а не сети.
func TestNotCompressible(t *testing.T) {
	buf := make([]byte, 8192)
	Fill(buf, 0, 1)
	counts := map[byte]int{}
	for _, b := range buf {
		counts[b]++
	}
	if len(counts) < 200 {
		t.Fatalf("в восьми килобайтах встретилось лишь %d различных значений байта", len(counts))
	}
}
