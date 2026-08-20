package router

import (
	"testing"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// stubResolver отдаёт тело как есть — тестам содержимое не важно.
type stubResolver struct{}

func (stubResolver) ResolveBody(b model.Body) ([]byte, error) { return []byte(b.Value), nil }

// build собирает снимок из компактного описания.
func build(t *testing.T, routes []*model.Route, responses []*model.Response) *Snapshot {
	t.Helper()
	snap, _, err := Build(BuildInput{
		Listeners: []*model.Listener{{ID: "l1", Proto: model.ProtoHTTP, Port: 80, Enabled: true}},
		Routes:    routes,
		Responses: responses,
		Health:    model.HealthState{Ready: true},
		Resolver:  stubResolver{},
		Metrics:   metrics.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("Build вернул ошибку: %v", err)
	}
	return snap
}

func resp(id string, code int) *model.Response {
	return &model.Response{ID: id, StatusCode: code, Body: model.Body{Mode: model.BodyInline, Value: id}}
}

func route(id, path string, mt model.MatchType, ref string, prio int) *model.Route {
	return &model.Route{ID: id, ListenerID: "l1", Path: path, MatchType: mt, ResponseRef: ref, Priority: prio, Enabled: true}
}

// TestExactBeatsPrefix проверяет, что при равном приоритете точное совпадение
// выигрывает у префиксного — иначе широкий префикс затенял бы частные пути.
func TestExactBeatsPrefix(t *testing.T) {
	snap := build(t,
		[]*model.Route{
			route("pfx", "/api/", model.MatchPrefix, "r-pfx", 0),
			route("exact", "/api/health", model.MatchExact, "r-exact", 0),
		},
		[]*model.Response{resp("r-pfx", 200), resp("r-exact", 204)},
	)

	got := snap.LookupRoute("l1", "GET", "/api/health")
	if got == nil || got.ID != "exact" {
		t.Fatalf("для /api/health ожидался маршрут exact, получено %v", got)
	}
	got = snap.LookupRoute("l1", "GET", "/api/other")
	if got == nil || got.ID != "pfx" {
		t.Fatalf("для /api/other ожидался маршрут pfx, получено %v", got)
	}
}

// TestPriorityBeatsSpecificity проверяет, что явно заданный приоритет
// перекрывает специфичность. Это тот случай, ради которого в таблице есть
// быстрый путь по точным совпадениям с проверкой maxNonExactPriority:
// без неё точное совпадение вернулось бы, не заметив более приоритетный regex.
func TestPriorityBeatsSpecificity(t *testing.T) {
	snap := build(t,
		[]*model.Route{
			route("exact", "/x", model.MatchExact, "r-exact", 0),
			route("rx", "^/x$", model.MatchRegex, "r-rx", 10),
		},
		[]*model.Response{resp("r-exact", 200), resp("r-rx", 418)},
	)

	got := snap.LookupRoute("l1", "GET", "/x")
	if got == nil || got.ID != "rx" {
		t.Fatalf("ожидался приоритетный regex-маршрут rx, получено %v", got)
	}
}

// TestLongerPrefixWins проверяет упорядочивание префиксов по длине.
func TestLongerPrefixWins(t *testing.T) {
	snap := build(t,
		[]*model.Route{
			route("short", "/a/", model.MatchPrefix, "r1", 0),
			route("long", "/a/b/", model.MatchPrefix, "r2", 0),
		},
		[]*model.Response{resp("r1", 200), resp("r2", 201)},
	)
	got := snap.LookupRoute("l1", "GET", "/a/b/c")
	if got == nil || got.ID != "long" {
		t.Fatalf("ожидался более длинный префикс long, получено %v", got)
	}
}

// TestMethodFiltering проверяет, что маршрут с заданным методом не срабатывает
// на другом методе, а запасной маршрут без метода при этом подхватывает запрос.
func TestMethodFiltering(t *testing.T) {
	post := route("post", "/x", model.MatchExact, "r-post", 0)
	post.Method = "POST"
	any := route("any", "/x", model.MatchExact, "r-any", 0)

	snap := build(t, []*model.Route{post, any}, []*model.Response{resp("r-post", 201), resp("r-any", 200)})

	if got := snap.LookupRoute("l1", "POST", "/x"); got == nil || got.ID != "post" {
		t.Fatalf("для POST ожидался маршрут post, получено %v", got)
	}
	if got := snap.LookupRoute("l1", "GET", "/x"); got == nil || got.ID != "any" {
		t.Fatalf("для GET ожидался маршрут any, получено %v", got)
	}
}

// TestDisabledRouteIgnored проверяет, что выключенный маршрут не попадает в снимок.
func TestDisabledRouteIgnored(t *testing.T) {
	r := route("off", "/x", model.MatchExact, "r1", 0)
	r.Enabled = false
	snap := build(t, []*model.Route{r}, []*model.Response{resp("r1", 200)})
	if got := snap.LookupRoute("l1", "GET", "/x"); got != nil {
		t.Fatalf("выключенный маршрут не должен совпадать, получено %v", got)
	}
}

// TestMissingResponseIsWarningNotError проверяет, что ссылка на несуществующий
// ответ не роняет сборку: маршрут пропускается, остальные продолжают работать.
func TestMissingResponseIsWarningNotError(t *testing.T) {
	snap, warnings, err := Build(BuildInput{
		Listeners: []*model.Listener{{ID: "l1", Proto: model.ProtoHTTP, Port: 80, Enabled: true}},
		Routes:    []*model.Route{route("broken", "/x", model.MatchExact, "нет-такого", 0)},
		Responses: nil,
		Resolver:  stubResolver{},
		Metrics:   metrics.NewRegistry(),
	})
	if err != nil {
		t.Fatalf("сборка не должна падать из-за битой ссылки: %v", err)
	}
	if len(warnings) == 0 {
		t.Fatal("ожидалось предупреждение о несуществующем ответе")
	}
	if got := snap.LookupRoute("l1", "GET", "/x"); got != nil {
		t.Fatal("маршрут с битой ссылкой не должен совпадать")
	}
}

// TestAtomicSwap проверяет, что подмена снимка меняет результат поиска
// и увеличивает номер поколения.
func TestAtomicSwap(t *testing.T) {
	r := New()
	v1 := r.Load().Version

	snap := build(t, []*model.Route{route("a", "/a", model.MatchExact, "r1", 0)},
		[]*model.Response{resp("r1", 200)})
	r.Store(snap)

	if r.Load().Version <= v1 {
		t.Fatal("номер поколения снимка должен возрастать")
	}
	if got := r.Load().LookupRoute("l1", "GET", "/a"); got == nil {
		t.Fatal("после подмены снимка маршрут должен находиться")
	}
}

// TestSniffContentType проверяет автоопределение типа содержимого.
func TestSniffContentType(t *testing.T) {
	cases := map[string]string{
		"<!DOCTYPE html><html>": "text/html; charset=utf-8",
		`{"a":1}`:               "application/json",
		"[1,2]":                 "application/json",
		"просто текст":          "text/plain; charset=utf-8",
		"":                      "text/plain; charset=utf-8",
	}
	for body, want := range cases {
		if got := sniffContentType([]byte(body)); got != want {
			t.Errorf("для %q ожидалось %q, получено %q", body, want, got)
		}
	}
}
