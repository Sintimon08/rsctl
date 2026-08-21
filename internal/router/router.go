// Package router реализует таблицу маршрутизации HTTP-запросов.
//
// Модель конкурентного доступа: таблица неизменяема (immutable). Любое
// изменение конфигурации собирает новый снимок целиком и атомарно подменяет
// указатель (copy-on-write). Благодаря этому обработчик запроса никогда не
// берёт мьютекс — он делает одну атомарную загрузку указателя и дальше читает
// структуру, которую никто уже не модифицирует.
package router

import (
	"fmt"
	"net/textproto"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"sync/atomic"

	"github.com/rsctl/rsctl/internal/metrics"
	"github.com/rsctl/rsctl/internal/model"
)

// CompiledResponse — заранее подготовленный ответ.
// Тело уже материализовано в байты, заголовки разобраны: на горячем пути
// не остаётся ни аллокаций разбора, ни обращений к диску или Vault.
type CompiledResponse struct {
	ID            string
	StatusCode    int
	ContentType   string
	Headers       []model.Header
	Body          []byte
	DelayMS       int
	DelayJitterMS int

	// Fault непуст, если ответ ломается способом, который нельзя выразить
	// кодом: пустой ответ, мусор, обрыв тела, молчание, сброс.
	Fault *model.FaultSpec
	// Echo непуст, если вместо тела возвращается описание запроса.
	Echo *model.EchoSpec
	// WebSocket непуст, если ответ — апгрейд до WebSocket.
	WebSocket *model.WebSocketSpec
	// SessionCookie непуст, если мишень выдаёт собственную сессионную куку.
	SessionCookie *model.SessionCookieSpec

	// Stream непуст, если тело отдаётся потоком. Тогда Body пуст: содержимое
	// вычисляется на лету и в памяти не задерживается.
	Stream *model.StreamSpec
	// StreamSize и StreamSeed описывают вычисляемое содержимое.
	StreamSize int64
	StreamSeed uint64

	// FixedHeaders — заголовки ответа, готовые к прямой записи в карту.
	//
	// Собираются здесь, а не на горячем пути, потому что http.Header.Set на
	// каждый заголовок приводит имя к каноническому виду и заводит срез под
	// значение. Для ответа, который не меняется от запроса к запросу, это
	// работа с заранее известным результатом: имена уже канонические, срезы
	// уже созданы, и обработчику остаётся присваивание в карту.
	//
	// Пуст, если ответ собирается динамически: у эха, потока и поломок
	// заголовки зависят от запроса, и подставить готовые нечем.
	FixedHeaders map[string][]string
}

// canonicalHeaderKey приводит имя заголовка к каноническому виду один раз,
// на этапе сборки снимка.
func canonicalHeaderKey(name string) string {
	return textproto.CanonicalMIMEHeaderKey(name)
}

// buildFixedHeaders собирает неизменную часть заголовков ответа.
//
// Content-Length попадает сюда же: для готового тела его длина известна
// заранее, и переводить её в строку на каждый ответ незачем.
func (c *CompiledResponse) buildFixedHeaders() {
	// Динамические ответы заголовки задают сами.
	if c.Echo != nil || c.WebSocket != nil || c.Fault != nil || c.SessionCookie != nil {
		return
	}
	h := make(map[string][]string, len(c.Headers)+2)
	if c.ContentType != "" {
		h["Content-Type"] = []string{c.ContentType}
	}
	for _, kv := range c.Headers {
		h[canonicalHeaderKey(kv.Name)] = []string{kv.Value}
	}
	switch {
	case c.Stream != nil && c.StreamSize > 0:
		h["Content-Length"] = []string{strconv.FormatInt(c.StreamSize, 10)}
	case len(c.Body) > 0:
		h["Content-Length"] = []string{strconv.Itoa(len(c.Body))}
	}
	c.FixedHeaders = h
}

// CompiledRoute — маршрут, готовый к сопоставлению.
type CompiledRoute struct {
	ID        string
	Method    string
	Path      string
	MatchType model.MatchType
	Priority  int
	Regex     *regexp.Regexp
	Response  *CompiledResponse
	Stats     *metrics.Stats
	// Health помечает маршрут проверкой здоровья: его запросы считаются
	// отдельно и деградация на него не действует.
	Health bool
}

// matches проверяет соответствие маршрута методу и пути.
func (r *CompiledRoute) matches(method, path string) bool {
	if r.Method != "" && r.Method != method {
		return false
	}
	switch r.MatchType {
	case model.MatchExact:
		return path == r.Path
	case model.MatchPrefix:
		return strings.HasPrefix(path, r.Path)
	case model.MatchRegex:
		return r.Regex != nil && r.Regex.MatchString(path)
	}
	return false
}

// specificity задаёт порядок разрешения при равном приоритете:
// точное совпадение важнее длинного префикса, длинный префикс важнее короткого,
// регулярное выражение — в последнюю очередь.
func (r *CompiledRoute) specificity() int {
	switch r.MatchType {
	case model.MatchExact:
		return 1_000_000
	case model.MatchPrefix:
		return 1_000 + len(r.Path)
	default:
		return len(r.Path)
	}
}

// listenerTable — таблица маршрутов одного слушателя.
type listenerTable struct {
	// exact — быстрый путь: точные совпадения по пути.
	exact map[string][]*CompiledRoute
	// ordered — все маршруты, отсортированные по (приоритет, специфичность) убыв.
	ordered []*CompiledRoute
	// maxNonExactPriority — максимальный приоритет среди префиксных и regex-маршрутов.
	// Если точное совпадение имеет приоритет не ниже, полный перебор не нужен.
	maxNonExactPriority int
	// hasNonExact сообщает, есть ли вообще нетривиальные маршруты.
	hasNonExact bool

	Default *CompiledResponse
	Stats   *metrics.Stats
}

// Snapshot — неизменяемый снимок всей маршрутизации.
type Snapshot struct {
	byListener map[string]*listenerTable
	// global — маршруты без привязки к слушателю, применяются ко всем HTTP-слушателям.
	global *listenerTable
	// Health — снимок управляемого состояния «здоровья».
	Health model.HealthState
	// Version — монотонный номер поколения снимка, полезен для отладки и UI.
	Version uint64
}

// LookupRoute ищет только явно заданный маршрут, не подставляя ответ по умолчанию.
// Разделение нужно, чтобы встроенные health-эндпоинты могли сработать после
// пользовательских маршрутов (их можно переопределить), но раньше ответа
// по умолчанию (иначе он бы их затенял).
func (s *Snapshot) LookupRoute(listenerID, method, path string) *CompiledRoute {
	if t := s.byListener[listenerID]; t != nil {
		if rt := t.lookup(method, path); rt != nil {
			return rt
		}
	}
	if s.global != nil {
		if rt := s.global.lookup(method, path); rt != nil {
			return rt
		}
	}
	return nil
}

// DefaultResponse возвращает ответ по умолчанию для слушателя.
func (s *Snapshot) DefaultResponse(listenerID string) *CompiledResponse {
	if t := s.byListener[listenerID]; t != nil && t.Default != nil {
		return t.Default
	}
	if s.global != nil && s.global.Default != nil {
		return s.global.Default
	}
	return nil
}

// Lookup находит подходящий ответ для запроса.
// Возвращает маршрут (может быть nil, если сработал ответ по умолчанию) и ответ.
func (s *Snapshot) Lookup(listenerID, method, path string) (*CompiledRoute, *CompiledResponse) {
	if t := s.byListener[listenerID]; t != nil {
		if rt := t.lookup(method, path); rt != nil {
			return rt, rt.Response
		}
	}
	if s.global != nil {
		if rt := s.global.lookup(method, path); rt != nil {
			return rt, rt.Response
		}
	}
	// Ответ по умолчанию: сначала у слушателя, затем глобальный.
	if t := s.byListener[listenerID]; t != nil && t.Default != nil {
		return nil, t.Default
	}
	if s.global != nil && s.global.Default != nil {
		return nil, s.global.Default
	}
	return nil, nil
}

// lookup ищет маршрут в таблице одного слушателя.
func (t *listenerTable) lookup(method, path string) *CompiledRoute {
	// Быстрый путь: точное совпадение.
	if cands := t.exact[path]; len(cands) > 0 {
		best := pickFirstMatching(cands, method, path)
		if best != nil && (!t.hasNonExact || best.Priority >= t.maxNonExactPriority) {
			return best
		}
		// Иначе нужен полный перебор: где-то есть маршрут с большим приоритетом.
	}
	if len(t.ordered) == 0 {
		return nil
	}
	return pickFirstMatching(t.ordered, method, path)
}

// pickFirstMatching возвращает первый подходящий маршрут из уже упорядоченного списка.
func pickFirstMatching(list []*CompiledRoute, method, path string) *CompiledRoute {
	for _, r := range list {
		if r.matches(method, path) {
			return r
		}
	}
	return nil
}

// Router держит текущий снимок маршрутизации.
type Router struct {
	cur     atomic.Pointer[Snapshot]
	version atomic.Uint64
}

// New создаёт роутер с пустым снимком.
func New() *Router {
	r := &Router{}
	r.cur.Store(&Snapshot{
		byListener: map[string]*listenerTable{},
		global:     &listenerTable{exact: map[string][]*CompiledRoute{}},
		Health:     model.HealthState{Ready: true},
	})
	return r
}

// Load возвращает текущий снимок. Горячий путь: одна атомарная загрузка.
func (r *Router) Load() *Snapshot { return r.cur.Load() }

// Store атомарно подменяет снимок.
func (r *Router) Store(s *Snapshot) {
	s.Version = r.version.Add(1)
	r.cur.Store(s)
}

// BodyResolver материализует тело ответа из его описания.
// Реализуется движком: умеет читать файлы и брать значения из кэша Vault.
type BodyResolver interface {
	ResolveBody(b model.Body) ([]byte, error)
}

// BuildInput — исходные данные для сборки снимка.
type BuildInput struct {
	Listeners []*model.Listener
	Routes    []*model.Route
	Responses []*model.Response
	Health    model.HealthState
	Resolver  BodyResolver
	Metrics   *metrics.Registry
}

// Build собирает новый неизменяемый снимок маршрутизации.
//
// Возвращает снимок и список нефатальных предупреждений (например, тело ответа
// не удалось прочитать — маршрут при этом отдаст пустое тело, но сервер не упадёт).
func Build(in BuildInput) (*Snapshot, []string, error) {
	var warnings []string

	// 1. Компилируем ответы.
	compiled := make(map[string]*CompiledResponse, len(in.Responses))
	for _, resp := range in.Responses {
		if err := resp.Validate(); err != nil {
			return nil, nil, err
		}
		var body []byte
		var err error
		if resp.Stream == nil {
			body, err = in.Resolver.ResolveBody(resp.Body)
		}
		if err != nil {
			warnings = append(warnings, fmt.Sprintf("ответ %s: не удалось получить тело (%v); используется пустое", resp.ID, err))
			body = nil
		}
		ct := resp.ContentType
		if ct == "" && resp.Stream != nil {
			// Содержимого в памяти нет, определять по нему нечего.
			ct = "application/octet-stream"
		} else if ct == "" {
			ct = sniffContentType(body)
		}
		compiled[resp.ID] = &CompiledResponse{
			ID:            resp.ID,
			StatusCode:    resp.StatusCode,
			ContentType:   ct,
			Headers:       append([]model.Header(nil), resp.Headers...),
			Body:          body,
			Fault:         resp.Fault,
			Echo:          resp.Echo,
			WebSocket:     resp.WebSocket,
			SessionCookie: resp.SessionCookie,
			Stream:        resp.Stream,
			StreamSize:    int64(resp.Body.SizeBytes),
			StreamSeed:    uint64(resp.Body.Seed),
			DelayMS:       resp.DelayMS,
			DelayJitterMS: resp.DelayJitterMS,
		}
		compiled[resp.ID].buildFixedHeaders()
	}

	// 2. Готовим таблицы для каждого слушателя HTTP-семейства.
	tables := make(map[string]*listenerTable)
	for _, l := range in.Listeners {
		if !l.Proto.IsHTTPFamily() {
			continue
		}
		t := &listenerTable{exact: map[string][]*CompiledRoute{}}
		if l.DefaultResponseRef != "" {
			if cr, ok := compiled[l.DefaultResponseRef]; ok {
				t.Default = cr
			} else {
				warnings = append(warnings, fmt.Sprintf("слушатель %s: ответ по умолчанию %q не найден", l.ID, l.DefaultResponseRef))
			}
		}
		if in.Metrics != nil {
			t.Stats = in.Metrics.Listener(l.ID)
		}
		tables[l.ID] = t
	}
	global := &listenerTable{exact: map[string][]*CompiledRoute{}}

	// 3. Компилируем маршруты и раскладываем по таблицам.
	for _, rt := range in.Routes {
		if !rt.Enabled {
			continue
		}
		if err := rt.Validate(); err != nil {
			return nil, nil, err
		}
		cr, ok := compiled[rt.ResponseRef]
		if !ok {
			warnings = append(warnings, fmt.Sprintf("маршрут %s: ответ %q не найден, маршрут пропущен", rt.ID, rt.ResponseRef))
			continue
		}
		c := &CompiledRoute{
			ID:        rt.ID,
			Method:    strings.ToUpper(rt.Method),
			Path:      rt.Path,
			MatchType: rt.MatchType,
			Priority:  rt.Priority,
			Response:  cr,
			Health:    rt.Health,
		}
		if rt.MatchType == model.MatchRegex {
			re, err := regexp.Compile(rt.Path)
			if err != nil {
				return nil, nil, fmt.Errorf("маршрут %s: %w", rt.ID, err)
			}
			c.Regex = re
		}
		if in.Metrics != nil {
			c.Stats = in.Metrics.Route(rt.ID)
		}

		target := global
		if rt.ListenerID != "" {
			t, ok := tables[rt.ListenerID]
			if !ok {
				warnings = append(warnings, fmt.Sprintf("маршрут %s: слушатель %q не найден или не является HTTP, маршрут пропущен", rt.ID, rt.ListenerID))
				continue
			}
			target = t
		}
		target.ordered = append(target.ordered, c)
		if c.MatchType == model.MatchExact {
			target.exact[c.Path] = append(target.exact[c.Path], c)
		} else {
			target.hasNonExact = true
			if c.Priority > target.maxNonExactPriority {
				target.maxNonExactPriority = c.Priority
			}
		}
	}

	// 4. Упорядочиваем маршруты: приоритет убыв., затем специфичность убыв.
	finalize := func(t *listenerTable) {
		sort.SliceStable(t.ordered, func(i, j int) bool {
			a, b := t.ordered[i], t.ordered[j]
			if a.Priority != b.Priority {
				return a.Priority > b.Priority
			}
			return a.specificity() > b.specificity()
		})
		for k := range t.exact {
			list := t.exact[k]
			sort.SliceStable(list, func(i, j int) bool { return list[i].Priority > list[j].Priority })
			t.exact[k] = list
		}
	}
	for _, t := range tables {
		finalize(t)
	}
	finalize(global)

	// Ответ по умолчанию у глобальной таблицы наследуется от первого слушателя,
	// у которого он задан, только если у самого слушателя его нет — это уже учтено в Lookup.
	health := in.Health
	if health.ErrorStatus == 0 {
		health.ErrorStatus = 503
	}

	return &Snapshot{
		byListener: tables,
		global:     global,
		Health:     health,
	}, warnings, nil
}

// sniffContentType выбирает тип содержимого по началу тела.
func sniffContentType(body []byte) string {
	trimmed := strings.TrimSpace(string(body))
	switch {
	case trimmed == "":
		return "text/plain; charset=utf-8"
	case strings.HasPrefix(trimmed, "<!DOCTYPE html"), strings.HasPrefix(trimmed, "<html"), strings.HasPrefix(trimmed, "<!doctype html"):
		return "text/html; charset=utf-8"
	case strings.HasPrefix(trimmed, "{"), strings.HasPrefix(trimmed, "["):
		return "application/json"
	default:
		return "text/plain; charset=utf-8"
	}
}
