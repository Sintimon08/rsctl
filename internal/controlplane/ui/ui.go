// Package ui встраивает админ-панель в исполняемый файл.
//
// Панель полностью самодостаточна: ни один ресурс не подгружается извне.
// Это принципиально для изолированных стендов, где у сервера нет выхода в
// интернет, и согласуется с политикой Content-Security-Policy, запрещающей
// внешние источники.
package ui

import (
	"embed"
	"io/fs"
	"net/http"
	"strings"
)

//go:embed assets
var assets embed.FS

// Handler возвращает обработчик статики админ-панели.
//
// Любой неизвестный путь отдаёт index.html: панель является одностраничным
// приложением, и навигация внутри неё не должна упираться в 404.
func Handler() http.Handler {
	sub, err := fs.Sub(assets, "assets")
	if err != nil {
		// Ошибка возможна только при повреждённой сборке.
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "админ-панель недоступна в этой сборке", http.StatusInternalServerError)
		})
	}
	files := http.FileServer(http.FS(sub))

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			serveIndex(w, r, sub)
			return
		}
		if _, err := fs.Stat(sub, clean); err != nil {
			serveIndex(w, r, sub)
			return
		}
		files.ServeHTTP(w, r)
	})
}

// serveIndex отдаёт главную страницу панели.
func serveIndex(w http.ResponseWriter, r *http.Request, sub fs.FS) {
	data, err := fs.ReadFile(sub, "index.html")
	if err != nil {
		http.Error(w, "index.html отсутствует в сборке", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	// Панель меняется вместе с бинарником, поэтому кэшировать её не нужно.
	w.Header().Set("Cache-Control", "no-cache")
	w.WriteHeader(http.StatusOK)
	w.Write(data)
}
