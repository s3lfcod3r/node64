package web

import (
	"bytes"
	"context"
	"fmt"
	"html/template"
	"io/fs"
	"slices"

	"github.com/ipv64net/node64/internal/module"
)

// Kacheln mit eigenem Inhalt (module.WidgetProvider): Die Vorlagen der Module unter templates/dashboard/*.html
// kommen in die Vorlagen der Dashboard-Seite; {{widget "name" daten}} rendert eine davon.

// dashWidgets laedt die Dashboard-Vorlagen aller Module in t und belegt die Funktion widget.
func (s *Server) dashWidgets(t *template.Template) error {
	for _, m := range s.Modules.Modules() {
		tp, ok := m.(module.Templater)
		if !ok {
			continue
		}
		mfs := tp.Templates()
		files, err := fs.Glob(mfs, "dashboard/*.html")
		if err != nil {
			return err
		}
		if len(files) == 0 {
			continue
		}
		if _, err := t.ParseFS(mfs, files...); err != nil {
			return fmt.Errorf("module dashboard %s: %w", m.Info().Name, err)
		}
	}
	t.Funcs(template.FuncMap{"widget": func(name string, data any) (template.HTML, error) {
		if t.Lookup(name) == nil {
			return "", fmt.Errorf("dashboard widget template %q missing", name)
		}
		var b bytes.Buffer
		if err := t.ExecuteTemplate(&b, name, data); err != nil {
			return "", err
		}
		return template.HTML(b.String()), nil // #nosec G203 -- Ausgabe einer html/template-Vorlage (schon maskiert)
	}})
	return nil
}

// dashWidgetList: Kacheln mit eigenem Inhalt der laufenden Module und die Skripte, die sie brauchen (je einmal).
func (s *Server) dashWidgetList(ctx context.Context, lang string) ([]module.Widget, []string) {
	var out []module.Widget
	var scripts []string
	for _, m := range s.Modules.Modules() {
		p, ok := m.(module.WidgetProvider)
		if !ok || !s.Modules.IsRunning(m.Info().Name) {
			continue
		}
		for _, w := range p.Widgets(ctx, lang) {
			if !dashIDRe.MatchString("widget:"+w.ID) || w.Template == "" {
				s.log.Error("dashboard widget skipped", "module", m.Info().Name, "id", w.ID)
				continue
			}
			out = append(out, w)
			if w.Script != "" && !slices.Contains(scripts, w.Script) {
				scripts = append(scripts, w.Script)
			}
		}
	}
	return out, scripts
}
