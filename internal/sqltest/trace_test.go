package sqltest

import "strings"

// trace returns what the pool ran, in order: the kind of each event, and the text of
// each statement with its white space squeezed.
func (w *wrapper) trace() []string {
	var out []string
	for _, e := range w.events() {
		if e.phase == before {
			out = append(out, traced(e))
		}
	}
	return out
}

func traced(e event) string {
	if e.kind == statement {
		return squeeze(e.text)
	}
	return string(e.kind)
}

func squeeze(text string) string { return strings.Join(strings.Fields(text), " ") }
