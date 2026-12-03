package personaswap

import (
	"net/url"
	"strings"

	"github.com/juliedavila/seamline/internal/pluginkit"

	"github.com/juliedavila/seamline/internal/plugins/resourceids"
)

// Finding real resources: listing collections and building concrete paths
// from what they return.

// get makes one request and counts authenticated answers per persona.
func (r *runner) get(persona, path string) (*pluginkit.Response, error) {
	resp, err := r.k.Get(r.ctx, persona, path)
	if err != nil {
		return nil, err
	}
	if persona != "" && resp.OK() {
		r.sum.AuthenticatedPersona[persona]++
	}
	return resp, nil
}

// list is get for collections, remembered: the same listing is needed for
// every operation under it.
func (r *runner) list(persona, path string) (*pluginkit.Response, error) {
	key := persona + "\x00" + path
	if resp, ok := r.cache[key]; ok {
		return resp, nil
	}
	resp, err := r.get(persona, path)
	if err != nil {
		return nil, err
	}
	r.cache[key] = resp
	return resp, nil
}

// A level is one parameter of a path template and the collection its values
// are listed in: for /projects/{projectId}/notes/{noteId}, the second level
// is noteId, listed at /projects/{projectId}/notes.
type level struct {
	param      string
	collection string // path template of the listing
}

// levels splits a template into its parameters. ok is false when some
// parameter has no listing operation in the document to learn values from.
func (r *runner) levels(template string) (out []level, ok bool) {
	segs := strings.Split(template, "/")
	for i, seg := range segs {
		if !isParam(seg) {
			continue
		}
		collection := strings.Join(segs[:i], "/")
		if !r.lists[collection] {
			return nil, false
		}
		out = append(out, level{param: seg[1 : len(seg)-1], collection: collection})
	}
	return out, true
}

// fill puts values in place of a template's parameters, left to right.
func fill(template string, values []string) string {
	segs := strings.Split(template, "/")
	n := 0
	for i, seg := range segs {
		if isParam(seg) && n < len(values) {
			// IDs come from the app's own answers and can hold anything.
			segs[i] = url.PathEscape(values[n])
			n++
		}
	}
	return strings.Join(segs, "/")
}

// chains follows a persona's own listings down the levels and returns up to
// max sets of values, one per level. It looks at the first few entries of
// each listing only.
func (r *runner) chains(persona string, lv []level, max int) ([][]string, error) {
	var out [][]string
	var walk func(prefix []string) error
	walk = func(prefix []string) error {
		if len(out) >= max {
			return nil
		}
		if len(prefix) == len(lv) {
			out = append(out, append([]string{}, prefix...))
			return nil
		}
		l := lv[len(prefix)]
		resp, err := r.list(persona, fill(l.collection, prefix))
		if err != nil {
			return err
		}
		if !resp.OK() {
			return nil
		}
		ids := resourceids.FromCollection(resp.Body, l.param)
		for i, id := range ids {
			if i >= maxIDsPerPersona || len(out) >= max {
				break
			}
			if err := walk(append(prefix, id)); err != nil {
				return err
			}
		}
		return nil
	}
	return out, walk(nil)
}

// lists reports whether the persona's own listings lead to the chain: every
// value appears in the listing the level before it leads to. Unlike chains
// it reads each listing in full.
func (r *runner) listsChain(persona string, lv []level, chain []string) (bool, error) {
	for i, l := range lv {
		resp, err := r.list(persona, fill(l.collection, chain[:i]))
		if err != nil {
			return false, err
		}
		if !resp.OK() {
			return false, nil
		}
		found := false
		for _, id := range resourceids.FromCollection(resp.Body, l.param) {
			if id == chain[i] {
				found = true
				break
			}
		}
		if !found {
			return false, nil
		}
	}
	return true, nil
}

func isParam(seg string) bool {
	return strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2
}

// pathParams returns the {names} in a path template.
func pathParams(path string) []string {
	var out []string
	for _, seg := range strings.Split(path, "/") {
		if strings.HasPrefix(seg, "{") && strings.HasSuffix(seg, "}") && len(seg) > 2 {
			out = append(out, seg[1:len(seg)-1])
		}
	}
	return out
}
