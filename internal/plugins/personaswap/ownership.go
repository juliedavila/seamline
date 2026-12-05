package personaswap

import (
	"strings"

	"github.com/juliedavila/seamline/internal/plugins/resourceids"
)

// Deciding whose a resource is: by who lists it, or by the owner field the
// document declares.

// owned is a resource and the one persona, of those that may not read
// across owners, whose listings lead to it.
type owned struct {
	owner string
	chain []string
	basis string // how the owner is known, for the finding's text
}

// inJob says whether the persona is one of this job's.
func (r *runner) inJob(persona string) bool {
	for _, p := range r.k.Job.Personas {
		if p == persona {
			return true
		}
	}
	return false
}

// ownerOf reads who a resource belongs to from the document's owner field.
// It looks at the resource's own listing entry, then at the resource
// itself, then does the same for each parent: a note with no owner of its
// own belongs to whoever owns its project. It returns a persona of this
// job, or "".
func (r *runner) ownerOf(persona string, lv []level, chain []string) (string, error) {
	for i := len(lv) - 1; i >= 0; i-- {
		resp, err := r.list(persona, fill(lv[i].collection, chain[:i]))
		if err != nil {
			return "", err
		}
		identity := ""
		if resp.OK() {
			identity = resourceids.Field(resp.Body, lv[i].param, chain[i], r.ownerField)
		}
		if one := lv[i].collection + "/{" + lv[i].param + "}"; identity == "" && r.lists[one] {
			resp, err := r.list(persona, fill(one, chain[:i+1]))
			if err != nil {
				return "", err
			}
			if resp.OK() {
				identity = resourceids.Field(resp.Body, lv[i].param, chain[i], r.ownerField)
			}
		}
		if identity == "" {
			continue
		}
		if p := r.personaOf[identity]; r.inJob(p) {
			return p, nil
		}
		return "", nil // owned by someone who is not a persona in this job
	}
	return "", nil
}

// ownedByField finds resources whose owner field names a persona of this
// job. Any persona's listing will do to find them.
func (r *runner) ownedByField(lv []level) ([]owned, error) {
	var out []owned
	seen := map[string]bool{}
	for _, p := range r.k.Job.Personas {
		chains, err := r.chains(p, lv, maxIDsPerPersona)
		if err != nil {
			return nil, err
		}
		for _, chain := range chains {
			key := strings.Join(chain, "/")
			if seen[key] {
				continue
			}
			seen[key] = true
			owner, err := r.ownerOf(p, lv, chain)
			if err != nil {
				return nil, err
			}
			if owner != "" {
				out = append(out, owned{owner: owner, chain: chain, basis: "whose " + r.ownerField + " field names"})
			}
		}
	}
	return out, nil
}

// ownedBy finds resources for the template that exactly one persona lists.
func (r *runner) ownedBy(lv []level) ([]owned, error) {
	var out []owned
	for _, p := range r.k.Job.Personas {
		if r.privileged[p] {
			continue
		}
		chains, err := r.chains(p, lv, maxIDsPerPersona)
		if err != nil {
			return nil, err
		}
		for _, chain := range chains {
			shared, err := r.listedByAnother(p, lv, chain)
			if err != nil {
				return nil, err
			}
			if !shared {
				out = append(out, owned{owner: p, chain: chain, basis: "listed only by"})
			}
		}
	}
	return out, nil
}

// listedByAnother says whether a resource that persona p lists is also
// listed by another persona that may not read across owners.
func (r *runner) listedByAnother(p string, lv []level, chain []string) (bool, error) {
	for _, other := range r.k.Job.Personas {
		if other == p || r.privileged[other] {
			continue
		}
		has, err := r.listsChain(other, lv, chain)
		if err != nil {
			return false, err
		}
		if has {
			return true, nil
		}
	}
	return false, nil
}
