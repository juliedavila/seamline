package personaswap

import (
	"bytes"
	"fmt"

	"github.com/juliedavila/seamline/internal/pluginkit"
)

// Writing the exchange a finding is filed with.

type entry struct {
	who     string
	request string
	resp    *pluginkit.Response
}

// exchange renders requests and responses as evidence. It holds persona
// names, never credentials: the plugin has none to record.
func exchange(entries ...entry) []byte {
	var b bytes.Buffer
	for _, e := range entries {
		body := e.resp.Body
		truncated := ""
		if len(body) > evidenceBody {
			body, truncated = body[:evidenceBody], "\n[truncated]"
		}
		fmt.Fprintf(&b, "--- %s\n%s\nstatus: %d\n%s%s\n\n", e.who, e.request, e.resp.Status, bytes.TrimSpace(body), truncated)
	}
	return b.Bytes()
}
