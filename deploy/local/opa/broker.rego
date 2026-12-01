# Who may get which test identity.
#
# The broker asks this policy before every sign-in:
#
#   input = {"app", "env", "persona", "issuer", "job_id"}
#
# The answer is "no" unless every line of the rule holds. The broker also
# enforces its non-production issuer allowlist in code, so a mistake here
# cannot send a test identity to a production realm.
package seamline.broker

import rego.v1

default allow := false

allow if {
	app := data.seamline_config.apps[input.app]
	input.issuer == app.issuer
	input.issuer in data.seamline_config.nonproduction_issuers
	input.env in app.environments
	input.persona in app.personas
}
