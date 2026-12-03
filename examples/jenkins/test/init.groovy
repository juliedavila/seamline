// Runs when the test Jenkins starts. It registers this repository's shared
// library, creates one job per case and queues them in order. The test
// (internal/server/jenkins_live_test.go) puts the library and a token into
// the container before it starts, and reads each job's result afterwards.
import jenkins.model.Jenkins
import jenkins.plugins.git.GitSCMSource
import org.jenkinsci.plugins.workflow.cps.CpsFlowDefinition
import org.jenkinsci.plugins.workflow.job.WorkflowJob
import org.jenkinsci.plugins.workflow.libs.GlobalLibraries
import org.jenkinsci.plugins.workflow.libs.LibraryConfiguration
import org.jenkinsci.plugins.workflow.libs.SCMSourceRetriever

def jenkins = Jenkins.get()
// One job at a time: the harness runs one scan per app and environment.
jenkins.setNumExecutors(1)

def library = new LibraryConfiguration('seamline', new SCMSourceRetriever(new GitSCMSource('file:///seamline-test/library')))
library.setDefaultVersion('main')
GlobalLibraries.get().setLibraries([library])

// Each case is the body of a pipeline. The token comes from a command, as
// it would from a credential helper on a build server.
def cases = [
  'wait'   : '''seamlineScan url: env.HARNESS_URL, app: 'ledger-api', env: 'staging', releaseId: 'REL-1042', wait: true''',
  'closed' : '''seamlineScan url: env.HARNESS_URL, app: 'ledger-api', env: 'staging', releaseId: 'REL-0900' ''',
  'inject' : '''seamlineScan url: env.HARNESS_URL, app: '$(touch /tmp/seamline-injected)', env: 'staging', releaseId: 'REL-1042' ''',
  'missing': '''seamlineScan url: env.HARNESS_URL, app: 'ledger-api', env: 'staging' ''',
  'start'  : '''seamlineScan url: env.HARNESS_URL, app: 'ledger-api', env: 'staging', releaseId: 'REL-1042' ''',
]
cases.each { name, body ->
  def script = "@Library('seamline') _\nnode {\n  withEnv(['SEAMLINE_TOKEN_COMMAND=cat /seamline-test/token', 'SEAMLINE_POLL_SECONDS=1']) {\n    " + body + "\n  }\n}\n"
  def job = jenkins.createProject(WorkflowJob, name)
  job.setDefinition(new CpsFlowDefinition(script, true))
  job.save()
  job.scheduleBuild2(0)
}
