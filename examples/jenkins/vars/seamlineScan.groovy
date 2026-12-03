// A Jenkins shared-library step that asks a Seamline harness to scan a
// release. It is a thin wrapper: all the logic is in the shell script it
// carries, resources/seamline/request-scan.sh, which this repository tests.
//
// CI runs this step on a real Jenkins (the image in examples/jenkins/test,
// LTS 2.580 with pinned plugins). Your Jenkins has other versions and
// plugins, so run it once in your own library's test job before relying on it.
//
//   seamlineScan url: 'https://seamline.example.test', app: 'orders-api',
//                env: 'qa', releaseId: releaseId
//
// The caller supplies the token, in one of two ways, before calling:
//   - bind a credential to the environment variable SEAMLINE_TOKEN, or
//   - set SEAMLINE_TOKEN_COMMAND to a command that prints a fresh token.
//
// By default the step starts the scan and returns: the release gate, not
// this build, acts on the decision. Pass wait: true to wait and fail the
// build on a blocking decision instead.
def call(Map args = [:]) {
    for (name in ['url', 'app', 'env', 'releaseId']) {
        if (!args[name]) {
            error "seamlineScan: ${name} is required"
        }
    }
    writeFile file: '.seamline-request-scan.sh', text: libraryResource('seamline/request-scan.sh')
    withEnv([
        "SEAMLINE_URL=${args.url}",
        "SEAMLINE_APP=${args.app}",
        "SEAMLINE_ENV=${args.env}",
        "SEAMLINE_RELEASE_ID=${args.releaseId}",
        "SEAMLINE_PROFILE=${args.profile ?: ''}",
        "SEAMLINE_WAIT=${args.wait ? '1' : '0'}",
        "SEAMLINE_TIMEOUT_MINUTES=${args.timeoutMinutes ?: 30}",
    ]) {
        // Values reach the script as environment variables, never as text
        // pasted into the command, so an argument cannot inject commands.
        sh 'sh .seamline-request-scan.sh'
    }
}
