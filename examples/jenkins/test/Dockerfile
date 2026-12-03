# A Jenkins that runs the seamlineScan step, for the opt-in test
# TestTheJenkinsStepOnARealJenkins. Not for any other use: it has no sign-in.
FROM ghcr.io/jqlang/jq@sha256:4f34c6d23f4b1372ac789752cc955dc67c2ae177eb1b5860b75cdc5091ce6f91 AS jq

FROM jenkins/jenkins@sha256:161ec15b027ea80911256552191034bf2aaede1aa39dd06ca1fef60d9b585be5
# Waiting for a decision needs jq, which the Jenkins image does not carry.
COPY --from=jq /jq /usr/local/bin/jq
# Every plugin, with its version: the ones the step needs and all they pull in.
COPY plugins.txt /usr/share/jenkins/ref/plugins.txt
RUN jenkins-plugin-cli --plugin-file /usr/share/jenkins/ref/plugins.txt
COPY init.groovy /usr/share/jenkins/ref/init.groovy.d/seamline-test.groovy
# No setup wizard, and the shared library is read from a directory in the
# container, which Jenkins refuses unless told otherwise.
ENV JAVA_OPTS="-Djenkins.install.runSetupWizard=false -Dhudson.plugins.git.GitSCM.ALLOW_LOCAL_CHECKOUT=true"
