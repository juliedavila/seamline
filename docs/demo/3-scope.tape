# A plugin cannot leave its scope.
Output docs/assets/demo-3-scope.gif
Set Shell bash
Set FontSize 19
Set Width 1400
Set Height 540
Set Padding 28
Set TypingSpeed 30ms
Set WaitTimeout 180s

Hide
Type "source docs/demo/setup.sh scope" Enter
Wait@180s /^\$$/
Type "docker compose run --rm --entrypoint sh smoke 2>/dev/null" Enter
Sleep 6s
Type "PS1='plugin$ '; clear" Enter
Sleep 1s
Show

Type "# You are inside a plugin's sandbox. The scope proxy is the only way out." Enter
Sleep 1s
Type "curl -s -x $PROXY http://demo-api:9000/healthz" Enter
Sleep 2.5s
Type "# The app is in scope. Anything else is refused, and the proxy says why." Enter
Sleep 1s
Type "curl -si -x $PROXY http://example.com/ | grep -i -e ^HTTP -e reason" Enter
Sleep 3s
Type "curl -si -x $PROXY -X DELETE http://demo-api:9000/orders/1 | grep -i -e ^HTTP -e reason" Enter
Sleep 3s
Type "# There is no route around the proxy." Enter
Sleep 1s
Type `curl -s --noproxy '*' --max-time 3 http://demo-api:9000/healthz; echo "curl exit code $?"` Enter
Wait+Screen@30s /curl exit code \d/
Sleep 2.5s
Type "# A plugin holds no credentials. It names a persona; the proxy attaches the session." Enter
Sleep 1s
Type "curl -s -x $PROXY -H 'X-Seamline-Persona: customer_basic' http://demo-api:9000/whoami" Enter
Sleep 3s
Type "# A token the plugin brings itself is dropped before the request leaves." Enter
Sleep 1s
Type "curl -s -x $PROXY -H 'Authorization: Bearer stolen' http://demo-api:9000/whoami" Enter
Sleep 6s
