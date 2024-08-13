package copyContentRestriction

import (
	"fmt"
	scriptsinjection "mitmproxy-go/applications/scriptsInjection"
	"mitmproxy-go/envConfig"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"strings"
)

/*

Un-Obfuscated version of script for restricting Copy from page:

		document.addEventListener('contextmenu', function(event) {
		    event.preventDefault();
		});
		document.addEventListener('dragstart', function(event) {
		    e.preventDefault();
		});
		document.addEventListener('keydown', function(event) {
		    if ((event.ctrlKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C')) ||
		        (event.metaKey && event.shiftKey && (event.key === 'I' || event.key === 'J' || event.key === 'C'))) {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'c') {
		        event.preventDefault();
		    }
		    if (event.ctrlKey && event.key === 'u') {
		        event.preventDefault();
		    }
		});

*/

func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte {
	var policyConfig []string
	clipboardRestrictionScript := `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-pu.js"></script>`
	for _, clipboardOption := range policy.Config {
		policyConfig = append(policyConfig, clipboardOption)
		switch clipboardOption {
		case "copy":
			{
				clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-cr.js"></script>`
			}
		case "cut":
			{
				clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-ctr.js"></script>`
			}
		case "paste":
			{
				clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-pr.js"></script>`
			}
		case "context_menu":
			{
				clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-cmr.js"></script>`
			}
		case "text_selection":
			{
				clipboardRestrictionScript += `<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-tsr.js"></script>`
			}
		}
	}
	allRestrictionScript, _ := scriptsinjection.ReadFileAsString(scriptsinjection.GetWorkingDirectory() + "/resources/js/mo-r.js")
	clipboardRestrictionScript += fmt.Sprintf(`<script nonce= "%s">
			%s
			window.addEventListener('DOMContentLoaded', (event) => {
				window.check(%s);
			});
		</script>`, envConfig.RetrieveAuthConfig().InjectedScriptNonceKey, allRestrictionScript, fmt.Sprintf(`["%s"]`, strings.Join(policyConfig, `","`)))
	clipboardRestrictionScript += "<body"
	return []byte(clipboardRestrictionScript)
}
