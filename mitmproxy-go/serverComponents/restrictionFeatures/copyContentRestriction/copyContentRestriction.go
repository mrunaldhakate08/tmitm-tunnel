package copyContentRestriction

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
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

func InjectionBytes(policy *jwtOperations.RestrictionPolicy, flow *proxy.Flow) []byte {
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
	allRestrictionScript, _ := utility.ReadFileAsString(utility.GetWorkingDirectory() + "/resources/js/mo-r.js")
	scriptNonce, _ := utility.ExtractNonceFromCSP(flow.Response.Header.Get("Content-Security-Policy"))
	if scriptNonce == "" {
		scriptNonce, _ = utility.ExtractNonceFromCSP(flow.Response.Header.Get("Content-Security-Policy-Report-Only"))
	}
	clipboardRestrictionScript += fmt.Sprintf(`<script nonce= "%s">
			%s
			window.addEventListener('DOMContentLoaded', (event) => {
				window.check(%s);
			});
		</script>`, scriptNonce, allRestrictionScript, fmt.Sprintf(`["%s"]`, strings.Join(policyConfig, `","`)))
	clipboardRestrictionScript += "<body"
	return []byte(clipboardRestrictionScript)
}
