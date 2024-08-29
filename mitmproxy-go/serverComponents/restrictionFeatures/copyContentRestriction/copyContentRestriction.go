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
	scriptNonce, exists := flow.Response.CustomParameters["nonce"]
	if !exists {
		scriptNonce = ""
		flow.Response.CustomParameters["nonce"] = scriptNonce
	}
	fmt.Println("scriptNonce: ", scriptNonce)

	var policyConfig []string
	var clipboardRestrictionScriptCombined strings.Builder
	var clipboardRestrictionScript strings.Builder

	baseScriptPath := utility.GetWorkingDirectory() + "/resources/js/mo-pu.js"
	baseScriptContent, err := utility.ReadFileAsString(baseScriptPath)
	if err != nil {
		fmt.Println("Error reading base script:", err)
		return nil
	}
	clipboardRestrictionScriptCombined.WriteString(baseScriptContent)
	clipboardRestrictionScript.WriteString(`<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/mo-pu.js"></script>`)

	addScript := func(option, scriptName string) {
		scriptPath := utility.GetWorkingDirectory() + "/resources/js/" + scriptName
		scriptContent, err := utility.ReadFileAsString(scriptPath)
		if err != nil {
			fmt.Println("Error reading", option, "restriction script:", err)
			return
		}
		clipboardRestrictionScriptCombined.WriteString(scriptContent)
		// clipboardRestrictionScript.WriteString(`<script src="` + envConfig.RetrieveServerConfig().ReverseProxyHost + `/resources/js/` + scriptName + `"></script>`)
	}

	for _, clipboardOption := range policy.Config {
		policyConfig = append(policyConfig, clipboardOption)
		switch clipboardOption {
		case "copy":
			addScript(clipboardOption, "mo-cr.js")
		case "cut":
			addScript(clipboardOption, "mo-ctr.js")
		case "paste":
			addScript(clipboardOption, "mo-pr.js")
		case "context_menu":
			addScript(clipboardOption, "mo-cmr.js")
		case "text_selection":
			addScript(clipboardOption, "mo-tsr.js")
		}
	}

	clipboardRestrictionScript.WriteString(fmt.Sprintf(
		`<script nonce="%s">%s</script><body`,
		scriptNonce,
		clipboardRestrictionScriptCombined.String(),
		fmt.Sprintf(`["%s"]`, strings.Join(policyConfig, `","`)),
	))

	return []byte(clipboardRestrictionScript.String())
}
