package copyContentRestriction

import (
	"fmt"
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

	var clipboardRestrictionScript strings.Builder

	baseScriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/mo-pu.js"
	baseScriptContent, err := utility.ReadFileAsString(baseScriptPath)
	if err != nil {
		fmt.Println("Error reading base script:", err)
		return nil
	}
	clipboardRestrictionScript.WriteString(fmt.Sprintf(
		`<script nonce="%s">%s</script>`,
		scriptNonce,
		baseScriptContent,
	))

	addScript := func(option, scriptName string) {
		scriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/" + scriptName
		scriptContent, err := utility.ReadFileAsString(scriptPath)
		if err != nil {
			fmt.Println("Error reading", option, "restriction script:", err)
			return 
		}
		clipboardRestrictionScript.WriteString(fmt.Sprintf(
			`<script nonce="%s">%s</script>`,
			scriptNonce,
			scriptContent))
	}

	for _, clipboardOption := range policy.Config {
		// policyConfig = append(policyConfig, clipboardOption)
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

	clipboardRestrictionScript.WriteString("<body")
	return []byte(clipboardRestrictionScript.String())
}
