package clipboardRestriction

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
	"strings"
)

func InjectionBytes(policy *jwtOperations.RestrictionPolicy, flow *proxy.Flow, uuid string, rcuid string) []byte {
	scriptNonce, exists := flow.Response.CustomParameters["nonce"]
	if !exists {
		scriptNonce = ""
		flow.Response.CustomParameters["nonce"] = scriptNonce
	}

	var clipboardRestrictionScript strings.Builder
	var clipboardScript strings.Builder

	clipboardScript.WriteString(fmt.Sprintf(`<script src="%s" nonce="%s"></script>`, envConfig.RetrieveServerConfig().ReverseProxyHost+"/resources/js/mo-pu.js", scriptNonce))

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
	// adds script from src of script tag
	addScriptUsingSrc := func(scriptName string) {
		clipboardScript.WriteString(fmt.Sprintf(`<script src="%s" nonce="%s"></script>`, envConfig.RetrieveServerConfig().ReverseProxyHost+"/resources/js/"+scriptName, scriptNonce))
	}
	// adds obfuscated script into script tag
	addScript := func(option, tag, scriptName string) {
		scriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/" + scriptName
		scriptContent, err := utility.ReadFileAsString(scriptPath)
		if err != nil {
			fmt.Println("Error reading", option, "restriction script:", err)
			return
		}
		clipboardRestrictionScript.WriteString(fmt.Sprintf(
			`<script nonce="%s">if(!window.%s){%s}</script>`,
			scriptNonce,
			tag,
			scriptContent))
	}

	for _, clipboardOption := range policy.Config {
		switch clipboardOption {
		case "copy":
			addScriptUsingSrc("mo-cr.js")
			addScript(clipboardOption, "dpqz", "mo-cr.js") // copy = dpqz     eg. :- c+1= d, d+1=e
		case "cut":
			addScriptUsingSrc("mo-ctr.js")
			addScript(clipboardOption, "dvu", "mo-ctr.js") // cut= dvu
		case "paste":
			addScriptUsingSrc("mo-pr.js")
			addScript(clipboardOption, "qbtuf", "mo-pr.js") // paste = qbtuf
		case "context_menu":
			addScriptUsingSrc("mo-cmr.js")
			addScript(clipboardOption, "dpoufysnfov", "mo-cmr.js") //contextmenu = dpoufysnfov
		case "text_selection":
			addScriptUsingSrc("mo-tsr.js")
			addScript(clipboardOption, "sfys", "mo-tsr.js") //text = sfys
		}
	}
	clipboardScript.WriteString(clipboardRestrictionScript.String())
	clipboardScript.WriteString("<body")
	return []byte(clipboardScript.String())
}
