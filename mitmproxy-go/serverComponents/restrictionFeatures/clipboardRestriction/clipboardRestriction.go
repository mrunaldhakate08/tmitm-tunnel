package clipboardRestriction

import (
	"fmt"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/logger"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/utility"
	"strings"
)

func InjectionBytes(policy *jwtOperations.RestrictionPolicy, flow *proxy.Flow, uuid string, rcuid string) []byte {
	logger.Info("Starting clipboard restriction script injection")
	logger.Debug("Clipboard injection details - PolicyConfig: %+v, URL: %s, Custom Parameters Contains: %t", policy.Config, flow.Request.URL.String(), flow.Response.CustomParameters != nil)

	scriptNonce, exists := flow.Response.CustomParameters["nonce"]
	if !exists {
		logger.Debug("Script nonce not found, setting empty nonce")
		scriptNonce = ""
		flow.Response.CustomParameters["nonce"] = scriptNonce
	}
	logger.Debug("Script nonce determined - Nonce Contains: %t", scriptNonce != "")

	var clipboardRestrictionScript strings.Builder
	var clipboardScript strings.Builder

	clipboardScript.WriteString(fmt.Sprintf(`<script src="%s" nonce="%s"></script>`, envConfig.RetrieveServerConfig().ReverseProxyHost+"/resources/js/mo-pu.js", scriptNonce))

	baseScriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/mo-pu.js"
	logger.Debug("Base script path determined - Path: %s", baseScriptPath)

	baseScriptContent, err := utility.ReadFileAsString(baseScriptPath)
	if err != nil {
		logger.Error("Error reading base clipboard script file base script path - Path: %s, Error: %v", baseScriptPath, err)
		return nil
	}
	logger.Debug("Base script content loaded - Content Exists: %t", baseScriptContent != "")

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
		logger.Debug("Adding inline script - Option: %s, Tag: %s, ScriptName: %s, Script Path: %s", option, tag, scriptName, scriptPath)

		scriptContent, err := utility.ReadFileAsString(scriptPath)
		if err != nil {
			logger.Error("Error reading restriction script file - Path: %s, Error: %v", scriptPath, err)
			return
		}
		logger.Debug("Script content loaded Adding inline script to clipboard script - Content Exists: %t", scriptContent != "")

		clipboardRestrictionScript.WriteString(fmt.Sprintf(
			`<script nonce="%s">if(!window.%s){%s}</script>`,
			scriptNonce,
			tag,
			scriptContent))
	}

	for _, clipboardOption := range policy.Config {
		logger.Debug("Processing clipboard option - Option: %s", clipboardOption)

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

	logger.Info("Clipboard restriction script injection completed")
	logger.Debug("Final injection script - Script Exists: %t", clipboardScript.String() != "")
	return []byte(clipboardScript.String())
}
