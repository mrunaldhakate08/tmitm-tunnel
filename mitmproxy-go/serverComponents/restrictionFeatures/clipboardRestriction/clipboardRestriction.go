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
	logger.SetRequestID(uuid)
	logger.Info("Starting clipboard restriction script injection")
	logger.Debug("Clipboard injection details - PolicyConfig: %+v, URL: %s, Custom Parameters Contains: %t", policy.Config, flow.Request.URL.String(), flow.Response.CustomParameters != nil)

	logger.Debug("Extracting script nonce from response")
	scriptNonce, exists := flow.Response.CustomParameters["nonce"]
	if !exists {
		logger.Debug("Script nonce not found, setting empty nonce")
		scriptNonce = ""
		flow.Response.CustomParameters["nonce"] = scriptNonce
	}
	logger.Debug("Script nonce determined - Nonce Contains: %t", scriptNonce != "")

	var clipboardRestrictionScript strings.Builder
	var clipboardScript strings.Builder

	logger.Debug("Adding base script to clipboard script")
	clipboardScript.WriteString(fmt.Sprintf(`<script src="%s" nonce="%s"></script>`, envConfig.RetrieveServerConfig().ReverseProxyHost+"/resources/js/mo-pu.js", scriptNonce))

	logger.Debug("Reading base script content from file system")
	baseScriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/mo-pu.js"
	logger.Debug("Base script path determined - Path: %s", baseScriptPath)

	baseScriptContent, err := utility.ReadFileAsString(baseScriptPath)
	if err != nil {
		logger.Error("Error reading base clipboard script file base script path - Path: %s, Error: %v", baseScriptPath, err)
		return nil
	}
	logger.Debug("Base script content loaded - Content Contains: %t", baseScriptContent != "")

	logger.Debug("Adding base script to clipboard script")
	clipboardRestrictionScript.WriteString(fmt.Sprintf(
		`<script nonce="%s">%s</script>`,
		scriptNonce,
		baseScriptContent,
	))
	// adds script from src of script tag
	logger.Debug("Adding script using src reference")
	addScriptUsingSrc := func(scriptName string) {
		clipboardScript.WriteString(fmt.Sprintf(`<script src="%s" nonce="%s"></script>`, envConfig.RetrieveServerConfig().ReverseProxyHost+"/resources/js/"+scriptName, scriptNonce))
	}

	// adds obfuscated script into script tag
	logger.Debug("Adding inline script")
	addScript := func(option, tag, scriptName string) {
		logger.Debug("Adding inline script - Option: %s, Tag: %s, ScriptName: %s", option, tag, scriptName)

		scriptPath := utility.GetWorkingDirectory() + "/serverComponents/resources/js/" + scriptName
		logger.Debug("Script path determined - Path: %s", scriptPath)

		scriptContent, err := utility.ReadFileAsString(scriptPath)
		if err != nil {
			logger.Error("Error reading restriction script file - Path: %s, Error: %v", scriptPath, err)
			return
		}
		logger.Debug("Script content loaded - Content Contains: %t", scriptContent != "")

		logger.Debug("Adding inline script to clipboard script")
		clipboardRestrictionScript.WriteString(fmt.Sprintf(
			`<script nonce="%s">if(!window.%s){%s}</script>`,
			scriptNonce,
			tag,
			scriptContent))
	}

	logger.Debug("Processing clipboard restriction policies")
	for _, clipboardOption := range policy.Config {
		logger.Debug("Processing clipboard option - Option: %s", clipboardOption)

		switch clipboardOption {
		case "copy":
			logger.Debug("Adding copy restriction scripts")
			addScriptUsingSrc("mo-cr.js")
			addScript(clipboardOption, "dpqz", "mo-cr.js") // copy = dpqz     eg. :- c+1= d, d+1=e
		case "cut":
			logger.Debug("Adding cut restriction scripts")
			addScriptUsingSrc("mo-ctr.js")
			addScript(clipboardOption, "dvu", "mo-ctr.js") // cut= dvu
		case "paste":
			logger.Debug("Adding paste restriction scripts")
			addScriptUsingSrc("mo-pr.js")
			addScript(clipboardOption, "qbtuf", "mo-pr.js") // paste = qbtuf
		case "context_menu":
			logger.Debug("Adding context menu restriction scripts")
			addScriptUsingSrc("mo-cmr.js")
			addScript(clipboardOption, "dpoufysnfov", "mo-cmr.js") //contextmenu = dpoufysnfov
		case "text_selection":
			logger.Debug("Adding text selection restriction scripts")
			addScriptUsingSrc("mo-tsr.js")
			addScript(clipboardOption, "sfys", "mo-tsr.js") //text = sfys
		}
	}

	logger.Debug("Combining all clipboard scripts")
	clipboardScript.WriteString(clipboardRestrictionScript.String())
	clipboardScript.WriteString("<body")

	logger.Info("Clipboard restriction script injection completed")
	logger.Debug("Final injection script - Script Contains: %t", clipboardScript.String() != "")
	return []byte(clipboardScript.String())
}
