package copyContentRestriction

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io/ioutil"
	"mitmproxy-go/envConfig"
	"mitmproxy-go/loggerComponents/server_log_recorder"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"net/http"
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
	allRestrictBodyBytes, _ := json.Marshal(map[string]string{"data": "mo-r.js"})
	allRestrictionobfuscatedScript, err := fetchScript(envConfig.RetrieveServerConfig().ReverseProxyHost+"/api/generate-obfuscated-code", map[string]string{"Authorization": envConfig.RetrieveAuthConfig().InternalApiKey, "Content-Type": "application/json"}, allRestrictBodyBytes)
	if err != nil {
		go server_log_recorder.WriteDebugLog(envConfig.RetrieveStaticEnvConfig().ServerOperationName, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, envConfig.RetrieveStaticEnvConfig().ServerOperationsId, "serverComponents/copyContentRestriction", "copyContentRestriction", "func InjectionBytes(policy *jwtOperations.RestrictionPolicy) []byte", map[string]interface{}{}, err.Error())
	}
	clipboardRestrictionScript += fmt.Sprintf(`<script nonce= "r35tr16t">
		window.addEventListener('DOMContentLoaded', (event) => {
			function scriptChecker(policyConfig) {
				let flag = false;

				for (let s of policyConfig) {
					if (window.purcaller !== "pur"){
						flag = true;
						break;
					}
					else if (s === "copy" && window.crcaller !== "cr") {
						flag = true;
						break;
					} else if (s === "paste" && window.prcaller !== "pr") {
						flag = true;
						break;
					} else if (s === "cut" && window.ctrcaller !== "ctr") {
						flag = true;
						break;
					} else if (s === "context_menu" && window.cmrcaller !== "cmr") {
						flag = true;
						break;
					} else if (s === "text_selection" && window.tsrcaller !== "tsr") {
						flag = true;
						break;
					}
				}

				if (flag) {
					%s
				}
			}
			scriptChecker(%s);
		});
		</script>`, allRestrictionobfuscatedScript, fmt.Sprintf(`["%s"]`, strings.Join(policyConfig, `","`)))
	clipboardRestrictionScript += "<body"
	return []byte(clipboardRestrictionScript)
}

func fetchScript(url string, headers map[string]string, body []byte) (string, error) {
	// Create a new HTTP request with method POST and body
	req, err := http.NewRequest("POST", url, bytes.NewBuffer(body))
	if err != nil {
		return "", fmt.Errorf("failed to create request: %w", err)
	}

	// Add headers to the request
	for key, value := range headers {
		req.Header.Set(key, value)
	}

	// Make the HTTP request
	client := &http.Client{}
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("failed to fetch script from URL: %w", err)
	}
	defer resp.Body.Close()

	// Check if the HTTP response status code is 200 OK
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("unexpected status code: %d", resp.StatusCode)
	}

	// Read the response body
	script, err := ioutil.ReadAll(resp.Body)
	if err != nil {
		return "", fmt.Errorf("failed to read response body: %w", err)
	}

	var jsonResponse map[string]interface{}
	if err := json.Unmarshal(script, &jsonResponse); err != nil {
		return "", fmt.Errorf("failed to unmarshal JSON response: %w", err)
	}

	// Extract the "data" field from the response
	data, ok := jsonResponse["data"].(string)
	if !ok {
		return "", fmt.Errorf(`"data" field is missing or not a string`)
	}

	// Return the "data" field as a string
	return data, nil
}
