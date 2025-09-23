package services

import (
	"agent-mitmproxy-go/envConfig"
	"agent-mitmproxy-go/loggerComponents/server_log_recorder"
	"agent-mitmproxy-go/serverComponents/cipher_suite"
	"agent-mitmproxy-go/utility/httpUtility"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
)

type TokenRetrievalObject struct {
	appId     string
	tenantId  string
	groupId   string
	timeStamp string
	appName   string
	userKey   string
	authKey   string
	sessionId string
}

type TokenRetrievalResponseObject struct {
	Status  bool   `json:"status"`
	Message string `json:"message"`
	Gat     string `json:"gat"`
}

func getEncryptionKey(ts, tid, aid, gid string) string {
	concatenated := ts + "$$" + tid + "@@" + aid + "##" + gid
	hasher := sha256.New()
	hasher.Write([]byte(concatenated))
	return hex.EncodeToString(hasher.Sum(nil))
}

func RetriveGatTokenFromCentralizedStore(requestObj *TokenRetrievalObject) *TokenRetrievalResponseObject {
	if requestObj == nil {
		return nil
	}
	requestUrl := fmt.Sprintf("%s/agent/status/%s/%s/%s/%s", envConfig.ReverseProxyHost, requestObj.timeStamp, requestObj.tenantId, requestObj.appId, requestObj.groupId)

	apiHeaders := make(map[interface{}]interface{})

	encryptionKey := getEncryptionKey(requestObj.timeStamp, requestObj.tenantId, requestObj.appId, requestObj.groupId)
	authKey := cipher_suite.EncryptXOR(requestObj.authKey, encryptionKey)
	appName := cipher_suite.EncryptXOR(requestObj.appName, encryptionKey)
	sessionId := cipher_suite.EncryptXOR(requestObj.sessionId, encryptionKey)
	userKey := cipher_suite.EncryptXOR(requestObj.userKey, encryptionKey)

	payload := []byte(`{"ak":"` + authKey + `", "an":"` + appName + `","sid": "` + sessionId + `","uk": "` + userKey + `"}`)

	// Set Headers for API request
	apiHeaders["Authorization"] = envConfig.RetrieveAuthConfig().AgentApiKey
	apiHeaders["Content-Type"] = "application/json"

	apiRespBody := httpUtility.PostRequest(requestUrl, payload, apiHeaders)
	var dataJson TokenRetrievalResponseObject

	server_log_recorder.WriteDebugLog("server-event", "server-event", "server-event", "Polling", "Polling", "Polling", map[string]interface{}{
		"polling": string(apiRespBody),
	}, "CASB Request Cookie handling flow completed.")

	err := json.Unmarshal(apiRespBody, &dataJson)
	if err != nil {
		return nil
	}

	return &dataJson
}
