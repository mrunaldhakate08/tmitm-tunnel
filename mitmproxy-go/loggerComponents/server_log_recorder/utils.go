package server_log_recorder

import (
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	"mitmproxy-go/utility"
	"os"
	"time"
)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func GetUuidValue(flow *proxy.Flow, userId string) string {
	cookieMap := utility.ParseCookieString(flow.Request.Header.Get("Cookie"))
	if cookieValue, exists := cookieMap["MOUUID"]; exists {
		return cookieValue
	} else {
		flow.Request.Header.Set("MOUUID", base64.StdEncoding.EncodeToString([]byte(userId)))
		flow.Request.Header.Set("MOUUID-Set-Value", "true")
		
		return base64.StdEncoding.EncodeToString([]byte(userId))
	}
}

func SetUuidValue(flow *proxy.Flow, userId string) {
	if flow.Request.Header.Get("MOUUID-Set-Value") == "true" && flow.Request.Header.Get("MOUUID") != "" {
		cookieValue := fmt.Sprintf("MOUUID=%s; Path=/; Domain=%s; Expires=%s", flow.Request.Header.Get("MOUUID"), flow.Request.URL.Host, time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC1123))
		flow.Response.Header.Add("Set-Cookie", cookieValue)
	} else if flow.Request.Header.Get("MOUUID-Set-Value") == "true" {
		cookieValue := fmt.Sprintf("MOUUID=%s; Path=/; Domain=%s; Expires=%s", base64.StdEncoding.EncodeToString([]byte(userId)), flow.Request.URL.Host, time.Now().Add(5*time.Hour).UTC().Format(time.RFC1123))
		flow.Response.Header.Add("Set-Cookie", cookieValue)
	}
}

func GetRcuidValue(flow *proxy.Flow) string {
	rcuidReqValue := flow.Request.Header.Get("MORCUID")
	if rcuidReqValue == "" {
		// UUID not found assigned a new UUID
		rcuidReqValue = uuid.New().String()
		flow.Request.Header.Set("MORCUID", rcuidReqValue)
		return rcuidReqValue
	}
	return rcuidReqValue
}
