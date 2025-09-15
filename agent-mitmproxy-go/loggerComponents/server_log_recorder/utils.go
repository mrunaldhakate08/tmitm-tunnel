package server_log_recorder

import (
	"agent-mitmproxy-go/utility"
	"encoding/base64"
	"fmt"
	"os"
	"time"

	"github.com/google/uuid"
)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}


func GetUuidValue(cookieString string, userId string) (string, bool) {
	cookieMap := utility.ParseCookieString(cookieString)

	if cookieValue, exists := cookieMap["MOUUID"]; exists {
		return cookieValue, false
	} else {
		return base64.StdEncoding.EncodeToString([]byte(userId)), true
	}
}

func SetUuidValue(userId string, host string, setMoUuidValue string, moUuidValue string) string {
	if setMoUuidValue == "true" && moUuidValue != "" {
		cookieValue := fmt.Sprintf("MOUUID=%s; Path=/; Domain=%s; Expires=%s", moUuidValue, host, time.Now().Add(7*24*time.Hour).UTC().Format(time.RFC1123))
		return cookieValue
	} else if setMoUuidValue == "true" {
		cookieValue := fmt.Sprintf("MOUUID=%s; Path=/; Domain=%s; Expires=%s", base64.StdEncoding.EncodeToString([]byte(userId)), host, time.Now().Add(5*time.Hour).UTC().Format(time.RFC1123))
		return cookieValue
	}
	return ""
}

func GetRcuidValue(rcuidHeaderValue string) (string, bool) {
	rcuidReqValue := rcuidHeaderValue
	if rcuidReqValue == "" {
		// UUID not found assigned a new UUID
		rcuidReqValue = uuid.New().String()
		return rcuidReqValue, true
	}
	return rcuidReqValue, false
}
