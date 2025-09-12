package server_log_recorder

import (
	"encoding/base64"
	"fmt"
	"github.com/google/uuid"
	"net/url"
	"os"
	"strings"
	"time"

)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func ParseCookieString(cookieString string) map[string]string {
	cookieMap := make(map[string]string)
	cookies := strings.Split(cookieString, "; ")

	if len(cookies) < 1 {
		return nil
	}

	for _, cookiePair := range cookies {
		cookieParts := strings.SplitN(cookiePair, "=", 2)
		key := cookieParts[0]

		// FIX: Check if value exists before accessing
		var value string
		if len(cookieParts) > 1 {
			var err error
			value, err = url.QueryUnescape(cookieParts[1])
			if err != nil {
				value = cookieParts[1] // Use raw value if unescape fails
			}
		} else {
			value = "" // No value part, set empty string
		}

		cookieMap[key] = value
	}

	return cookieMap
}

func GetUuidValue(cookieString string, userId string) (string, bool) {
	cookieMap := ParseCookieString(cookieString)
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
