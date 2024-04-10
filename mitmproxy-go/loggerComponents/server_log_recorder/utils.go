package server_log_recorder

import (
	"fmt"
	"github.com/google/uuid"
	"net/http"
	"os"
)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func GetUuidValue(request *http.Request) string {
	uuidReq, Err := request.Cookie("MOUUID")
	if Err != nil || uuidReq.Value == "" {
		uuidReqValue := request.Header.Get("MOUUID")
		if uuidReqValue == "" {

			// UUID not found assigned a new UUID
			uuidReqValue = uuid.New().String()
			request.Header.Set("MOUUID", uuidReqValue)
			request.Header.Set("Update-MOUUID", "true")

			// Requesting Request Cycle Unique ID
			//rcuid := GetRcuidValue(request, uuidReqValue)

			return uuidReqValue
		}
		return uuidReqValue
	}
	return uuidReq.Value
}

func GetRcuidValue(request *http.Request, UUID string) string {
	rcuidReqValue := request.Header.Get("MORCUID")
	if rcuidReqValue == "" {
		// UUID not found assigned a new UUID
		rcuidReqValue = uuid.New().String()
		request.Header.Set("MORCUID", rcuidReqValue)
		return rcuidReqValue
	}
	return rcuidReqValue
}
