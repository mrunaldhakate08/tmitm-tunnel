package logger

import (
	"fmt"
	"github.com/google/uuid"
	"log"
	"net/http"
	"os"
	"time"
)

var (
	errorLogFile *os.File
	debugLogFile *os.File
	ErrorLog     *log.Logger
	DebugLog     *log.Logger
	err          error
)

func GetWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	return fmt.Sprintf(cwd)
}

func InitializeLogger() {
	// Create Error Logger File
	errorLogFile, err = os.OpenFile(GetWorkingDirectory()+"/logs/error-"+dateStamp()+".log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatal("Failed to open error log file: ", err)
	}

	// Initialize a new logger for Error Logs
	ErrorLog = log.New(errorLogFile, "", log.LstdFlags)

	// Create Debug Logger File
	debugLogFile, err = os.OpenFile(GetWorkingDirectory()+"/logs/debug-"+dateStamp()+".log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatal("Failed to open debug log file: ", err)
	}

	// Initialize a new logger for Debug Logs
	DebugLog = log.New(debugLogFile, "", log.LstdFlags)

}

func dateStamp() string {
	t := time.Now()
	timestamp := t.Format("02-01-2006")

	return fmt.Sprintf(timestamp)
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
			rcuid := GetRcuidValue(request, uuidReqValue)
			WriteErrorLog(uuidReqValue, rcuid, "utility => logger", "logger.go", "GetUuidValue()", "No UUID found in header", fmt.Sprint("Assigned New UUID -> ", uuidReqValue), "No UUID was received from the request.")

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
		WriteDebugLog(UUID, rcuidReqValue, "utility => logger", "logger.go", "GetRcuidValue()", "No UUID found in header", fmt.Sprint("Assigned New RCUID -> ", rcuidReqValue))
		return rcuidReqValue
	}
	return rcuidReqValue
}

func WriteDebugLog(uuid string, rcuid string, packageName string, fileName string, functionName string, logMessage string, parameters string) {
	DebugLog.Println("UUID=" + uuid + " | RCUID=" + rcuid + " | File Location : " + packageName + " => " + fileName + " => " + functionName + " | Message : " + logMessage + " | Parameters : " + parameters)
}

func WriteErrorLog(uuid string, rcuid string, packageName string, fileName string, functionName string, logMessage string, parameters string, errMessage string) {
	ErrorLog.Println("UUID=" + uuid + " | RCUID=" + rcuid + " | File Location : " + packageName + " => " + fileName + " => " + functionName + " | Message : " + logMessage + " | Parameters : " + parameters + " | Error : " + errMessage)
}
