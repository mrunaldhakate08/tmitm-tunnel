package server_log_recorder

import (
	"encoding/json"
	"log"
	"os"
	"sync"
	"time"
)

var (
	errorLogFile        *os.File
	debugLogFile        *os.File
	debugLogFileForFlow *os.File
	ErrorLog            *JSONLogger
	DebugLog            *JSONLogger
	DebugLogForFlow     *JSONLogger
	err                 error
	logMu               sync.Mutex
)

type JSONLogger struct {
	logger *log.Logger
}

type LogMessage struct {
	Application string      `json:"application,omitempty"`
	Uuid        string      `json:"uuid,omitempty"`
	Rcuid       string      `json:"rcuid,omitempty"`
	FilePath    string      `json:"file-path,omitempty"`
	PackageName string      `json:"package-name,omitempty"`
	FuncName    string      `json:"function-name,omitempty"`
	Parameters  interface{} `json:"parameters,omitempty"`
	Error       string      `json:"error,omitempty"`
	Message     string      `json:"message,omitempty"`
	Timestamp   string      `json:"timestamp,omitempty"`
}

func NewJSONLogger(out *os.File) *JSONLogger {
	return &JSONLogger{
		logger: log.New(out, "", 0),
	}
}

func (jl *JSONLogger) Println(message LogMessage) {
	// MarshalIndent formats the JSON data with indentation and line breaks
	prettyJSON, err := json.MarshalIndent(message, "", "  ")
	if err != nil {
		jl.logger.Println("Error marshaling JSON:", err)
		return
	}

	// Use a mutex to ensure that writes to the log file are synchronized
	logMu.Lock()
	defer logMu.Unlock()

	jl.logger.Println(string(prettyJSON))
}

func InitializeServerLogStream() {
	// Create Error Logger File
	errorLogFile, err = os.OpenFile(GetWorkingDirectory()+"/logs/error.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatal("Failed to open error log file: ", err)
	}

	// Initialize a new logger for Error Logs
	ErrorLog = NewJSONLogger(errorLogFile)

	// Create Debug Logger File
	debugLogFile, err = os.OpenFile(GetWorkingDirectory()+"/logs/debug.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatal("Failed to open debug log file: ", err)
	}

	// Initialize a new logger for Debug Logs
	DebugLog = NewJSONLogger(debugLogFile)

	//Create Debug Logger File For Flow
	debugLogFileForFlow, err = os.OpenFile(GetWorkingDirectory()+"/logs/debugForFlow.log", os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0666)
	if err != nil {
		log.Fatal("Failed to open debug log file: ", err)
	}

	// Initialize a new logger for Debug Logs
	DebugLogForFlow = NewJSONLogger(debugLogFileForFlow)
}

func WriteDebugLog(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, logMessage string) {
	go func() {
		// Debug log message
		message := LogMessage{
			Application: application,
			Uuid:        uuid,
			Rcuid:       rcuid,
			FilePath:    filepath,
			PackageName: packageName,
			FuncName:    functionName,
			Parameters:  parameters,
			Message:     logMessage,
			Timestamp:   time.Now().Format(time.RFC3339),
		}

		// Log the message in the debug log file
		DebugLog.Println(message)
	}()
}

func WriteDebugLogForFlow(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, logMessage string) {
	go func() {
		// Debug log message
		message := LogMessage{
			Application: application,
			Uuid:        uuid,
			Rcuid:       rcuid,
			FilePath:    filepath,
			PackageName: packageName,
			FuncName:    functionName,
			Parameters:  parameters,
			Message:     logMessage,
			Timestamp:   time.Now().Format(time.RFC3339),
		}

		// Log the message in the debug log file
		DebugLogForFlow.Println(message)
	}()
}

func WriteErrorLog(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, errMessage, logMessage string) {
	go func() {
		// Error log message
		message := LogMessage{
			Application: application,
			Uuid:        uuid,
			Rcuid:       rcuid,
			FilePath:    filepath,
			PackageName: packageName,
			FuncName:    functionName,
			Parameters:  parameters,
			Error:       errMessage,
			Message:     logMessage,
			Timestamp:   time.Now().Format(time.RFC3339),
		}

		// Log the message in the error log file
		ErrorLog.Println(message)
	}()
}
