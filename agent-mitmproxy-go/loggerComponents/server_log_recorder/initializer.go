package server_log_recorder

import (
	"agent-mitmproxy-go/storage/localStorage"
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

	// Channel-based logging to prevent goroutine explosion
	logChannel   chan LogMessage
	errorChannel chan LogMessage
	flowChannel  chan LogMessage
	once         sync.Once
)

type JSONLogger struct {
	logger *log.Logger
}

type LogMessage struct {
	Application string      `json:"application,omitempty"`
	Uuid        string      `json:"uuid,omitempty"`
	Rcuid       string      `json:"rcuid,omitempty"`
	IP          string      `json:"ip,omitempty"`
	FilePath    string      `json:"file-path,omitempty"`
	PackageName string      `json:"package-name,omitempty"`
	FuncName    string      `json:"function-name,omitempty"`
	Parameters  interface{} `json:"parameters,omitempty"`
	Error       string      `json:"error,omitempty"`
	Message     string      `json:"message,omitempty"`
	Timestamp   string      `json:"timestamp,omitempty"`
	LogType     string      `json:"-"` // Internal field to distinguish log types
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
	defer logMu.Unlock() // ← FIX: Added missing unlock!

	jl.logger.Println(string(prettyJSON))
}

func InitializeServerLogStream() {
	// Create logs directory if it doesn't exist
	logsDir := GetWorkingDirectory() + "/logs"
	err = os.MkdirAll(logsDir, 0755)
	if err != nil {
		log.Fatal("Failed to create logs directory: ", err)
	}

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

	// Initialize channel-based logging system
	initializeChannelLogging()
}

// Initialize channel-based logging to prevent goroutine explosion
func initializeChannelLogging() {
	once.Do(func() {
		// Buffered channels to handle bursts
		logChannel = make(chan LogMessage, 1000)
		errorChannel = make(chan LogMessage, 1000)
		flowChannel = make(chan LogMessage, 1000)

		// Single goroutine for each log type
		go debugLogWorker()
		go errorLogWorker()
		go flowLogWorker()
	})
}

// Worker goroutines (only 3 total, not thousands!)
func debugLogWorker() {
	for message := range logChannel {
		DebugLog.Println(message)
	}
}

func errorLogWorker() {
	for message := range errorChannel {
		ErrorLog.Println(message)
	}
}

func flowLogWorker() {
	for message := range flowChannel {
		DebugLogForFlow.Println(message)
	}
}

// NEW: Improved WriteDebugLog - no goroutine explosion!
func WriteDebugLog(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, logMessage string) {
	message := LogMessage{
		Application: application,
		Uuid:        uuid,
		Rcuid:       rcuid,
		IP:          localStorage.DeviceIp(),
		PackageName: packageName,
		FuncName:    functionName,
		Parameters:  parameters,
		Message:     logMessage,
		Timestamp:   time.Now().Format(time.RFC3339),
	}

	// Non-blocking send to channel
	select {
	case logChannel <- message:
		// Message sent successfully
	default:
		// Channel full, log is dropped (prevents blocking)
		log.Println("Warning: Debug log channel full, message dropped")
	}
}

func WriteDebugLogForFlow(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, logMessage string) {
	message := LogMessage{
		Application: application,
		Uuid:        uuid,
		Rcuid:       rcuid,
		PackageName: packageName,
		FuncName:    functionName,
		Parameters:  parameters,
		Message:     logMessage,
		Timestamp:   time.Now().Format(time.RFC3339),
	}

	select {
	case flowChannel <- message:
		// Message sent successfully
	default:
		log.Println("Warning: Flow log channel full, message dropped")
	}
}

func WriteErrorLog(application, uuid, rcuid, filepath, packageName, functionName string, parameters interface{}, errMessage, logMessage string) {
	message := LogMessage{
		Application: application,
		Uuid:        uuid,
		Rcuid:       rcuid,
		PackageName: packageName,
		FuncName:    functionName,
		Parameters:  parameters,
		Error:       errMessage,
		Message:     logMessage,
		Timestamp:   time.Now().Format(time.RFC3339),
	}

	select {
	case errorChannel <- message:
		// Message sent successfully
	default:
		log.Println("Warning: Error log channel full, message dropped")
	}
}
