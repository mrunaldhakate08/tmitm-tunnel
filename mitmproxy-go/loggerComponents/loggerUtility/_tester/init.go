package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name         = "Debug Logging | Test Case - "
	Pass         = "Passed  ✔"
	Fail         = "Failed  ✘"
	FilePath     = unitTestUtility.GetRelativeWorkingDirectory() + "/loggerComponents/loggerUtility/utils.go"
	PackageName  = "loggerUtility"
	FunctionName = "func IsLoggingEnabledForAppAndFlow(appNameForFlow string, flowType string)"
)

type testCasesStructure struct {
	appName            string
	flowType           string
	description        string
	testExpectedOutput bool
	testReceivedOutput bool
}

func init() {

	testResult := utilsTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
