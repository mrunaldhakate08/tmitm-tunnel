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
	FilePath     = unitTestUtility.GetRelativeWorkingDirectory() + "/envConfig/logging.go"
	PackageName  = "envConfig"
	FunctionName = "func UpdateLoggingConfig(keyPath string, value string)"
)

type testCasesStructure struct {
	keyPath            string
	value              string
	description        string
	testExpectedOutput bool
	testReceivedOutput bool
}

func init() {
	testResult := httpUtilityTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
