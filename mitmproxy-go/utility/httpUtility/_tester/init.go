package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name         = "Http Utility | Test Case - "
	Pass         = "Passed  ✔"
	Fail         = "Failed  ✘"
	FilePath     = unitTestUtility.GetRelativeWorkingDirectory() + "/utility/httpUtility/httpGetRequest.go"
	PackageName  = "httpUtility"
	FunctionName = "func UpdateLoggingConfig(keyPath string, value string)"
)

type testCasesStructure struct {
	input              any
	testExpectedOutput any
	description        string
}

func init() {
	testResult := httpUtilityTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
