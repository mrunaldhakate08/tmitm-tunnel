package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name        = "Utility | Test Case - "
	Pass        = "Passed  ✔"
	Fail        = "Failed  ✘"
	FilePath    = unitTestUtility.GetRelativeWorkingDirectory() + "/utility/utility.go"
	PackageName = "utility"
)

type testCasesStructure struct {
	input              any
	testExpectedOutput any
	description        string
}

func init() {

	testResult := responseUtilityTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
