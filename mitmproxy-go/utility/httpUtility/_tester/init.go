package _tester

import (
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name                    = "Http Utility | Test Case - "
	Pass                    = "Passed  ✔"
	Fail                    = "Failed  ✘"
	FilePath                = unitTestUtility.GetRelativeWorkingDirectory() + "/utility/httpUtility/httpGetRequest.go"
	PackageName             = "httpUtility"
	FunctionNamePostRequest = "func PostRequest(url string, payload []byte, headers map[interface{}]interface{}) []byte"
	FunctionNameGetRequest  = "func GetRequest(url string, query map[interface{}]interface{}, headers map[interface{}]interface{}) []byte"
)

type testCasesStructure struct {
	input              any
	testExpectedOutput any
	description        string
}

type GetRequestInputCaseStructure struct{
	url                string
	query              map[interface{}]interface{}
	headers            map[interface{}]interface{}
}

type PostRequestInputCaseStructure struct{
	url                string
	payload            []byte
	headers            map[interface{}]interface{}
}

func init() {
	testResult := httpUtilityTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore
}
