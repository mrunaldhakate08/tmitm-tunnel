package _tester

import (
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name        = "Zoho | Test Case - "
	Pass        = "Passed  ✔"
	Fail        = "Failed  ✘"
	PackagePath = unitTestUtility.GetRelativeWorkingDirectory() + "applications/zoho"
	PackageName = "zoho"
)

type InputCaseStructure struct {
	handleCasbResponse       RequestResponseHandlerZoho
	baseControllerInput      BaseControllerZoho
	samlRequestModifierInput SamlRequestModifierZoho
}

type OutputExpectedStructure struct {
	handleCasbResponse          RequestResponseHandlerZoho
	baseControllerExpected      BaseControllerZoho
	samlRequestModifierExcepted SamlRequestModifierZoho
}

type OutputReceivedStructure struct {
	handleCasbResponse          RequestResponseHandlerZoho
	baseControllerReceived      BaseControllerZoho
	samlRequestModifierReceived SamlRequestModifierZoho
}

type BaseControllerZoho struct {
	flow         *proxy.Flow `json:"flow"`
	webCycleType string      `json:"webCycleType"`
}

type RequestResponseHandlerZoho struct {
	flow     *proxy.Flow               `json:"flow"`
	jwtToken *jwtOperations.ProxyToken `json:"jwtToken"`
	uuid     string                    `json:"uuid"`
	rcuid    string                    `json:"rcuid"`
}

type SamlRequestModifierZoho struct {
	flow  *proxy.Flow `json:"flow"`
	uuid  string      `json:"uuid"`
	rcuid string      `json:"rcuid"`
}

type TestCasesStructure struct {
	description        string
	testInput          InputCaseStructure
	testExpectedOutput OutputExpectedStructure
	testReceivedOutput OutputReceivedStructure
}

func init() {

	server_log_recorder.InitializeServerLogStream()

	testResult := zohopackageTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
