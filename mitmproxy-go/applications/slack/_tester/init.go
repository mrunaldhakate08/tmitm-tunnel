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
	Name        = "Slack | Test Case - "
	Pass        = "Passed  ✔"
	Fail        = "Failed  ✘"
	PackagePath = unitTestUtility.GetRelativeWorkingDirectory() + "applications/slack"
	PackageName = "slack"
)

type InputCaseStructure struct {
	handleCasbResponse       RequestResponseHandlerSlack
	baseControllerInput      BaseControllerSlack
	samlRequestModifierInput SamlRequestModifierSlack
}

type OutputExpectedStructure struct {
	handleCasbResponse          RequestResponseHandlerSlack
	baseControllerExpected      BaseControllerSlack
	samlRequestModifierExcepted SamlRequestModifierSlack
}

type OutputReceivedStructure struct {
	handleCasbResponse          RequestResponseHandlerSlack
	baseControllerReceived      BaseControllerSlack
	samlRequestModifierReceived SamlRequestModifierSlack
}

type BaseControllerSlack struct {
	flow         *proxy.Flow `json:"flow"`
	webCycleType string      `json:"webCycleType"`
}

type RequestResponseHandlerSlack struct {
	flow     *proxy.Flow               `json:"flow"`
	jwtToken *jwtOperations.ProxyToken `json:"jwtToken"`
	uuid     string                    `json:"uuid"`
	rcuid    string                    `json:"rcuid"`
}

type SamlRequestModifierSlack struct {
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

	testResult := slackpackageTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
