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
	Name        = "Dropbox | Test Case - "
	Pass        = "Passed  ✔"
	Fail        = "Failed  ✘"
	PackagePath = unitTestUtility.GetRelativeWorkingDirectory() + "applications/dropbox"
	PackageName = "dropbox"
)

type InputCaseStructure struct {
	handleCasbResponse       RequestResponseHandlerDropbox
	baseControllerInput      BaseControllerDropbox
	samlRequestModifierInput SamlRequestModifierDropbox
	applicationSelectorInput ApplicationSelectorDropbox
}

type OutputExpectedStructure struct {
	handleCasbResponse          RequestResponseHandlerDropbox
	baseControllerExpected      BaseControllerDropbox
	samlRequestModifierExcepted SamlRequestModifierDropbox
	applicationSelectorExpected ApplicationSelectorDropbox
}

type OutputReceivedStructure struct {
	handleCasbResponse          RequestResponseHandlerDropbox
	baseControllerReceived      BaseControllerDropbox
	samlRequestModifierReceived SamlRequestModifierDropbox
	applicationSelectorReceived ApplicationSelectorDropbox
}

type BaseControllerDropbox struct {
	flow         *proxy.Flow `json:"flow"`
	webCycleType string      `json:"webCycleType"`
}

type RequestResponseHandlerDropbox struct {
	flow     *proxy.Flow               `json:"flow"`
	jwtToken *jwtOperations.ProxyToken `json:"jwtToken"`
	uuid     string                    `json:"uuid"`
	rcuid    string                    `json:"rcuid"`
}

type SamlRequestModifierDropbox struct {
	flow  *proxy.Flow `json:"flow"`
	uuid  string      `json:"uuid"`
	rcuid string      `json:"rcuid"`
}

type ApplicationSelectorDropbox struct {
	flow    *proxy.Flow `json:"flow"`
	appName string      `json:"appName"`
}

type TestCasesStructure struct {
	description        string
	testInput          InputCaseStructure
	testExpectedOutput OutputExpectedStructure
	testReceivedOutput OutputReceivedStructure
}

func init() {

	server_log_recorder.InitializeServerLogStream()

	testResult := dropboxpackageTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
