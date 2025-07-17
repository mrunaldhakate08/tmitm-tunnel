package _tester

import (
	"mitmproxy-go/loggerComponents/server_log_recorder"
	"mitmproxy-go/mitmproxyComponents/mitmproxy/proxy"
	jwtOperations "mitmproxy-go/serverComponents/jwt_operations"
	"mitmproxy-go/storage/mongoDb/connection"
	"mitmproxy-go/storage/redis/redisConnection"
	"mitmproxy-go/unitTestUtility"
)

var (
	CasesPassed = 0
	CasesFailed = 0
)

var (
	Name        = "Figma | Test Case - "
	Pass        = "Passed  ✔"
	Fail        = "Failed  ✘"
	PackagePath = unitTestUtility.GetRelativeWorkingDirectory() + "applications/figma"
	PackageName = "figma"
)

type InputCaseStructure struct {
	handleCasbResponse       RequestResponseHandlerFigma
	baseControllerInput      BaseControllerFigma
	samlRequestModifierInput SamlRequestModifierFigma
}

type OutputExpectedStructure struct {
	handleCasbResponse          RequestResponseHandlerFigma
	baseControllerExpected      BaseControllerFigma
	samlRequestModifierExcepted SamlRequestModifierFigma
}

type OutputReceivedStructure struct {
	handleCasbResponse          RequestResponseHandlerFigma
	baseControllerReceived      BaseControllerFigma
	samlRequestModifierReceived SamlRequestModifierFigma
}

type BaseControllerFigma struct {
	flow         *proxy.Flow `json:"flow"`
	webCycleType string      `json:"webCycleType"`
}

type RequestResponseHandlerFigma struct {
	flow     *proxy.Flow               `json:"flow"`
	jwtToken *jwtOperations.ProxyToken `json:"jwtToken"`
	uuid     string                    `json:"uuid"`
	rcuid    string                    `json:"rcuid"`
}

type SamlRequestModifierFigma struct {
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
	connection.EstablishConnection()
	redisConnection.EstablishConnection()
	testResult := figmapackageTester()
	CasesPassed += testResult.PassedScore
	CasesFailed += testResult.FailedScore

}
