package main

import (
	"fmt"
	dropboxTester "mitmproxy-go/applications/dropbox/_tester"
	figmaTester "mitmproxy-go/applications/figma/_tester"
	slackTester "mitmproxy-go/applications/slack/_tester"
	zohoTester "mitmproxy-go/applications/zoho/_tester"
	"mitmproxy-go/unitTestUtility"
	"os"
)

func GenerateUnitTestResult() {
	netFailCount := 0
	netPassCount := 0

	testResults := map[string]unitTestUtility.TestResult{
		`Slack`:   {FailedScore: slackTester.CasesFailed, PassedScore: slackTester.CasesPassed},
		`Figma`:   {FailedScore: figmaTester.CasesFailed, PassedScore: figmaTester.CasesPassed},
		`Zoho`:    {FailedScore: zohoTester.CasesFailed, PassedScore: zohoTester.CasesPassed},
		`Dropbox`: {FailedScore: dropboxTester.CasesFailed, PassedScore: dropboxTester.CasesPassed},
	}

	for _, value := range testResults {
		netFailCount += value.FailedScore
		netPassCount += value.PassedScore
	}

	fmt.Println("\n")
	fmt.Println(unitTestUtility.BlackBackground + unitTestUtility.BoldText + unitTestUtility.UnderlineText + unitTestUtility.CyanText + "Unit Testing Results:" + unitTestUtility.ResetTextFormat)
	fmt.Println(unitTestUtility.BlackBackground + unitTestUtility.BoldText + unitTestUtility.GreenText + "Total Passed Cases : " + fmt.Sprint(netPassCount) + " " + unitTestUtility.TickSymbol + "   " + unitTestUtility.BlueText + "[ " + unitTestUtility.YellowText + "see success logs at -> " + unitTestUtility.BlueText + unitTestUtility.UnderlineText + unitTestUtility.GetRelativeWorkingDirectory() + "/unit-test-success.log ]" + unitTestUtility.ResetTextFormat)
	fmt.Println(unitTestUtility.BlackBackground + unitTestUtility.BoldText + unitTestUtility.RedText + "Total Failed Cases : " + fmt.Sprint(netFailCount) + " " + unitTestUtility.CrossSymbol + "   " + unitTestUtility.BlueText + "[ " + unitTestUtility.YellowText + "see failure logs at -> " + unitTestUtility.BlueText + unitTestUtility.UnderlineText + unitTestUtility.GetRelativeWorkingDirectory() + "/unit-test-failure.log ]" + unitTestUtility.ResetTextFormat)

	//exit with exit code 1
	if netFailCount > 0 {
		os.Exit(1)
	}
}

func main() {

	GenerateUnitTestResult()

}
