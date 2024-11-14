package main

import (
	"fmt"
	// utilsTest "mitmproxy-go/loggerComponents/loggerUtility/_tester"
	// loggingTest "mitmproxy-go/envConfig/_tester"
	"mitmproxy-go/unitTestUtility"
	utilityTest "mitmproxy-go/utility/_tester"

	// httpUtilityTest "mitmproxy-go/utility/httpUtility/_tester"
	"os"
)

func GenerateUnitTestResult() {
	netFailCount := 0
	netPassCount := 0

	testResults := map[string]unitTestUtility.TestResult{
		`Dynamic Request Configurations`: {FailedScore: utilityTest.CasesFailed, PassedScore: utilityTest.CasesPassed},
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
