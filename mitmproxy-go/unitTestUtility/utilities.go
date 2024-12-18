package unitTestUtility

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"

	"github.com/davecgh/go-spew/spew"
)

func DisplayTestCaseResult(testCaseSuccessStatus bool, caseNumber int) {
	if testCaseSuccessStatus {
		fmt.Println(BlueBackground + BoldText + YellowText + "Test Case - " + fmt.Sprint(caseNumber) + StopUnderline + ": " + GreenText + "Passed " + TickSymbol + ResetTextFormat)
	} else {
		fmt.Println(BlueBackground + BoldText + YellowText + "Test Case - " + fmt.Sprint(caseNumber) + StopUnderline + ": " + RedText + "Failed " + CrossSymbol + ResetTextFormat)
	}
}

func DisplayCurrentTestCasePackageDetails(testCaseName string, testCaseFilePath string, packageName string) {
	fmt.Println("\n")
	fmt.Println(BlackBackground + BoldText + MagentoText + "[ " + UnderlineText + "Package:" + StopUnderline + " " + YellowText + packageName + MagentoText + " | " + UnderlineText + "Test Case:" + StopUnderline + " " + YellowText + testCaseName + MagentoText + " ] -> " + WhiteText + "(" + testCaseFilePath + ")" + ResetTextFormat)
}

func WriteFailedTestCasesOutput(Name string, Status string, Description string, PackageFile string, FilePath string, FunctionName string, InputValues interface{}, ExpectedOutput interface{}, ReceivedOutput interface{}) {
	failureTestData := TestCaseOutputStructure{
		Name:         Name,
		Status:       Status,
		Description:  Description,
		PackageName:  PackageFile,
		FilePath:     FilePath,
		FunctionName: FunctionName,
		TestDetails: map[string]interface{}{
			"Input Values":    spew.Sdump(InputValues),
			"Values Expected": spew.Sdump(ExpectedOutput),
			"Values Received": spew.Sdump(ReceivedOutput),
		},
	}

	file, err := os.OpenFile(FailureTestCaseFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		fmt.Println("Error opening JSON file:", err)
		return
	}
	defer file.Close()

	// Marshal the new data into JSON
	newData, err := json.MarshalIndent(failureTestData, "", "  ")
	if err != nil {
		fmt.Println("Error marshaling JSON:", err)
		return
	}

	fmt.Println(BoldText + CyanText + string(newData) + ResetTextFormat)

	// Write the new JSON data to the file with a comma to separate it from the existing data
	if _, err := file.Write([]byte("\n" + string(newData))); err != nil {
		fmt.Println("Error writing JSON to file:", err)
		return
	}
}

func WriteSuccessTestCasesOutput(Name string, Status string, Description string, PackageFile string, FilePath string, FunctionName string, InputValues interface{}, ExpectedOutput interface{}, ReceivedOutput interface{}) {
	successTestData := TestCaseOutputStructure{
		Name:         Name,
		Status:       Status,
		Description:  Description,
		PackageName:  PackageFile,
		FilePath:     FilePath,
		FunctionName: FunctionName,
		TestDetails: map[string]interface{}{
			"Input Values":    spew.Sdump(InputValues),
			"Values Expected": spew.Sdump(ExpectedOutput),
			"Values Received": spew.Sdump(ReceivedOutput),
		},
	}
	file, err := os.OpenFile(SuccessTestCaseFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		fmt.Println("Error opening JSON file:", err)
		return
	}
	defer file.Close()

	// Marshal the new data into JSON
	newData, err := json.MarshalIndent(successTestData, "", "  ")
	if err != nil {
		fmt.Println("Error marshaling JSON:", err)
		return
	}

	// Write the new JSON data to the file with a comma to separate it from the existing data
	if _, err := file.WriteString(("\n" + string(newData))); err != nil {
		fmt.Println("Error writing JSON to file:", err)
		return
	}
}

func GetRelativeWorkingDirectory() string {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}

	flag := false
	relativePath := "."

	relativePathList := strings.Split(cwd, "/")

	for i := 0; i < len(relativePathList); i++ {
		if flag {
			relativePath += "/" + relativePathList[i]
		}
		if relativePathList[i] == "go-proxy-handler" {
			flag = true
		}
	}
	return relativePath
}
