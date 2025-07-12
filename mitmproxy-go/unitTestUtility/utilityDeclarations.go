package unitTestUtility

var (
	RedText     = "\033[31m"
	CyanText    = "\033[36m"
	GreenText   = "\033[32m"
	BlueText    = "\033[34m"
	MagentoText = "\033[35m"
	YellowText  = "\033[33m"
	BlackText   = "\x1b[30m"
	WhiteText   = "\x1b[37m"

	BoldText      = "\033[1m"
	UnderlineText = "\033[4m"
	StopUnderline = "\x1b[24m"
	ItalicText    = "\033[3m"

	BlackBackground   = "\x1b[40m"
	RedBackground     = "\x1b[41m"
	GreenBackground   = "\x1b[42m"
	YellowBackground  = "\x1b[43m"
	BlueBackground    = "\x1b[44m"
	MagentaBackground = "\x1b[45m"
	CyanBackground    = "\x1b[46m"
	WhiteBackground   = "\x1b[47m"

	ResetTextFormat = "\033[0m"

	TickSymbol  = "✔ "
	CrossSymbol = "✘ "
)

type TestResult struct {
	PassedScore int
	FailedScore int
}

var (
	SuccessTestCaseFile = GetRelativeWorkingDirectory() + "/unit-test-success.log"
	FailureTestCaseFile = GetRelativeWorkingDirectory() + "/unit-test-failure.log"
)

type TestCaseOutputStructure struct {
	Name         string                 `json:"Case Name"`
	Status       string                 `json:"Test Status"`
	Description  string                 `json:"Case Description"`
	FilePath     string                 `json:"File Path"`
	PackageName  string                 `json:"Package Name"`
	FunctionName string                 `json:"Function Name"`
	TestDetails  map[string]interface{} `json:"Detailed Test Values"`
}
