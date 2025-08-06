package cipher_suite

import (
	"fmt"
	"mitmproxy-go/loggerComponents/logger"
)

func SplitSamlXmlIntoParts(xmlString string, partLength int, uuid string, rcuid string) ([]string, error) {
	logger.SetRequestID(uuid)
	logger.Info("Starting SAML XML splitting")
	logger.Debug("Starting SAML XML splitting - XML: %s, PartLength: %d", xmlString, partLength)

	if len(xmlString) < partLength*9 {
		logger.ErrorWithErr(fmt.Errorf("XML string too short to be split into 9 parts of length %d", partLength),
			"XML string too short for splitting")
		logger.Debug("XML splitting failed - XMLLength: %d, RequiredLength: %d", len(xmlString), partLength*9)
		return nil, fmt.Errorf("XML string too short to be split into 9 parts of length %d", partLength)
	}

	logger.Debug("XML string length validation passed - XMLLength: %d, RequiredLength: %d", len(xmlString), partLength*9)

	var xmlParts []string
	logger.Debug("Starting to split XML into 9 parts")

	for i := 0; i < 9; i++ {
		endIndex := i*partLength + partLength
		if endIndex > len(xmlString) {
			endIndex = len(xmlString)
		}
		xmlParts = append(xmlParts, xmlString[i*partLength:endIndex])
	}

	xmlParts = append(xmlParts, xmlString[9*partLength:])
	logger.Debug("Added remaining part to XML parts: %s", xmlParts)
	logger.Info("SAML XML splitting completed")
	return xmlParts, nil
}

func ShiftSamlResponsePartsForward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error) {
	logger.SetRequestID(uuid)
	logger.Info("Starting SAML response parts forward shift")
	logger.Debug("Starting SAML response parts forward shift - Elements: %+v, ShiftAmount: %d", elements, shiftAmount)

	if len(elements) != 10 {
		logger.ErrorWithErr(fmt.Errorf("array must contain exactly 10 elements"),
			"Invalid elements count for forward shift")
		logger.Debug("Forward shift failed - ElementsCount: %d, Expected: 10", len(elements))
		return nil, fmt.Errorf("array must contain exactly 10 elements")
	}

	logger.Debug("Elements count validation passed - Elements: %+v", elements)

	shiftedElements := make([]string, len(elements))
	shiftedElements[9] = elements[9]
	logger.Debug("Copied last element (index 9) to new position - Element: %s", shiftedElements[9])

	logger.Debug("Starting forward shift of first 9 elements")
	for i := 0; i < 9; i++ {
		newPosition := (i + shiftAmount) % 9
		shiftedElements[newPosition] = elements[i]
		logger.Debug("Shifted element %d to position %d - Element: %s", i, newPosition, elements[i])
	}

	logger.Info("SAML response parts forward shift completed")
	logger.Debug("SAML response parts forward shift completed - ShiftAmount: %d, ShiftedElements: %+v",
		shiftAmount, shiftedElements)

	return shiftedElements, nil
}

func ShiftSamlResponsePartsBackward(elements []string, shiftAmount int, uuid string, rcuid string) ([]string, error) {
	logger.SetRequestID(uuid)
	logger.Info("Starting SAML response parts backward shift")
	logger.Debug("Starting SAML response parts backward shift - Elements: %+v, ShiftAmount: %d", elements, shiftAmount)

	if len(elements) != 10 {
		logger.ErrorWithErr(fmt.Errorf("array must contain exactly 10 elements"),
			"Invalid elements count for backward shift")
		logger.Debug("Backward shift failed - ElementsCount: %d, Expected: 10", len(elements))
		return nil, fmt.Errorf("array must contain exactly 10 elements")
	}

	logger.Debug("Elements count validation passed - Elements: %+v", elements)

	shiftedElements := make([]string, len(elements))
	shiftedElements[9] = elements[9]
	logger.Debug("Copied last element (index 9) to new position - Element: %s", shiftedElements[9])

	logger.Debug("Starting backward shift of first 9 elements")
	for i := 0; i < 9; i++ {
		newPosition := (i + 9 - shiftAmount%9) % 9
		shiftedElements[newPosition] = elements[i]
		logger.Debug("Shifted element %d to position %d - Element: %s", i, newPosition, elements[i])
	}

	logger.Info("SAML response parts backward shift completed")
	logger.Debug("SAML response parts backward shift completed - ShiftAmount: %d, ShiftedElements: %+v",
		shiftAmount, shiftedElements)

	return shiftedElements, nil
}
