package timeBasedRestriction

import (
	"log"
	"strings"
	"time"
)

func TimeBasedRestrictionHandler(startTime string, endTime string, timeZoneLocation string, accessControl string, uuid string, rcuid string) (bool, string) {
	targetTimeZone, err := time.LoadLocation(timeZoneLocation)
	if err != nil {
		log.Println("Error occurred retrieving timezone. ", err)
	}
	currentTime := time.Now().In(targetTimeZone)
	today := TruncateToStartOfDay(currentTime)
	lowerBound, err := time.Parse("15:04", startTime)
	if err != nil {
		log.Println("Invalid time format encountered in Lower Bound Time.", err)
		return false, currentTime.Format("2006-01-02 15:04:05")
	}
	upperBound, err := time.Parse("15:04", endTime)
	if err != nil {
		log.Println("Invalid time format encountered in Upper Bound Time.", err)
		return false, currentTime.Format("2006-01-02 15:04:05")
	}

	// If upperbound lower bound than upper bound is of next day.
	if upperBound.Equal(lowerBound) || upperBound.Before(lowerBound) {
		upperBound = upperBound.Add(24 * time.Hour)
	}

	lowerBound = today.Add(toDuration(lowerBound))
	upperBound = today.Add(toDuration(upperBound))

	withinLimits := (currentTime.Equal(lowerBound) || currentTime.After(lowerBound)) && (currentTime.Equal(upperBound) || currentTime.Before(upperBound))

	if strings.TrimSpace(accessControl) == "" {
		accessControl = "allow"
	}

	if accessControl == "allow" && withinLimits {
		return true, currentTime.Format("2006-01-02 15:04:05")
	} else if accessControl == "deny" && !withinLimits {
		return true, currentTime.Format("2006-01-02 15:04:05")
	}
	return false, currentTime.Format("2006-01-02 15:04:05")
}

func TruncateToStartOfDay(t time.Time) time.Time {
	return time.Date(t.Year(), t.Month(), t.Day(), 0, 0, 0, 0, t.Location())
}

func toDuration(date time.Time) time.Duration {
	return time.Hour*time.Duration(date.Hour()) +
		time.Minute*time.Duration(date.Minute()) +
		time.Second*time.Duration(date.Second())
}
