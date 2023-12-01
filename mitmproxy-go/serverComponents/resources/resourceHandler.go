package resources

import (
	_ "embed"
	"github.com/gorilla/mux"
	"io"
	"net/http"
	"strings"
)

//go:embed templates/error-400.html
var error400 string

//go:embed templates/error-401.html
var error401 string

//go:embed templates/error-403.html
var error403 string

//go:embed templates/error-404.html
var error404 string

//go:embed templates/error-429.html
var error429 string

const error400Path = "resources/templates/error-400.html"
const error401Path = "resources/templates/error-401.html"
const error403Path = "resources/templates/error-403.html"
const error404Path = "resources/templates/error-404.html"
const error429Path = "resources/templates/error-429.html"
const error500Path = "resources/templates/error-500.html"

func GetErrorResponseHtml(errCode int) string {
	switch errCode {
	case 400:
		{
			return error400
		}
	case 401:
		{
			return error401
		}
	case 403:
		{
			return error403
		}
	case 404:
		{
			return error404
		}
	case 429:
		{
			return error429
		}
	default:
		return "nil"
	}
	return "nil"
}

func GetErrorResponsePath(errCode int) string {
	switch errCode {
	case 400:
		{
			return error400Path
		}
	case 401:
		{
			return error401Path
		}
	case 403:
		{
			return error403Path
		}
	case 404:
		{
			return error404Path
		}
	case 429:
		{
			return error429Path
		}
	case 500:
		{
			return error500Path
		}
	default:
		return "nil"
	}
}

func ServeImage(responseWriter http.ResponseWriter, request *http.Request) {
	// Get the filename from the URL path parameter
	vars := mux.Vars(request)
	filename := vars["filename"]

	// Load the image file
	file, err := http.Dir("resources/media/images").Open(filename)
	if err != nil {
		http.NotFound(responseWriter, request)
		return
	}
	defer file.Close()

	//Get the content type of the image dynamically

	var contentType string

	if strings.Contains(filename, ".svg") {
		contentType = "image/svg+xml"
	} else if strings.Contains(filename, ".webp") {
		contentType = "image/webp"
	} else if strings.Contains(filename, ".jpeg") {
		contentType = "image/jpeg"
	} else if strings.Contains(filename, ".jpg") {
		contentType = "image/jpg"
	} else if strings.Contains(filename, ".avif") {
		contentType = "image/avif"
	} else if strings.Contains(filename, ".png") {
		contentType = "image/png"
	} else {
		contentType = "text/html"
	}

	//Set the content type header
	responseWriter.Header().Set("Content-Type", contentType)

	// Copy the image data to the response writer
	_, err = io.Copy(responseWriter, file)
	if err != nil {
		// Handle the error
	}
}

func ServeCss(responseWriter http.ResponseWriter, request *http.Request) {
	// Get the filename from the URL path parameter
	vars := mux.Vars(request)
	filename := vars["filename"]

	// Load the image file
	file, err := http.Dir("resources/css").Open(filename)
	if err != nil {
		http.NotFound(responseWriter, request)
		return
	}
	defer file.Close()

	//Get the content type of the image dynamically

	//Set the content type header
	responseWriter.Header().Set("Content-Type", "text/css")

	// Copy the image data to the response writer
	_, err = io.Copy(responseWriter, file)
	if err != nil {
		// Handle the error
	}
}
