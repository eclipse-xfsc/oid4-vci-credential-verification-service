package api

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestWriteRequestObjectUsesRequestObjectMediaType(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)

	writeRequestObject(c, []byte("header.payload.signature"), nil)

	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d", recorder.Code)
	}
	if contentType := recorder.Header().Get("Content-Type"); contentType != "application/oauth-authz-req+jwt" {
		t.Fatalf("unexpected content type: %s", contentType)
	}
	if body := recorder.Body.String(); body != "header.payload.signature" {
		t.Fatalf("request object must be the raw compact JWT, got %q", body)
	}
}

func TestWriteRequestObjectStopsAfterError(t *testing.T) {
	gin.SetMode(gin.TestMode)
	recorder := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(recorder)

	writeRequestObject(c, []byte("header.payload.signature"), errors.New("not found"))

	if recorder.Code == http.StatusOK {
		t.Fatalf("an error must not be answered with 200")
	}
	if body := recorder.Body.String(); strings.Contains(body, "header.payload.signature") {
		t.Fatalf("an error response must not carry a request object, got %q", body)
	}
}
