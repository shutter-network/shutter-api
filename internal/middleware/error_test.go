package middleware

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	sherror "github.com/shutter-network/shutter-api/internal/error"
	"github.com/stretchr/testify/require"
)

func init() {
	gin.SetMode(gin.TestMode)
}

func assertSingleJSONObject[T any](t *testing.T, body []byte) T {
	t.Helper()
	require.True(t, json.Valid(body), "response body must be valid JSON, got: %s", string(body))

	dec := json.NewDecoder(strings.NewReader(string(body)))
	var out T
	require.NoError(t, dec.Decode(&out))

	var trailing any
	err := dec.Decode(&trailing)
	require.ErrorIs(t, err, io.EOF, "response body must contain a single JSON document, got: %s", string(body))
	return out
}

func TestErrorHandler_MultipleErrorsEmitSingleValidJSON(t *testing.T) {
	t.Run("multiple value errors", func(t *testing.T) {
		router := gin.New()
		router.Use(ErrorHandler())
		router.GET("/multi", func(ctx *gin.Context) {
			ctx.Error(sherror.NewHttpError("first error", "first detail", http.StatusBadRequest))
			ctx.Error(sherror.NewHttpError("second error", "second detail", http.StatusBadRequest))
			ctx.Error(sherror.NewHttpError("third error", "third detail", http.StatusUnprocessableEntity))
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/multi", nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusBadRequest, w.Code)
		got := assertSingleJSONObject[sherror.Http](t, w.Body.Bytes())
		require.Equal(t, "first error", got.Description)
		require.Equal(t, "first detail", got.Metadata)
		require.Equal(t, http.StatusBadRequest, got.StatusCode)
	})

	t.Run("multiple pointer errors", func(t *testing.T) {
		router := gin.New()
		router.Use(ErrorHandler())
		router.GET("/multi-ptr", func(ctx *gin.Context) {
			first := sherror.NewHttpError("not found", "missing key", http.StatusNotFound)
			second := sherror.NewHttpError("bad request", "ignored", http.StatusBadRequest)
			ctx.Error(&first)
			ctx.Error(&second)
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/multi-ptr", nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusNotFound, w.Code)
		got := assertSingleJSONObject[sherror.Http](t, w.Body.Bytes())
		require.Equal(t, "not found", got.Description)
		require.Equal(t, "missing key", got.Metadata)
		require.Equal(t, http.StatusNotFound, got.StatusCode)
	})
}

func TestErrorHandler_DoesNotAppendWhenResponseAlreadyWritten(t *testing.T) {
	router := gin.New()
	router.Use(ErrorHandler())
	router.GET("/already-written", func(ctx *gin.Context) {
		ctx.Error(sherror.NewHttpError("handler error", "should not duplicate", http.StatusBadRequest))
		ctx.JSON(http.StatusBadRequest, gin.H{"error": "already written"})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/already-written", nil)
	router.ServeHTTP(w, req)

	require.Equal(t, http.StatusBadRequest, w.Code)
	got := assertSingleJSONObject[map[string]string](t, w.Body.Bytes())
	require.Equal(t, "already written", got["error"])
}

func TestErrorHandler_NonHttpAndNilPointerErrors(t *testing.T) {
	t.Run("generic error returns 500", func(t *testing.T) {
		router := gin.New()
		router.Use(ErrorHandler())
		router.GET("/generic", func(ctx *gin.Context) {
			ctx.Error(errors.New("unexpected failure"))
			ctx.Error(errors.New("second failure"))
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/generic", nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusInternalServerError, w.Code)
		got := assertSingleJSONObject[map[string]string](t, w.Body.Bytes())
		require.Equal(t, "Service Unavailable", got["message"])
	})

	t.Run("typed nil Http pointer returns 500 safely", func(t *testing.T) {
		router := gin.New()
		router.Use(ErrorHandler())
		router.GET("/nil-ptr", func(ctx *gin.Context) {
			var nilHttp *sherror.Http
			ctx.Error(nilHttp)
		})

		w := httptest.NewRecorder()
		req := httptest.NewRequest(http.MethodGet, "/nil-ptr", nil)
		router.ServeHTTP(w, req)

		require.Equal(t, http.StatusInternalServerError, w.Code)
		got := assertSingleJSONObject[map[string]string](t, w.Body.Bytes())
		require.Equal(t, "Service Unavailable", got["message"])
	})
}

func TestErrorHandler_NoErrorsPreservesResponse(t *testing.T) {
	router := gin.New()
	router.Use(ErrorHandler())
	router.GET("/ok", func(ctx *gin.Context) {
		ctx.JSON(http.StatusOK, gin.H{"status": "ok"})
	})

	w := httptest.NewRecorder()
	req := httptest.NewRequest(http.MethodGet, "/ok", nil)
	router.ServeHTTP(w, req)

	require.Equal(t, http.StatusOK, w.Code)
	got := assertSingleJSONObject[map[string]string](t, w.Body.Bytes())
	require.Equal(t, "ok", got["status"])
}
