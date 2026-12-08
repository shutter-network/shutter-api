package middleware

import (
	"net/http"

	"github.com/shutter-network/shutter-api/internal/error"

	"github.com/gin-gonic/gin"
)

func ErrorHandler() gin.HandlerFunc {
	return func(ctx *gin.Context) {
		ctx.Next()
		if len(ctx.Errors) == 0 || ctx.Writer.Written() {
			return
		}
		switch e := ctx.Errors[0].Err.(type) {
		case *error.Http:
			if e != nil {
				ctx.AbortWithStatusJSON(e.StatusCode, e)
				return
			}
		case error.Http:
			ctx.AbortWithStatusJSON(e.StatusCode, e)
			return
		}
		ctx.AbortWithStatusJSON(http.StatusInternalServerError, map[string]string{"message": "Service Unavailable"})
	}
}