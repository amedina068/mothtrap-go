package echo

import (
	"errors"
	"net/http"

	"github.com/amedina068/mothtrap-go"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
)

func newServer() *echo.Echo {
	server := echo.New()
	server.Use(middleware.Recover(), echo.WrapMiddleware(mothtrap.Handler), captureErrors)
	server.GET("/orders/:id", showOrder)
	return server
}

// captureErrors names the route and sends the errors that a handler returns.
func captureErrors(next echo.HandlerFunc) echo.HandlerFunc {
	return func(c echo.Context) error {
		ctx := c.Request().Context()
		mothtrap.SetTransaction(ctx, c.Request().Method+" "+c.Path())
		err := next(c)
		var answer *echo.HTTPError
		if err != nil && (!errors.As(err, &answer) || answer.Code >= http.StatusInternalServerError) {
			mothtrap.CaptureError(ctx, err)
		}
		return err
	}
}
