package echo

import (
	"errors"
	"net/http"

	"github.com/labstack/echo/v4"
)

func showOrder(c echo.Context) error {
	switch c.Param("id") {
	case "1":
		panic("no database")
	case "2":
		return errors.New("no money")
	case "3":
		return echo.NewHTTPError(http.StatusBadGateway, "the provider is down")
	case "4":
		return echo.ErrNotFound
	}
	return c.NoContent(http.StatusNoContent)
}
