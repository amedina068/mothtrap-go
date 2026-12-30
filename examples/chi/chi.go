package chi

import (
	"net/http"

	"github.com/amedina068/mothtrap-go"
	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
)

func newRouter() http.Handler {
	router := chi.NewRouter()
	router.Use(middleware.Recoverer, mothtrap.Handler)
	router.Get("/orders/{id}", showOrder)
	return router
}
