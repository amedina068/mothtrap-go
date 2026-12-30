package chi

import (
	"net/http"

	"github.com/amedina068/mothtrap-go"
)

func showOrder(_ http.ResponseWriter, r *http.Request) {
	mothtrap.SetTag(r.Context(), "shop", "mx")
	panic("no database")
}
