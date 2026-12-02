package reportpdf

import (
	"context"
	"errors"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type renderFunc func(context.Context, string) ([]byte, error)

func NewHTTPHandler(render renderFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != renderPath {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("Content-Type") != "text/html; charset=utf-8" || r.Header.Get("Accept") != "application/pdf" {
			w.WriteHeader(http.StatusUnsupportedMediaType)
			return
		}
		raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxHTMLBytes))
		if err != nil || ValidatePrintableHTML(string(raw)) != nil {
			w.WriteHeader(http.StatusUnprocessableEntity)
			return
		}
		var pdf []byte
		func() {
			defer func() {
				if recover() != nil {
					err = ErrRenderFailed
					pdf = nil
				}
			}()
			pdf, err = render(r.Context(), string(raw))
		}()
		switch {
		case errors.Is(err, ErrBusy):
			w.WriteHeader(http.StatusTooManyRequests)
			return
		case err != nil || ValidatePDF(pdf) != nil:
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/pdf")
		w.Header().Set("Content-Length", strconv.Itoa(len(pdf)))
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(pdf)
	})
}

type Gate struct {
	slots chan struct{}
}

func NewGate(max int) *Gate {
	if max < 1 {
		max = 1
	}
	return &Gate{slots: make(chan struct{}, max)}
}

func (g *Gate) Run(ctx context.Context, render renderFunc, html string) ([]byte, error) {
	if g == nil || render == nil || ctx == nil {
		return nil, ErrRenderFailed
	}
	select {
	case g.slots <- struct{}{}:
		defer func() { <-g.slots }()
	default:
		return nil, ErrBusy
	}
	renderCtx, cancel := context.WithTimeout(ctx, 25*time.Second)
	defer cancel()
	return render(renderCtx, strings.Clone(html))
}
