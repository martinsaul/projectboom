package strategy

import "net/http"

// Strategy defines a honeypot response behavior.
type Strategy interface {
	Name() string
	Execute(w http.ResponseWriter, r *http.Request) (bytesWritten int64, completed bool, detail string)
}
