package strategy

import (
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
)

type bomb struct {
	name string
	data []byte
}

type GzipBomb struct {
	bombs []bomb
}

func NewGzipBomb(bombDir string) (*GzipBomb, error) {
	entries, err := os.ReadDir(bombDir)
	if err != nil {
		return nil, err
	}

	var bombs []bomb
	for _, e := range entries {
		if e.IsDir() || filepath.Ext(e.Name()) != ".gz" {
			continue
		}
		data, err := os.ReadFile(filepath.Join(bombDir, e.Name()))
		if err != nil {
			return nil, err
		}
		bombs = append(bombs, bomb{name: e.Name(), data: data})
		slog.Info("loaded bomb", "file", e.Name(), "size_mb", len(data)/(1024*1024))
	}

	if len(bombs) == 0 {
		return nil, os.ErrNotExist
	}

	return &GzipBomb{bombs: bombs}, nil
}

func (g *GzipBomb) Name() string { return "gzipbomb" }

func (g *GzipBomb) Execute(w http.ResponseWriter, r *http.Request) (int64, bool, string) {
	b := g.bombs[rand.IntN(len(g.bombs))]

	h := w.Header()
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Encoding", "gzip")
	h.Set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate, max-age=0")
	h.Set("X-Robots-Tag", "noindex, nofollow, nosnippet, noarchive")
	h.Del("Server")

	w.WriteHeader(http.StatusOK)

	buf := make([]byte, 64*1024) // 64KB chunks for granular byte counting
	reader := newByteReader(b.data)
	var totalWritten int64
	completed := true

	for {
		n, readErr := reader.Read(buf)
		if n > 0 {
			nw, writeErr := w.Write(buf[:n])
			totalWritten += int64(nw)
			if f, ok := w.(http.Flusher); ok {
				f.Flush()
			}
			if writeErr != nil {
				completed = false
				break
			}
		}
		if readErr == io.EOF {
			break
		}
		if readErr != nil {
			break
		}
	}

	return totalWritten, completed, b.name
}

type byteReader struct {
	data []byte
	pos  int
}

func newByteReader(data []byte) *byteReader {
	return &byteReader{data: data}
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.pos >= len(r.data) {
		return 0, io.EOF
	}
	n := copy(p, r.data[r.pos:])
	r.pos += n
	return n, nil
}
