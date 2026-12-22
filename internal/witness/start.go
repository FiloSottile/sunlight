package witness

import (
	"context"
	"fmt"
	"io"
	"math"
	"net/http"
	"slices"
	"strings"
	"time"

	"filippo.io/torchwood"
	"golang.org/x/mod/sumdb/tlog"
)

// mirrorStartTimeout is how long startMirror can take to fetch the checkpoint
// and the tiles of a log.
const mirrorStartTimeout = 1 * time.Minute

// logClient fetches the checkpoint and the tiles of a log for startMirror. Its
// timeout applies to each request.
var logClient = &http.Client{
	Timeout: 10 * time.Second,
}

// startMirror sets the next entry of a mirrored log, the index of the first
// entry the mirror expects from the log. It does nothing if the log already has
// a next entry.
//
// The next entry is the size of the mirror checkpoint, if there is one, or
// zero, if log.MinIndex is zero.
//
// Otherwise, the mirror starts at log.MinIndex, rounded down to a multiple of
// 256, the size of an entry package. To compute the tree, the mirror needs the
// hashes of the subtrees before the start. Those hashes are in the tiles above
// level 0 that are partial in the tree of the start size. startMirror fetches
// those tiles from the log, checks them against the head of the view, and
// stores them. If the view has no head for the log yet, startMirror first
// fetches the checkpoint of the log, and submits it as the log would.
//
// The resulting next entry is not recorded. If the witness restarts before the
// first mirror checkpoint, startMirror does it all again.
func (w *Witness) startMirror(ctx context.Context, log Log) error {
	l, ok := w.stateForOrigin(log.Origin)
	if !ok {
		return fmtErrorf("internal error: lock not found for known log")
	}
	l.mu.Lock()
	var err error
	if l.mirror == nil {
		err = w.loadMirrorLocked(ctx, l)
	}
	if err == nil && l.nextEntry == -1 && log.MinIndex == 0 {
		l.nextEntry = 0
		w.m.MirrorNextEntry.WithLabelValues(log.Origin).Set(0)
	}
	nextEntry := l.nextEntry
	l.mu.Unlock()
	if err != nil || nextEntry != -1 {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, mirrorStartTimeout)
	defer cancel()
	r := &logReader{prefix: log.Prefix, tiles: make(map[tlog.Tile][]byte)}

	head, err := w.c.View.Head(ctx, log.Origin)
	if err != nil {
		return fmt.Errorf("couldn't get the head of the view: %w", err)
	}
	if head.N == 0 {
		checkpoint, err := r.ReadEndpoint(ctx, "checkpoint")
		if err != nil {
			return fmt.Errorf("couldn't fetch checkpoint: %w", err)
		}
		if origin, _, _ := strings.Cut(string(checkpoint), "\n"); origin != log.Origin {
			return fmt.Errorf("fetched checkpoint has origin %q", origin)
		}
		_, err = w.processAddCheckpointRequest(ctx, slices.Concat([]byte("old 0\n\n"), checkpoint), true)
		// A conflict means the log submitted a checkpoint in the meantime.
		if _, ok := err.(*conflictError); err != nil && !ok {
			return fmt.Errorf("couldn't add fetched checkpoint: %w", err)
		}
		head, err = w.c.View.Head(ctx, log.Origin)
		if err != nil {
			return fmt.Errorf("couldn't get the head of the view: %w", err)
		}
	}

	// A log has at least MinIndex entries, so a smaller head is an old one.
	// The log has to submit a new checkpoint first.
	if head.N < log.MinIndex && log.MinIndex != math.MaxInt64 {
		return fmt.Errorf("the head of the view has size %d, before minimum index %d", head.N, log.MinIndex)
	}
	start := min(log.MinIndex, head.N)
	start -= start % 256

	hashes := torchwood.TileHashReaderWithContext(ctx, head, r)
	for level := 1; start>>(torchwood.TileHeight*level) > 0; level++ {
		// The tile at this level that is partial in the tree of size start.
		width := start >> (torchwood.TileHeight * level)
		tile := tlog.Tile{H: torchwood.TileHeight, L: level, N: width / 256, W: int(width % 256)}
		if tile.W == 0 {
			continue
		}
		data, err := tlog.ReadTileData(tile, hashes)
		if err != nil {
			return fmt.Errorf("couldn't fetch tile %q: %w", torchwood.TilePath(tile), err)
		}
		key := "mirror/" + OriginHash(log.Origin) + "/" + torchwood.TilePath(tile)
		if err := w.c.Backend.Upload(ctx, key, data, optsHashTile); err != nil {
			return fmt.Errorf("couldn't upload tile %q: %w", key, err)
		}
	}

	w.c.Log.InfoContext(ctx, "starting to mirror log at its minimum index", "origin", log.Origin,
		"min_index", log.MinIndex, "head", head.N, "next_entry", start)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.nextEntry = start
	w.m.MirrorNextEntry.WithLabelValues(log.Origin).Set(float64(start))
	// If a previous add-checkpoint updated View but failed before updating
	// l.pending, l.pending may be smaller than start. Drop it so clients can't
	// upload against a checkpoint behind nextEntry.
	if l.pending != nil && l.pending.N < start {
		l.pending = nil
	}
	return nil
}

// logReader is a [torchwood.TileReader] that reads a log from its
// c2sp.org/tlog-tiles URL prefix. It keeps the tiles that were checked
// against the checkpoint, so that they are fetched once.
type logReader struct {
	prefix string
	tiles  map[tlog.Tile][]byte
}

func (r *logReader) ReadTiles(ctx context.Context, tiles []tlog.Tile) ([][]byte, error) {
	data := make([][]byte, 0, len(tiles))
	for _, tile := range tiles {
		d, ok := r.tiles[tile]
		if !ok {
			var err error
			d, err = r.ReadEndpoint(ctx, torchwood.TilePath(tile))
			if err != nil && tile.W < 256 {
				// The log can delete a partial tile once the full tile is
				// available.
				full := tile
				full.W = 256
				d, err = r.ReadEndpoint(ctx, torchwood.TilePath(full))
			}
			if err != nil {
				return nil, err
			}
			if len(d) < tile.W*tlog.HashSize {
				return nil, fmt.Errorf("tile %q is too short", torchwood.TilePath(tile))
			}
			d = d[:tile.W*tlog.HashSize]
		}
		data = append(data, d)
	}
	return data, nil
}

func (r *logReader) SaveTiles(tiles []tlog.Tile, data [][]byte) {
	for i, tile := range tiles {
		r.tiles[tile] = data[i]
	}
}

// ReadEndpoint fetches a checkpoint or a hash tile. The size limit is the
// limit of add-checkpoint requests.
func (r *logReader) ReadEndpoint(ctx context.Context, path string) ([]byte, error) {
	const maxSize = 128 * 1024
	req, err := http.NewRequestWithContext(ctx, "GET", r.prefix+"/"+path, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "+https://filippo.io/sunlight")
	resp, err := logClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: unexpected status %q", path, resp.Status)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if len(data) > maxSize {
		return nil, fmt.Errorf("%s: response is larger than %d bytes", path, maxSize)
	}
	return data, nil
}
