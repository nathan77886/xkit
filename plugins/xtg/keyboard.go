package xtg

import (
	"errors"
	"fmt"
	"strings"
)

// MaxCallbackBytes is Telegram's hard 64-byte limit for inline keyboard callback_data.
const MaxCallbackBytes = 64

var (
	ErrCallbackTooLong = errors.New("xtg: callback data exceeds 64-byte limit")
	ErrInvalidCallback = errors.New("xtg: invalid callback data")
)

// CallbackCodec encodes and decodes compact "<route>:<payload>" callback tokens
// while enforcing Telegram's 64-byte callback_data budget.
type CallbackCodec struct {
	sep string
}

// NewCallbackCodec creates a CallbackCodec with separator (defaults to ":").
func NewCallbackCodec(sep string) CallbackCodec {
	if sep == "" {
		sep = ":"
	}
	return CallbackCodec{sep: sep}
}

// Encode encodes route and optional payload parts and checks the 64-byte limit.
func (c CallbackCodec) Encode(route string, parts ...string) (string, error) {
	sep := c.sep
	if sep == "" {
		sep = ":"
	}
	if strings.TrimSpace(route) == "" {
		return "", ErrInvalidCallback
	}
	data := route
	if len(parts) > 0 {
		data = route + sep + strings.Join(parts, sep)
	}
	if len(data) > MaxCallbackBytes {
		return "", fmt.Errorf("%w: %d bytes (%q)", ErrCallbackTooLong, len(data), data)
	}
	return data, nil
}

// Decode splits raw callback_data into route and payload remainder.
func (c CallbackCodec) Decode(raw string) (route string, payload string, err error) {
	sep := c.sep
	if sep == "" {
		sep = ":"
	}
	if raw == "" || len(raw) > MaxCallbackBytes {
		return "", "", ErrInvalidCallback
	}
	r, p, found := strings.Cut(raw, sep)
	if !found {
		return raw, "", nil
	}
	if r == "" {
		return "", "", ErrInvalidCallback
	}
	return r, p, nil
}

// Button represents one inline keyboard button.
type Button struct {
	Text         string `json:"text"`
	CallbackData string `json:"callback_data,omitempty"`
	URL          string `json:"url,omitempty"`
}

// ButtonGrid builds declarative inline keyboard rows.
type ButtonGrid struct {
	rows [][]Button
}

// AddRow appends a row of buttons.
func (g *ButtonGrid) AddRow(buttons ...Button) *ButtonGrid {
	if len(buttons) == 0 {
		return g
	}
	cp := append([]Button(nil), buttons...)
	g.rows = append(g.rows, cp)
	return g
}

// Build returns the constructed inline keyboard matrix.
func (g *ButtonGrid) Build() [][]Button {
	out := make([][]Button, len(g.rows))
	for i, row := range g.rows {
		out[i] = append([]Button(nil), row...)
	}
	return out
}

// Validate checks every button in the grid against the 64-byte callback budget.
func (g *ButtonGrid) Validate() error {
	for rIdx, row := range g.rows {
		for bIdx, btn := range row {
			if len(btn.CallbackData) > MaxCallbackBytes {
				return fmt.Errorf("%w: row=%d col=%d len=%d", ErrCallbackTooLong, rIdx, bIdx, len(btn.CallbackData))
			}
		}
	}
	return nil
}
