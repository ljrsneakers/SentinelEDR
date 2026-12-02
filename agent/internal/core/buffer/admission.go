package buffer

import (
	"time"

	"github.com/sentineledr/agent/internal/model"
)

// Conservative per-unit costs of encoding/json output, used only to skip the
// exact marshal for events that obviously fit (storedEventUpperBound).
const (
	// encodedBytesPerInputByte: encoding/json writes at most six bytes for one
	// input byte (a six-byte \u escape for a control byte, for each of the
	// HTML-sensitive bytes '<', '>' and '&', and for each invalid UTF-8 byte);
	// base64 for []byte stays well below this.
	encodedBytesPerInputByte = 6
	// encodedBytesPerValue covers what one counted value adds besides its
	// counted bytes: the longest scalar (24 bytes for a float64, 20 for an
	// int64), string quotes or container brackets, plus a key's quotes, colon
	// and separating comma.
	encodedBytesPerValue = 32
	// encodedEventEnvelopeBytes covers the fixed Event object: its keys,
	// punctuation, the widest Seq and Score, and the quotes of its string
	// fields. The Timestamp is added separately at its exact width.
	encodedEventEnvelopeBytes = 512
)

// widestEventTimestamp has the longest RFC 3339 encoding a clock reading can
// have (four-digit year, nanoseconds without trailing zeros, numeric zone).
// Enqueue stamps time.Now on an event whose Timestamp is zero, so Admissible
// sizes such an event with this stand-in.
var widestEventTimestamp = time.Date(9999, 12, 31, 23, 59, 59, 999_999_999,
	time.FixedZone("widest", -(23*3600+59*60)))

// Admissible reports whether the offline buffer's event budget accepts e, so
// the agent pipeline can refuse an event before a producer commits any state
// for it (D-46). It is exactly Enqueue's budget: the validEventInput shape and
// input check, then the encodeStoredEvent size check on e stamped with the
// widest sequence the buffer can assign (and, for a zero Timestamp, the widest
// clock reading Enqueue could stamp). An admissible event therefore cannot be
// rejected by Enqueue for its size or shape; an event within a few bytes of the
// encoded limit may be refused although a narrower sequence would have fitted.
//
// The cost is bounded by validEventInput, which caps the reflected input
// before anything is encoded; an event whose conservative encoded upper bound
// fits is accepted without being marshalled. Admissible does not retain or log
// e and reports false, rather than panicking, on any failure.
func Admissible(e model.Event) bool {
	return admissible(e, encodeStoredEvent)
}

func admissible(e model.Event, encode func(model.Event) ([]byte, error)) (ok bool) {
	defer func() {
		if recover() != nil {
			ok = false
		}
	}()
	budget, valid := measureEventInput(e)
	if !valid {
		return false
	}
	e.Seq = model.MaxEventSequence
	if e.Timestamp.IsZero() {
		e.Timestamp = widestEventTimestamp
	}
	if bound, exact := storedEventUpperBound(e, budget); exact && bound <= maxStoredEventBytes {
		return true
	}
	_, err := encode(e)
	return err == nil
}

// storedEventUpperBound bounds len(json.Marshal(e)) from the counters
// validEventInput accumulated for e. exact is false when the bound cannot be
// proven for this input (see eventBudget.inexact) or the timestamp does not
// encode; the caller then marshals.
func storedEventUpperBound(e model.Event, budget eventBudget) (bound int, exact bool) {
	if budget.inexact {
		return 0, false
	}
	ts, err := e.Timestamp.MarshalJSON()
	if err != nil {
		return 0, false
	}
	// bytes <= 2 MiB and values <= 65,536 (validEventInput), so this cannot
	// overflow an int.
	return encodedBytesPerInputByte*budget.bytes + encodedBytesPerValue*budget.values +
		encodedEventEnvelopeBytes + len(ts), true
}
