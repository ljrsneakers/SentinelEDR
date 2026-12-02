package buffer

import (
	"encoding/json"
	"errors"
	"math"
	"math/rand"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/sentineledr/agent/internal/model"
)

var admissionTestTime = time.Date(2026, 10, 14, 8, 30, 15, 123456789, time.FixedZone("CST", 8*3600))

// admissionEnqueueAccepts reports whether a fresh buffer accepts e. A refusal
// must be one of the budget outcomes (the event safety limit or an encode
// failure), never a sequence or storage error.
func admissionEnqueueAccepts(t *testing.T, e model.Event) bool {
	t.Helper()
	b, _ := openTemp(t, 0)
	_, err := b.Enqueue(e)
	if err != nil && !errors.Is(err, errEventLimit) && !strings.HasPrefix(err.Error(), "buffer: marshal:") {
		t.Fatalf("Enqueue error = %v, want nil or a budget refusal", err)
	}
	if err != nil && b.Len() != 0 {
		t.Fatal("refused event changed the durable queue")
	}
	return err == nil
}

// nestedStringSlices returns a value whose string leaf is walked at depth
// levels+2 inside Event.Data (map at 0, interface at 1, outer slice at 2).
func nestedStringSlices(levels int) any {
	value := reflect.ValueOf("leaf")
	for i := 0; i < levels; i++ {
		slice := reflect.MakeSlice(reflect.SliceOf(value.Type()), 1, 1)
		slice.Index(0).Set(value)
		value = slice
	}
	return value.Interface()
}

// TestAdmissibleMatchesEnqueueInputBudget pins the D-46 pre-check to the
// buffer's own input budget at its exact edges: just under, at and over the
// raw byte, value and depth limits, Admissible and a real Enqueue agree.
func TestAdmissibleMatchesEnqueueInputBudget(t *testing.T) {
	bools := func(n int) model.Event {
		// Data map, the interface holding the slice and the slice itself are
		// three values; every element is one more.
		return model.Event{Timestamp: admissionTestTime, Data: map[string]any{"v": make([]bool, n)}}
	}
	depth := func(levels int) model.Event {
		return model.Event{Timestamp: admissionTestTime, Data: map[string]any{"v": nestedStringSlices(levels)}}
	}
	text := func(n int) model.Event {
		return model.Event{Timestamp: admissionTestTime, Title: strings.Repeat("x", n)}
	}
	for _, tc := range []struct {
		name  string
		event model.Event
		want  bool
	}{
		{"bytes just under", text(maxEventInputBytes - 1), true},
		{"bytes at limit", text(maxEventInputBytes), true},
		{"bytes over limit", text(maxEventInputBytes + 1), false},
		{"values just under", bools(maxEventInputValues - 4), true},
		{"values at limit", bools(maxEventInputValues - 3), true},
		{"values over limit", bools(maxEventInputValues - 2), false},
		{"depth just under", depth(maxEventInputDepth - 3), true},
		{"depth at limit", depth(maxEventInputDepth - 2), true},
		{"depth over limit", depth(maxEventInputDepth - 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Admissible(tc.event); got != tc.want {
				t.Fatalf("Admissible = %v, want %v", got, tc.want)
			}
			if got := admissionEnqueueAccepts(t, tc.event); got != tc.want {
				t.Fatalf("Enqueue accepted = %v, want %v (pre-check and buffer drifted)", got, tc.want)
			}
		})
	}
}

// TestAdmissibleAppliesPersistedSizeLimit covers events inside the raw input
// budget whose encoding exceeds the persisted-record limit ('<' encodes as six
// bytes). Admissible sizes the widest sequence, so at the exact edge it may be
// stricter than a real Enqueue with a short sequence, never looser.
func TestAdmissibleAppliesPersistedSizeLimit(t *testing.T) {
	envelope, err := json.Marshal(model.Event{Seq: model.MaxEventSequence, Timestamp: admissionTestTime})
	if err != nil {
		t.Fatal(err)
	}
	fit := (maxStoredEventBytes - len(envelope)) / 6
	event := func(n int) model.Event {
		return model.Event{Timestamp: admissionTestTime, Message: strings.Repeat("<", n)}
	}
	if fit > maxEventInputBytes {
		t.Fatal("fixture no longer exercises the encoded limit inside the raw budget")
	}
	if !Admissible(event(fit)) || !admissionEnqueueAccepts(t, event(fit)) {
		t.Fatal("largest encodable event was refused")
	}
	if Admissible(event(fit + 1)) {
		t.Fatal("event one escape over the widest-sequence limit was admitted")
	}
	// Four escapes (24 bytes) more than any shorter sequence can save.
	if Admissible(event(fit+4)) || admissionEnqueueAccepts(t, event(fit+4)) {
		t.Fatal("encoded event above the persisted-record limit was accepted")
	}
}

// TestAdmissibleSizesZeroTimestampAsWidestClock: Enqueue stamps time.Now on a
// zero Timestamp, so the pre-check must not size it as the short zero time.
func TestAdmissibleSizesZeroTimestampAsWidestClock(t *testing.T) {
	widest, err := widestEventTimestamp.MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	for _, zone := range []*time.Location{time.UTC, time.FixedZone("", 14*3600), time.FixedZone("", -12*3600)} {
		now, err := time.Now().In(zone).MarshalJSON()
		if err != nil {
			t.Fatal(err)
		}
		if len(now) > len(widest) {
			t.Fatalf("clock reading %s encodes wider than the stand-in %s", now, widest)
		}
	}
	zero, err := (time.Time{}).MarshalJSON()
	if err != nil {
		t.Fatal(err)
	}
	envelope, err := json.Marshal(model.Event{Seq: model.MaxEventSequence, Timestamp: widestEventTimestamp})
	if err != nil {
		t.Fatal(err)
	}
	// Fits with the zero time's short encoding, not with the widest clock.
	n := (maxStoredEventBytes - len(envelope) + len(widest) - len(zero)) / 6
	if n*6+len(envelope) <= maxStoredEventBytes {
		t.Fatal("fixture does not straddle the timestamp width")
	}
	if Admissible(model.Event{Message: strings.Repeat("<", n)}) {
		t.Fatal("zero Timestamp was sized narrower than the clock Enqueue stamps")
	}
	if !Admissible(model.Event{Message: strings.Repeat("<", n-len(widest))}) {
		t.Fatal("zero-Timestamp event well under the limit was refused")
	}
}

// TestAdmissibleRejectsOddShapesWithoutPanicking feeds shapes the buffer
// refuses; each must be refused by the pre-check too, without a panic.
func TestAdmissibleRejectsOddShapesWithoutPanicking(t *testing.T) {
	cycle := map[string]any{}
	cycle["self"] = cycle
	value := 1
	for _, tc := range []struct {
		name string
		data any
	}{
		{"cycle", cycle},
		{"pointer", &value},
		{"typed nil pointer", (*int)(nil)},
		{"function", func() {}},
		{"channel", make(chan int)},
		{"complex", complex(1, 2)},
		{"nan", math.NaN()},
		{"infinity", math.Inf(-1)},
		{"int map key", map[int]string{1: "x"}},
		{"custom marshaler", panicEventMarshaler{}},
		{"invalid json number", json.Number("not-a-number")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			event := model.Event{Timestamp: admissionTestTime, Data: map[string]any{"v": tc.data}}
			if Admissible(event) {
				t.Fatal("unsafe shape was admitted")
			}
			if admissionEnqueueAccepts(t, event) {
				t.Fatal("buffer accepted a shape the test expects it to refuse")
			}
		})
	}
	for _, event := range []model.Event{
		{},
		{Timestamp: admissionTestTime, Data: map[string]any{}},
		{Timestamp: admissionTestTime, Data: map[string]any{"nil": nil, "bytes": []byte(nil), "map": map[string]any(nil)}},
		{Timestamp: admissionTestTime, Entities: map[string]string{"ip": "45.9.148.99"}},
	} {
		if !Admissible(event) {
			t.Fatalf("ordinary event was refused: %#v", event)
		}
	}
	if Admissible(model.Event{Timestamp: time.Date(10000, 1, 1, 0, 0, 0, 0, time.UTC)}) {
		t.Fatal("event whose timestamp cannot be encoded was admitted")
	}
}

// TestAdmissibleContainsEncoderPanic: a panic in the exact-size path makes
// the event inadmissible instead of crashing the producer.
func TestAdmissibleContainsEncoderPanic(t *testing.T) {
	// Large enough that the conservative bound cannot clear it without the
	// exact encoding, small enough for the raw input budget.
	event := model.Event{Timestamp: admissionTestTime, Message: strings.Repeat("<", maxStoredEventBytes/encodedBytesPerInputByte+1)}
	panicked := false
	got := admissible(event, func(model.Event) ([]byte, error) {
		panicked = true
		panic("sensitive-admission-sentinel")
	})
	if !panicked || got {
		t.Fatalf("admissible = %v after encoder panic (encoder reached: %v)", got, panicked)
	}
}

type admissionEmbedded struct {
	Promoted string `json:"promoted"`
}

type admissionPromotes struct {
	admissionEmbedded
}

type admissionStringOption struct {
	Value string `json:"value,string"`
}

type admissionByte uint8

func (admissionByte) MarshalJSON() ([]byte, error) { return []byte(`"wide"`), nil }

// TestStoredEventUpperBoundCoversEncoding is the soundness check for the
// marshal-free fast path: for every input the bound claims to cover, the real
// encoding (with the widest sequence) is no longer than the bound, and inputs
// whose encoding the counters cannot see are excluded from the fast path.
func TestStoredEventUpperBoundCoversEncoding(t *testing.T) {
	rng := rand.New(rand.NewSource(46))
	pieces := []string{"a", "<", ">", "&", `"`, `\`, "\x01", "\n", "\xff", " ", "站", "\U0001f600", " ", " "}
	randomString := func() string {
		var b strings.Builder
		for n := rng.Intn(48); n > 0; n-- {
			b.WriteString(pieces[rng.Intn(len(pieces))])
		}
		return b.String()
	}
	scalars := []any{
		nil, true, false, int64(math.MinInt64), uint64(math.MaxUint64), int8(-128),
		-2.2250738585072014e-308, math.MaxFloat64, math.SmallestNonzeroFloat64, float32(-3.4028235e38),
		[]byte("\x00\xff<>&"), [3]uint8{255, 0, 7}, eventShapeFixture{Name: "<&>"},
	}
	var randomValue func(depth int) any
	randomValue = func(depth int) any {
		switch k := rng.Intn(6); {
		case depth > 4 || k == 0:
			return scalars[rng.Intn(len(scalars))]
		case k == 1:
			return randomString()
		case k == 2:
			out := make([]any, rng.Intn(6))
			for i := range out {
				out[i] = randomValue(depth + 1)
			}
			return out
		case k == 3:
			out := make(map[string]any)
			for i := rng.Intn(6); i > 0; i-- {
				out[randomString()] = randomValue(depth + 1)
			}
			return out
		case k == 4:
			return []string{randomString(), randomString()}
		default:
			return map[string]string{randomString(): randomString()}
		}
	}
	checked := 0
	for i := 0; i < 2000; i++ {
		event := model.Event{
			Type: model.EventType(randomString()), Severity: model.Severity(randomString()),
			Score: rng.Intn(2) * math.MinInt, Title: randomString(), Message: randomString(),
			TraceKey: randomString(), SiteID: randomString(), Seq: model.MaxEventSequence,
			Timestamp: widestEventTimestamp, Entities: map[string]string{randomString(): randomString()},
			Data: map[string]any{randomString(): randomValue(0), randomString(): randomValue(0)},
		}
		budget, ok := measureEventInput(event)
		if !ok {
			continue
		}
		bound, exact := storedEventUpperBound(event, budget)
		if !exact {
			t.Fatalf("plain collector shape fell off the fast path: %#v", event)
		}
		encoded, err := json.Marshal(event)
		if err != nil {
			t.Fatalf("validated event did not encode: %v", err)
		}
		if len(encoded) > bound {
			t.Fatalf("encoded %d bytes over bound %d for %s", len(encoded), bound, encoded)
		}
		checked++
	}
	if checked < 1000 {
		t.Fatalf("only %d random events checked", checked)
	}

	for _, tc := range []struct {
		name string
		data any
	}{
		{"promoted fields of an unexported embedded struct", admissionPromotes{admissionEmbedded{Promoted: strings.Repeat("<", 64)}}},
		{"string option", admissionStringOption{Value: strings.Repeat("<", 64)}},
		{"json number", json.Number("12")},
		{"byte slice with marshaler elements", []admissionByte{1, 2, 3}},
	} {
		budget, ok := measureEventInput(model.Event{Data: map[string]any{"v": tc.data}})
		if !ok {
			t.Fatalf("%s: input unexpectedly refused", tc.name)
		}
		if _, exact := storedEventUpperBound(model.Event{Timestamp: admissionTestTime}, budget); exact {
			t.Fatalf("%s: uncounted encoding kept the fast path", tc.name)
		}
	}
}
