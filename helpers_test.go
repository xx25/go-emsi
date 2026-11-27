package emsi

import (
	"bytes"
	"fmt"
	"reflect"
	"testing"
)

// The assertion helpers the tests use. assert reports and carries on;
// require stops the test. Kept to what this package's tests call, so
// the module has no dependency outside the standard library.

type assertions struct{ fatal bool }

var (
	assert  = assertions{fatal: false}
	require = assertions{fatal: true}
)

func (a assertions) fail(t testing.TB, what string, msgAndArgs []any) bool {
	t.Helper()
	if len(msgAndArgs) > 0 {
		if format, ok := msgAndArgs[0].(string); ok {
			what += ": " + fmt.Sprintf(format, msgAndArgs[1:]...)
		} else {
			what += ": " + fmt.Sprint(msgAndArgs...)
		}
	}
	if a.fatal {
		t.Fatal(what)
	} else {
		t.Error(what)
	}
	return false
}

func (a assertions) Empty(t testing.TB, v any, msgAndArgs ...any) bool {
	t.Helper()
	if isEmpty(v) {
		return true
	}
	return a.fail(t, fmt.Sprintf("should be empty: %#v", v), msgAndArgs)
}

func (a assertions) Equal(t testing.TB, want, got any, msgAndArgs ...any) bool {
	t.Helper()
	if objectsEqual(want, got) {
		return true
	}
	return a.fail(t, fmt.Sprintf("not equal:\n  want: %#v\n  got:  %#v", want, got), msgAndArgs)
}

func (a assertions) Error(t testing.TB, err error, msgAndArgs ...any) bool {
	t.Helper()
	if err != nil {
		return true
	}
	return a.fail(t, "an error is expected", msgAndArgs)
}

func (a assertions) False(t testing.TB, v bool, msgAndArgs ...any) bool {
	t.Helper()
	if !v {
		return true
	}
	return a.fail(t, "should be false", msgAndArgs)
}

func (a assertions) Len(t testing.TB, v any, n int, msgAndArgs ...any) bool {
	t.Helper()
	if got := reflect.ValueOf(v).Len(); got != n {
		return a.fail(t, fmt.Sprintf("length %d, want %d: %#v", got, n, v), msgAndArgs)
	}
	return true
}

func (a assertions) NoError(t testing.TB, err error, msgAndArgs ...any) bool {
	t.Helper()
	if err == nil {
		return true
	}
	return a.fail(t, fmt.Sprintf("unexpected error: %v", err), msgAndArgs)
}

func (a assertions) True(t testing.TB, v bool, msgAndArgs ...any) bool {
	t.Helper()
	if v {
		return true
	}
	return a.fail(t, "should be true", msgAndArgs)
}

func isEmpty(v any) bool {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() {
		return true
	}
	switch rv.Kind() {
	case reflect.Slice, reflect.Map, reflect.String, reflect.Array, reflect.Chan:
		return rv.Len() == 0
	case reflect.Pointer:
		return rv.IsNil() || isEmpty(rv.Elem().Interface())
	}
	return rv.IsZero()
}

// objectsEqual is reflect.DeepEqual, except that two byte slices compare
// by content and nil-ness.
func objectsEqual(want, got any) bool {
	wb, ok := want.([]byte)
	if !ok {
		return reflect.DeepEqual(want, got)
	}
	gb, ok := got.([]byte)
	return ok && (wb == nil) == (gb == nil) && bytes.Equal(wb, gb)
}

// ptr returns a pointer to v.
func ptr[T any](v T) *T { return &v }
