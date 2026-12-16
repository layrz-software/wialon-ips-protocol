package wialonips

// Opt is an optional value. The zero value means "not available": it is sent
// as NA on the wire. Use Some to build a present value.
type Opt[T any] struct {
	// Value is meaningful only when Valid is true.
	Value T
	// Valid reports whether the value is present.
	Valid bool
}

// Some returns a present Opt holding v.
func Some[T any](v T) Opt[T] { return Opt[T]{Value: v, Valid: true} }

// Get returns the value and whether it is present.
func (o Opt[T]) Get() (T, bool) { return o.Value, o.Valid }
