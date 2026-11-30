package migrate

import "reflect"

// hasField reports whether v's type has an exported field of that name.
func hasField(v any, name string) bool {
	_, ok := reflect.TypeOf(v).FieldByName(name)
	return ok
}
