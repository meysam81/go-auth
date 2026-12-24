package audit

// CallSealed calls the marker method of e, which no other package can name.
func CallSealed(e Event) { e.sealed() }
