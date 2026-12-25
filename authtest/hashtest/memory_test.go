package hashtest

import "testing"

func TestMemoryStore_ZeroValueIsReady(t *testing.T) {
	t.Parallel()
	var s MemoryStore
	if err := s.Add(t.Context(), "ada"); err != nil {
		t.Fatalf("Add on a zero store: %v", err)
	}
	if ok, err := s.Write(t.Context(), "ada", 0, "encoded"); !ok || err != nil {
		t.Fatalf("Write = %v, %v", ok, err)
	}
	if encoded, version, err := s.Read(t.Context(), "ada"); encoded != "encoded" || version != 1 || err != nil {
		t.Fatalf("Read = %q, %d, %v", encoded, version, err)
	}
}

func TestMemoryStore_AddTwiceIsAnError(t *testing.T) {
	t.Parallel()
	s := NewMemoryStore()
	if err := s.Add(t.Context(), "ada"); err != nil {
		t.Fatal(err)
	}
	if ok, err := s.Write(t.Context(), "ada", 0, "encoded"); !ok || err != nil {
		t.Fatalf("Write = %v, %v", ok, err)
	}
	if err := s.Add(t.Context(), "ada"); err == nil {
		t.Fatal("a second Add of one subject answered nil")
	}
	if encoded, version, err := s.Read(t.Context(), "ada"); encoded != "encoded" || version != 1 || err != nil {
		t.Fatalf("after a refused Add: Read = %q, %d, %v", encoded, version, err)
	}
}

func TestMemoryStore_ReadUnknownIsAnError(t *testing.T) {
	t.Parallel()
	if encoded, version, err := NewMemoryStore().Read(t.Context(), "nobody"); err == nil || encoded != "" || version != 0 {
		t.Fatalf("Read of an unknown subject = %q, %d, %v", encoded, version, err)
	}
}
