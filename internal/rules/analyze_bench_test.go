package rules

import "testing"

func BenchmarkOnSimpleQuerySafe(b *testing.B) {
	p, _ := GetProfile("supavisor")
	tr := NewConnTracker(p)
	sql := "SELECT id, name FROM users WHERE id = 42"
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = tr.OnSimpleQuery(sql)
	}
}

func BenchmarkOnParseBindExecute(b *testing.B) {
	p, _ := GetProfile("hyperdrive")
	tr := NewConnTracker(p)
	b.ReportAllocs()
	for i := 0; i < b.N; i++ {
		_ = tr.OnParse("", "SELECT $1::int + 1", 1)
		_ = tr.OnBind("", "", 1)
		_ = tr.OnExecute("")
	}
}
